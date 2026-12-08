import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'protocols'))

from protocols import vxlan
from scapy.all import Ether, IP, UDP, ARP, VXLAN


# --- parse_vni_range ---------------------------------------------------------

def test_parse_vni_single():
    assert vxlan.parse_vni_range('5000') == [5000]


def test_parse_vni_inclusive_range():
    assert vxlan.parse_vni_range('1-5') == [1, 2, 3, 4, 5]


def test_parse_vni_mixed_and_deduped_and_sorted():
    assert vxlan.parse_vni_range('9000-9002,1,9000') == [1, 9000, 9001, 9002]


def test_parse_vni_reversed_range_is_normalised():
    assert vxlan.parse_vni_range('5-3') == [3, 4, 5]


def test_parse_vni_ignores_blank_chunks():
    assert vxlan.parse_vni_range('1, ,3') == [1, 3]


def test_parse_vni_rejects_out_of_range():
    with pytest.raises(ValueError):
        vxlan.parse_vni_range('16777216')  # 2**24, one past the 24-bit max


# --- _overlay_probe_targets --------------------------------------------------

def test_overlay_targets_picks_first_and_last_host():
    targets, src = vxlan._overlay_probe_targets('10.123.123.0/24')
    assert '10.123.123.1' in targets
    assert '10.123.123.254' in targets
    assert src not in ('10.123.123.1', '10.123.123.254')


def test_overlay_targets_host_route():
    targets, src = vxlan._overlay_probe_targets('10.0.0.5/32')
    assert targets == ['10.0.0.5']
    assert src == '10.0.0.5'


# --- random_unicast_mac ------------------------------------------------------

def _is_unicast(mac):
    first = int(mac.split(':')[0], 16)
    return (first & 0x01) == 0  # group bit clear == unicast

def test_random_unicast_mac_is_unicast_and_local():
    for _ in range(200):
        mac = vxlan.random_unicast_mac()
        first = int(mac.split(':')[0], 16)
        assert first & 0x01 == 0, 'group/multicast bit set: ' + mac
        assert first & 0x02 == 0x02, 'locally-administered bit clear: ' + mac

def test_build_probe_default_src_mac_is_unicast():
    # Real VTEPs/bridges reject ARP with a multicast sender MAC (caught on a
    # physical MikroTik), so the auto-generated probe MAC must be unicast.
    for _ in range(50):
        pkt = vxlan.build_probe('172.31.31.1', 5000, '10.123.123.1', '10.123.123.253')
        assert _is_unicast(pkt[VXLAN].payload[ARP].hwsrc)


# --- build_probe -------------------------------------------------------------

def test_build_probe_structure_and_vni_flag():
    pkt = vxlan.build_probe('172.31.31.1', 5000, '10.123.123.1', '10.123.123.253',
                            port=4789, src_mac='02:11:22:33:44:55')
    assert pkt.haslayer(VXLAN)
    assert pkt[VXLAN].vni == 5000
    # The I-bit (VNI valid) must be set or a VTEP ignores/drops the frame.
    assert pkt[VXLAN].flags == vxlan.VXLAN_FLAG_VNI_VALID
    assert pkt[UDP].dport == 4789
    assert pkt[IP].dst == '172.31.31.1'


def test_build_probe_inner_arp_fields():
    pkt = vxlan.build_probe('172.31.31.1', 42, '10.123.123.1', '10.123.123.253',
                            src_mac='02:11:22:33:44:55')
    arp = pkt[VXLAN].payload[ARP]
    assert arp.op == 1  # who-has
    assert arp.pdst == '10.123.123.1'
    assert arp.psrc == '10.123.123.253'
    assert arp.hwsrc == '02:11:22:33:44:55'
    assert pkt[VXLAN].payload[Ether].dst == vxlan.BROADCAST_MAC


# --- parse_reply -------------------------------------------------------------

def _encapsulated_arp_reply(vni=5000, port=4789,
                            overlay_ip='10.123.123.1', overlay_mac='02:aa:bb:cc:dd:ee',
                            outer_src='172.31.31.1'):
    inner = (Ether(src=overlay_mac, dst='02:11:22:33:44:55') /
             ARP(op=2, hwsrc=overlay_mac, psrc=overlay_ip,
                 hwdst='02:11:22:33:44:55', pdst='10.123.123.253'))
    pkt = (IP(src=outer_src, dst='172.31.31.9') / UDP(sport=port, dport=port) /
           VXLAN(vni=vni, flags=vxlan.VXLAN_FLAG_VNI_VALID) / inner)
    # Round-trip through bytes so parsing exercises real dissection.
    return Ether(bytes(Ether() / pkt))


def test_parse_reply_extracts_overlay_host():
    info = vxlan.parse_reply(_encapsulated_arp_reply(), port=4789)
    assert info is not None
    assert info['vni'] == 5000
    assert info['inner_src_ip'] == '10.123.123.1'
    assert info['inner_src_mac'] == '02:aa:bb:cc:dd:ee'
    assert info['outer_src'] == '172.31.31.1'


def test_parse_reply_ignores_non_vxlan():
    pkt = Ether() / IP(dst='172.31.31.1') / UDP(dport=53)
    assert vxlan.parse_reply(pkt, port=4789) is None


def test_parse_reply_wrong_port_rejected():
    pkt = _encapsulated_arp_reply(port=9999)
    assert vxlan.parse_reply(pkt, port=4789) is None


def test_parse_reply_matches_linux_port():
    info = vxlan.parse_reply(_encapsulated_arp_reply(port=8472), port=8472)
    assert info is not None
    assert info['vni'] == 5000

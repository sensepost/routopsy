import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'protocols'))

from protocols import vxlan
from scapy.all import Ether, IP, UDP, ARP, ICMP, VXLAN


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


# --- Phase 2: encapsulate ----------------------------------------------------

def test_encapsulate_wraps_inner_frame():
    inner = (Ether(src='02:11:22:33:44:55', dst='02:aa:bb:cc:dd:ee') /
             IP(src='10.123.123.253', dst='10.123.123.1') / ICMP(type=8))
    pkt = vxlan.encapsulate('172.31.31.1', 5000, inner, port=4789)
    assert pkt[IP].dst == '172.31.31.1'
    assert pkt[UDP].dport == 4789
    assert pkt[VXLAN].vni == 5000
    assert pkt[VXLAN].flags == vxlan.VXLAN_FLAG_VNI_VALID
    # Round-trip so the inner ICMP survives real dissection.
    rt = Ether(bytes(Ether() / pkt))
    assert rt.haslayer(ICMP)
    assert rt[VXLAN].payload[IP].dst == '10.123.123.1'


def test_encapsulate_default_port():
    inner = Ether() / IP(dst='10.0.0.1') / ICMP()
    pkt = vxlan.encapsulate('172.31.31.1', 1, inner)
    assert pkt[UDP].dport == vxlan.VXLAN_DEFAULT_PORT


# --- Phase 2: poison_fdb frame shape -----------------------------------------

def test_poison_fdb_builds_gratuitous_arp(monkeypatch):
    sent = []
    monkeypatch.setattr(vxlan, 'sendp', lambda pkt, **kw: sent.append(pkt))
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)

    n = vxlan.poison_fdb('172.31.31.1', 5000, '02:de:ad:be:ef:01',
                         '10.123.123.66', 'eth0', port=4789, count=3, interval=0)
    assert n == 3
    assert len(sent) == 3
    # Each sent frame is Ether()/IP/UDP/VXLAN/inner-Ether/ARP announcing our MAC.
    rt = Ether(bytes(sent[0]))
    arp = rt[VXLAN].payload[ARP]
    assert arp.op == 2  # gratuitous / reply
    assert arp.hwsrc == '02:de:ad:be:ef:01'
    assert arp.psrc == '10.123.123.66'
    assert rt[VXLAN].payload[Ether].src == '02:de:ad:be:ef:01'
    assert rt[VXLAN].vni == 5000


def test_poison_fdb_broadcast_mac(monkeypatch):
    sent = []
    monkeypatch.setattr(vxlan, 'sendp', lambda pkt, **kw: sent.append(pkt))
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)
    vxlan.poison_fdb('172.31.31.1', 5000, vxlan.BROADCAST_MAC,
                     '10.123.123.66', 'eth0', count=1, interval=0)
    rt = Ether(bytes(sent[0]))
    assert rt[VXLAN].payload[ARP].hwsrc == vxlan.BROADCAST_MAC


# --- Phase 2: reach_overlay (mocked transport) -------------------------------

class _FakeSniffer:
    """Stand-in for AsyncSniffer that replays a fixed packet list on stop()."""
    def __init__(self, packets):
        self._packets = packets
    def __call__(self, *a, **kw):
        return self
    def start(self):
        pass
    def stop(self):
        return self._packets


def _encapsulated_icmp_reply(vni=5000, port=4789, icmp_id=0x1234,
                             dst_overlay='10.123.123.253',
                             reply_src='10.123.123.1', outer_src='172.31.31.1'):
    inner = (Ether(src='02:aa:bb:cc:dd:ee', dst='02:11:22:33:44:55') /
             IP(src=reply_src, dst=dst_overlay) /
             ICMP(type=0, id=icmp_id, seq=1))
    pkt = (IP(src=outer_src, dst='172.31.31.9') / UDP(sport=port, dport=port) /
           VXLAN(vni=vni, flags=vxlan.VXLAN_FLAG_VNI_VALID) / inner)
    return Ether(bytes(Ether() / pkt))


def test_reach_overlay_confirms_on_echo_reply(monkeypatch):
    # Force a deterministic ICMP id so the capture matches the sent probe.
    monkeypatch.setattr(vxlan.random, 'randint', lambda a, b: 0x1234)
    reply = _encapsulated_icmp_reply(icmp_id=0x1234, dst_overlay='10.123.123.253')
    monkeypatch.setattr(vxlan, 'AsyncSniffer', _FakeSniffer([reply]))
    monkeypatch.setattr(vxlan, 'sendp', lambda *a, **kw: None)
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)

    res = vxlan.reach_overlay('172.31.31.1', 5000, '10.123.123.1',
                              '10.123.123.253', 'eth0', port=4789,
                              src_mac='02:11:22:33:44:55', timeout=0,
                              resolve=False)
    assert res['reached'] is True
    assert res['reply_src_ip'] == '10.123.123.1'
    assert res['rtt_ms'] is not None


def test_reach_overlay_no_reply(monkeypatch):
    monkeypatch.setattr(vxlan.random, 'randint', lambda a, b: 0x4321)
    monkeypatch.setattr(vxlan, 'AsyncSniffer', _FakeSniffer([]))
    monkeypatch.setattr(vxlan, 'sendp', lambda *a, **kw: None)
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)

    res = vxlan.reach_overlay('172.31.31.1', 5000, '10.123.123.1',
                              '10.123.123.253', 'eth0', timeout=0, resolve=False)
    assert res['reached'] is False
    assert res['reply_src_ip'] is None


def test_reach_overlay_ignores_wrong_icmp_id(monkeypatch):
    monkeypatch.setattr(vxlan.random, 'randint', lambda a, b: 0x1111)
    # Reply carries a different id -> must not count as reached.
    reply = _encapsulated_icmp_reply(icmp_id=0x9999, dst_overlay='10.123.123.253')
    monkeypatch.setattr(vxlan, 'AsyncSniffer', _FakeSniffer([reply]))
    monkeypatch.setattr(vxlan, 'sendp', lambda *a, **kw: None)
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)

    res = vxlan.reach_overlay('172.31.31.1', 5000, '10.123.123.1',
                              '10.123.123.253', 'eth0', timeout=0, resolve=False)
    assert res['reached'] is False


# --- Phase 2: sniff_overlay --------------------------------------------------

def test_sniff_overlay_decodes_inner_frames(monkeypatch):
    frame = _encapsulated_icmp_reply(vni=5000)
    monkeypatch.setattr(vxlan, 'AsyncSniffer', _FakeSniffer([frame]))
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)

    seen = vxlan.sniff_overlay('172.31.31.1', 'eth0', port=4789, timeout=0, vni=5000)
    assert len(seen) == 1
    assert seen[0]['vni'] == 5000
    assert seen[0]['inner_src_ip'] == '10.123.123.1'
    assert seen[0]['eth_src'] == '02:aa:bb:cc:dd:ee'


def test_sniff_overlay_filters_by_vni(monkeypatch):
    frame = _encapsulated_icmp_reply(vni=5000)
    monkeypatch.setattr(vxlan, 'AsyncSniffer', _FakeSniffer([frame]))
    monkeypatch.setattr(vxlan._time, 'sleep', lambda *_: None)

    seen = vxlan.sniff_overlay('172.31.31.1', 'eth0', timeout=0, vni=9999)
    assert seen == []


# --- Phase 3: kernel VTEP plumbing -------------------------------------------

def test_vtep_interface_name():
    assert vxlan.vtep_interface_name(5000) == 'vxlan5000'
    assert vxlan.vtep_interface_name('42') == 'vxlan42'
    # 24-bit max still fits Linux's 15-char IFNAMSIZ limit.
    assert len(vxlan.vtep_interface_name(16777215)) <= 15


def test_build_vtep_commands_full():
    cmds = vxlan.build_vtep_commands(5000, '192.168.100.175', 'eth0',
                                     local_ip='10.123.123.66/24', port=4789)
    assert cmds[0] == ['ip', 'link', 'add', 'vxlan5000', 'type', 'vxlan',
                       'id', '5000', 'remote', '192.168.100.175',
                       'dstport', '4789', 'dev', 'eth0']
    assert cmds[1] == ['ip', 'link', 'set', 'vxlan5000', 'up']
    assert cmds[2] == ['ip', 'addr', 'add', '10.123.123.66/24', 'dev', 'vxlan5000']


def test_build_vtep_commands_without_local_ip():
    cmds = vxlan.build_vtep_commands(7, '10.0.0.1', 'ens3')
    assert len(cmds) == 2  # no addr-add step
    assert all('addr' not in argv for argv in cmds)
    assert cmds[0][-1] == 'ens3'
    assert 'dstport' in cmds[0] and cmds[0][cmds[0].index('dstport') + 1] == '4789'


def test_build_vtep_commands_custom_name_and_port():
    cmds = vxlan.build_vtep_commands(9000, '10.0.0.9', 'eth1', port=8472, name='ovl0')
    assert cmds[0][3] == 'ovl0'
    assert cmds[0][cmds[0].index('dstport') + 1] == '8472'
    assert cmds[1] == ['ip', 'link', 'set', 'ovl0', 'up']


def test_build_vtep_teardown_command():
    assert vxlan.build_vtep_teardown_command('vxlan5000') == ['ip', 'link', 'del', 'vxlan5000']


def test_bring_up_vtep_runs_commands_in_order():
    calls = []
    name = vxlan.bring_up_vtep(5000, '192.168.100.175', 'eth0',
                               local_ip='10.123.123.66/24',
                               runner=lambda argv: calls.append(argv))
    assert name == 'vxlan5000'
    assert [c[:3] for c in calls] == [
        ['ip', 'link', 'add'],
        ['ip', 'link', 'set'],
        ['ip', 'addr', 'add'],
    ]


def test_bring_up_vtep_cleans_up_on_failure():
    calls = []

    def flaky(argv):
        calls.append(argv)
        # Fail on the "set ... up" step, after the link was added.
        if argv[:3] == ['ip', 'link', 'set']:
            raise RuntimeError('boom')

    with pytest.raises(RuntimeError):
        vxlan.bring_up_vtep(5000, '10.0.0.1', 'eth0', runner=flaky)
    # The last call must be the teardown so no half-created link is left behind.
    assert calls[-1] == ['ip', 'link', 'del', 'vxlan5000']


def test_tear_down_vtep_returns_bool():
    assert vxlan.tear_down_vtep('vxlan5000', runner=lambda argv: None) is True

    def boom(argv):
        raise RuntimeError('no such device')
    assert vxlan.tear_down_vtep('vxlan5000', runner=boom) is False

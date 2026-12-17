from routopsy.protocols import vlan
from scapy.all import Ether, Dot1Q, IP, ICMP, ARP


# --- double-tag construction -------------------------------------------------

def test_build_double_tagged_stacks_outer_then_inner():
    pkt = vlan.build_double_tagged(vlan.icmp_probe('10.0.20.66', '10.0.20.1'),
                                   native_vlan=1, target_vlan=20,
                                   src_mac='02:11:22:33:44:55')
    # Two stacked tags, outer (native) first, then inner (target).
    assert vlan.describe_tags(pkt) == [1, 20]
    assert pkt[Ether].dst == 'ff:ff:ff:ff:ff:ff'   # broadcast floods the far VLAN
    assert pkt[Ether].src == '02:11:22:33:44:55'
    # the inner payload survives under both tags
    assert pkt[IP].dst == '10.0.20.1' and pkt.haslayer(ICMP)


def test_build_double_tagged_unicast_dst():
    pkt = vlan.build_double_tagged(vlan.icmp_probe('1.1.1.1', '2.2.2.2'),
                                   10, 99, '02:aa:bb:cc:dd:ee', dst_mac='00:de:ad:00:be:ef')
    assert pkt[Ether].dst == '00:de:ad:00:be:ef'
    assert vlan.describe_tags(pkt) == [10, 99]


def test_outer_tag_matches_native_inner_matches_target():
    pkt = vlan.build_double_tagged(b'x', native_vlan=5, target_vlan=42, src_mac='02:00:00:00:00:01')
    outer = pkt[Dot1Q]
    inner = outer.payload
    assert outer.vlan == 5             # popped by the first switch (native)
    assert inner[Dot1Q].vlan == 42     # delivered into the target VLAN


# --- payloads ----------------------------------------------------------------

def test_icmp_probe_fields():
    p = vlan.icmp_probe('10.0.20.66', '10.0.20.10')
    assert p[IP].src == '10.0.20.66' and p[IP].dst == '10.0.20.10'
    assert p.haslayer(ICMP) and p[ICMP].type == 8   # echo request


def test_gratuitous_arp_poisons_claim_ip():
    a = vlan.gratuitous_arp('10.0.20.1', '02:11:22:33:44:55')
    assert a[ARP].op == 2                      # reply
    assert a[ARP].psrc == '10.0.20.1'          # claim the gateway IP...
    assert a[ARP].hwsrc == '02:11:22:33:44:55' # ...is at our MAC
    assert a[ARP].pdst == '10.0.20.1'          # broadcast target by default


def test_gratuitous_arp_targeted_victim():
    a = vlan.gratuitous_arp('10.0.20.1', '02:11:22:33:44:55', target_ip='10.0.20.10')
    assert a[ARP].pdst == '10.0.20.10'


def test_gratuitous_arp_double_tagged_end_to_end():
    pkt = vlan.build_double_tagged(
        vlan.gratuitous_arp('10.0.20.1', '02:11:22:33:44:55', '10.0.20.10'),
        native_vlan=1, target_vlan=20, src_mac='02:11:22:33:44:55')
    assert vlan.describe_tags(pkt) == [1, 20]
    assert pkt[ARP].psrc == '10.0.20.1' and pkt[ARP].hwsrc == '02:11:22:33:44:55'


# --- describe_tags -----------------------------------------------------------

def test_describe_tags_single_and_none():
    assert vlan.describe_tags(Ether() / Dot1Q(vlan=7) / IP()) == [7]
    assert vlan.describe_tags(Ether() / IP()) == []

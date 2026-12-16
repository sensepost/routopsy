from routopsy.protocols import arp
from scapy.all import Ether, ARP, IP


# --- poison / restore crafting ----------------------------------------------

def test_build_poison_fields():
    # Tell the victim that the gateway IP is at our MAC.
    pkt = arp.build_poison('192.168.0.10', 'aa:aa:aa:aa:aa:aa',
                           '192.168.0.1', '02:11:22:33:44:55')
    assert pkt[ARP].op == 2                       # is-at (reply)
    assert pkt[ARP].psrc == '192.168.0.1'         # claim the gateway's IP...
    assert pkt[ARP].hwsrc == '02:11:22:33:44:55'  # ...is at the attacker MAC
    assert pkt[ARP].pdst == '192.168.0.10'        # directed at the victim
    assert pkt[ARP].hwdst == 'aa:aa:aa:aa:aa:aa'
    assert pkt[Ether].dst == 'aa:aa:aa:aa:aa:aa'
    assert pkt[Ether].src == '02:11:22:33:44:55'


def test_build_poison_request_is_op1_with_spoofed_sender():
    # A request (op=1) merge-updates a target's existing REACHABLE entry.
    pkt = arp.build_poison_request('192.168.0.10', 'aa:aa:aa:aa:aa:aa',
                                   '192.168.0.1', '02:11:22:33:44:55')
    assert pkt[ARP].op == 1                        # who-has (request)
    assert pkt[ARP].psrc == '192.168.0.1'          # spoof the gateway's IP...
    assert pkt[ARP].hwsrc == '02:11:22:33:44:55'   # ...as being at our MAC
    assert pkt[ARP].pdst == '192.168.0.10'         # aimed at the victim
    assert pkt[Ether].dst == 'aa:aa:aa:aa:aa:aa'    # unicast, not broadcast


def test_build_restore_announces_real_mapping():
    pkt = arp.build_restore('192.168.0.10', 'aa:aa:aa:aa:aa:aa',
                            '192.168.0.1', 'bb:bb:bb:bb:bb:bb')
    assert pkt[ARP].op == 2
    assert pkt[ARP].psrc == '192.168.0.1'          # the real gateway IP...
    assert pkt[ARP].hwsrc == 'bb:bb:bb:bb:bb:bb'    # ...at its real MAC
    assert pkt[ARP].pdst == '192.168.0.10'


def test_poison_and_restore_differ_only_in_mac():
    victim, vmac, gw, gwmac, atk = ('10.0.0.5', 'aa:aa:aa:aa:aa:aa',
                                    '10.0.0.1', 'bb:bb:bb:bb:bb:bb', '02:de:ad:be:ef:01')
    poison = arp.build_poison(victim, vmac, gw, atk)
    restore = arp.build_restore(victim, vmac, gw, gwmac)
    assert poison[ARP].hwsrc == atk and restore[ARP].hwsrc == gwmac
    assert poison[ARP].psrc == restore[ARP].psrc == gw   # same claimed IP


# --- peer analysis (what the attacker can now see) --------------------------

def test_peer_ips_from_pairs_both_directions():
    pairs = [
        ('192.168.0.10', '8.8.8.8'),       # victim -> internet
        ('93.184.216.34', '192.168.0.10'), # server -> victim
        ('192.168.0.10', '192.168.0.1'),   # victim -> gateway
    ]
    assert arp.peer_ips_from_pairs(pairs, '192.168.0.10') == [
        '192.168.0.1', '8.8.8.8', '93.184.216.34']


def test_peer_ips_excludes_victim_and_unrelated():
    pairs = [
        ('192.168.0.10', '192.168.0.10'),  # self-to-self: ignored
        ('10.1.1.1', '10.1.1.2'),          # victim not involved: ignored
        ('192.168.0.10', '1.1.1.1'),
    ]
    assert arp.peer_ips_from_pairs(pairs, '192.168.0.10') == ['1.1.1.1']


def test_peer_ips_deduped_and_sorted():
    pairs = [('192.168.0.10', '1.1.1.1'), ('1.1.1.1', '192.168.0.10'),
             ('192.168.0.10', '1.1.1.1')]
    assert arp.peer_ips_from_pairs(pairs, '192.168.0.10') == ['1.1.1.1']


def test_observe_peers_over_scapy_packets():
    pkts = [
        Ether() / IP(src='192.168.0.10', dst='8.8.8.8'),
        Ether() / IP(src='192.168.0.1', dst='192.168.0.10'),
        Ether() / ARP(),  # non-IP: ignored
    ]
    assert arp.observe_peers(pkts, '192.168.0.10') == ['192.168.0.1', '8.8.8.8']

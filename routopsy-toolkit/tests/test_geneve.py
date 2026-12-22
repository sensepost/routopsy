import pytest

from routopsy.protocols import geneve
from scapy.all import Ether, IP, UDP, ARP, ICMP
from scapy.contrib.geneve import GENEVE


# --- parse_vni_range ---------------------------------------------------------

def test_parse_vni_single():
    assert geneve.parse_vni_range('5000') == [5000]


def test_parse_vni_inclusive_range():
    assert geneve.parse_vni_range('1-5') == [1, 2, 3, 4, 5]


def test_parse_vni_mixed_and_deduped_and_sorted():
    assert geneve.parse_vni_range('9000-9002,1,9000') == [1, 9000, 9001, 9002]


def test_parse_vni_reversed_range_is_normalised():
    assert geneve.parse_vni_range('5-3') == [3, 4, 5]


def test_parse_vni_ignores_blank_chunks():
    assert geneve.parse_vni_range('1, ,3') == [1, 3]


def test_parse_vni_rejects_out_of_range():
    with pytest.raises(ValueError):
        geneve.parse_vni_range('16777216')  # 2**24, one past the 24-bit max


# --- _overlay_probe_targets --------------------------------------------------

def test_overlay_targets_picks_first_and_last_host():
    targets, src = geneve._overlay_probe_targets('10.123.123.0/24')
    assert '10.123.123.1' in targets
    assert '10.123.123.254' in targets
    assert src not in ('10.123.123.1', '10.123.123.254')


def test_overlay_targets_host_route():
    targets, src = geneve._overlay_probe_targets('10.0.0.5/32')
    assert targets == ['10.0.0.5']
    assert src == '10.0.0.5'


# --- random_unicast_mac ------------------------------------------------------

def _is_unicast(mac):
    first = int(mac.split(':')[0], 16)
    return (first & 0x01) == 0  # group bit clear == unicast


def test_random_unicast_mac_is_unicast_and_local():
    for _ in range(200):
        mac = geneve.random_unicast_mac()
        first = int(mac.split(':')[0], 16)
        assert first & 0x01 == 0, 'group/multicast bit set: ' + mac
        assert first & 0x02 == 0x02, 'locally-administered bit clear: ' + mac


def test_build_probe_default_src_mac_is_unicast():
    # Real endpoints/bridges reject ARP with a multicast sender MAC, so the
    # auto-generated probe MAC must be unicast.
    for _ in range(50):
        pkt = geneve.build_probe('172.31.31.1', 5000, '10.123.123.1', '10.123.123.253')
        assert _is_unicast(pkt[GENEVE].payload[ARP].hwsrc)


# --- build_probe -------------------------------------------------------------

def test_build_probe_structure_and_proto():
    pkt = geneve.build_probe('172.31.31.1', 5000, '10.123.123.1', '10.123.123.253',
                             port=6081, src_mac='02:11:22:33:44:55')
    assert pkt.haslayer(GENEVE)
    assert pkt[GENEVE].vni == 5000
    # Transparent Ethernet Bridging, so the inner Ether frame is decapsulated.
    assert pkt[GENEVE].proto == geneve.GENEVE_PROTO_ETHERNET
    assert pkt[UDP].dport == 6081
    assert pkt[IP].dst == '172.31.31.1'


def test_build_probe_inner_arp_fields():
    pkt = geneve.build_probe('172.31.31.1', 42, '10.123.123.1', '10.123.123.253',
                             src_mac='02:11:22:33:44:55')
    arp = pkt[GENEVE].payload[ARP]
    assert arp.op == 1  # who-has
    assert arp.pdst == '10.123.123.1'
    assert arp.psrc == '10.123.123.253'
    assert arp.hwsrc == '02:11:22:33:44:55'
    assert pkt[GENEVE].payload[Ether].dst == geneve.BROADCAST_MAC


def test_build_probe_default_port():
    pkt = geneve.build_probe('172.31.31.1', 1, '10.0.0.1', '10.0.0.254')
    assert pkt[UDP].dport == geneve.GENEVE_DEFAULT_PORT == 6081


# --- parse_reply -------------------------------------------------------------

def _encapsulated_arp_reply(vni=5000, port=6081,
                            overlay_ip='10.123.123.1', overlay_mac='02:aa:bb:cc:dd:ee',
                            outer_src='172.31.31.1'):
    inner = (Ether(src=overlay_mac, dst='02:11:22:33:44:55') /
             ARP(op=2, hwsrc=overlay_mac, psrc=overlay_ip,
                 hwdst='02:11:22:33:44:55', pdst='10.123.123.253'))
    pkt = (IP(src=outer_src, dst='172.31.31.9') / UDP(sport=12345, dport=port) /
           GENEVE(vni=vni, proto=geneve.GENEVE_PROTO_ETHERNET) / inner)
    # Round-trip through bytes so parsing exercises real dissection.
    return Ether(bytes(Ether() / pkt))


def test_parse_reply_extracts_overlay_host():
    info = geneve.parse_reply(_encapsulated_arp_reply(), port=6081)
    assert info is not None
    assert info['vni'] == 5000
    assert info['inner_src_ip'] == '10.123.123.1'
    assert info['inner_src_mac'] == '02:aa:bb:cc:dd:ee'
    assert info['outer_src'] == '172.31.31.1'


def test_parse_reply_ignores_non_geneve():
    pkt = Ether() / IP(dst='172.31.31.1') / UDP(dport=53)
    assert geneve.parse_reply(pkt, port=6081) is None


def test_parse_reply_wrong_port_rejected():
    # dport 9999 still dissects as GENEVE (scapy binds on 6081 only when present),
    # but build it explicitly with a non-GENEVE port so the port guard rejects it.
    inner = (Ether(src='02:aa:bb:cc:dd:ee', dst='02:11:22:33:44:55') /
             ARP(op=2, hwsrc='02:aa:bb:cc:dd:ee', psrc='10.123.123.1',
                 hwdst='02:11:22:33:44:55', pdst='10.123.123.253'))
    pkt = (IP(src='172.31.31.1', dst='172.31.31.9') /
           UDP(sport=6081, dport=6081) /
           GENEVE(vni=5000, proto=geneve.GENEVE_PROTO_ETHERNET) / inner)
    rt = Ether(bytes(Ether() / pkt))
    assert geneve.parse_reply(rt, port=9999) is None


def test_parse_reply_l3_mode_bare_ip():
    # proto 0x0800: no inner Ethernet, a bare IP packet (AWS GWLB-style path).
    inner = IP(src='10.50.0.7', dst='10.123.123.253') / ICMP(type=0)
    pkt = (IP(src='172.31.31.1', dst='172.31.31.9') / UDP(sport=6081, dport=6081) /
           GENEVE(vni=777, proto=geneve.GENEVE_PROTO_IPV4) / inner)
    rt = Ether(bytes(Ether() / pkt))
    info = geneve.parse_reply(rt, port=6081)
    assert info is not None
    assert info['vni'] == 777
    assert info['inner_src_ip'] == '10.50.0.7'
    assert info['inner_src_mac'] is None


# --- Phase 2: encapsulate ----------------------------------------------------

def test_encapsulate_wraps_inner_frame():
    inner = (Ether(src='02:11:22:33:44:55', dst='02:aa:bb:cc:dd:ee') /
             IP(src='10.123.123.253', dst='10.123.123.1') / ICMP(type=8))
    pkt = geneve.encapsulate('172.31.31.1', 5000, inner, port=6081)
    assert pkt[IP].dst == '172.31.31.1'
    assert pkt[UDP].dport == 6081
    assert pkt[GENEVE].vni == 5000
    assert pkt[GENEVE].proto == geneve.GENEVE_PROTO_ETHERNET
    # Round-trip so the inner ICMP survives real dissection.
    rt = Ether(bytes(Ether() / pkt))
    assert rt.haslayer(ICMP)
    assert rt[GENEVE].payload[IP].dst == '10.123.123.1'


def test_encapsulate_default_port():
    inner = Ether() / IP(dst='10.0.0.1') / ICMP()
    pkt = geneve.encapsulate('172.31.31.1', 1, inner)
    assert pkt[UDP].dport == geneve.GENEVE_DEFAULT_PORT


def test_encapsulate_l3_proto_override():
    inner = IP(src='10.0.0.9', dst='10.0.0.1') / ICMP(type=8)
    pkt = geneve.encapsulate('172.31.31.1', 42, inner,
                             proto=geneve.GENEVE_PROTO_IPV4)
    assert pkt[GENEVE].proto == geneve.GENEVE_PROTO_IPV4
    rt = Ether(bytes(Ether() / pkt))
    assert rt[GENEVE].payload[IP].src == '10.0.0.9'


# --- Phase 2: poison_fdb frame shape -----------------------------------------

def test_poison_fdb_builds_gratuitous_arp(monkeypatch):
    sent = []
    monkeypatch.setattr(geneve, 'sendp', lambda pkt, **kw: sent.append(pkt))
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)

    n = geneve.poison_fdb('172.31.31.1', 5000, '02:de:ad:be:ef:01',
                          '10.123.123.66', 'eth0', port=6081, count=3, interval=0)
    assert n == 3
    assert len(sent) == 3
    rt = Ether(bytes(sent[0]))
    arp = rt[GENEVE].payload[ARP]
    assert arp.op == 2  # gratuitous / reply
    assert arp.hwsrc == '02:de:ad:be:ef:01'
    assert arp.psrc == '10.123.123.66'
    assert rt[GENEVE].payload[Ether].src == '02:de:ad:be:ef:01'
    assert rt[GENEVE].vni == 5000


def test_poison_fdb_broadcast_mac(monkeypatch):
    sent = []
    monkeypatch.setattr(geneve, 'sendp', lambda pkt, **kw: sent.append(pkt))
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)
    geneve.poison_fdb('172.31.31.1', 5000, geneve.BROADCAST_MAC,
                      '10.123.123.66', 'eth0', count=1, interval=0)
    rt = Ether(bytes(sent[0]))
    assert rt[GENEVE].payload[ARP].hwsrc == geneve.BROADCAST_MAC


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


def _encapsulated_icmp_reply(vni=5000, port=6081, icmp_id=0x1234,
                             dst_overlay='10.123.123.253',
                             reply_src='10.123.123.1', outer_src='172.31.31.1'):
    inner = (Ether(src='02:aa:bb:cc:dd:ee', dst='02:11:22:33:44:55') /
             IP(src=reply_src, dst=dst_overlay) /
             ICMP(type=0, id=icmp_id, seq=1))
    pkt = (IP(src=outer_src, dst='172.31.31.9') / UDP(sport=12345, dport=port) /
           GENEVE(vni=vni, proto=geneve.GENEVE_PROTO_ETHERNET) / inner)
    return Ether(bytes(Ether() / pkt))


def test_reach_overlay_confirms_on_echo_reply(monkeypatch):
    monkeypatch.setattr(geneve.random, 'randint', lambda a, b: 0x1234)
    reply = _encapsulated_icmp_reply(icmp_id=0x1234, dst_overlay='10.123.123.253')
    monkeypatch.setattr(geneve, 'AsyncSniffer', _FakeSniffer([reply]))
    monkeypatch.setattr(geneve, 'sendp', lambda *a, **kw: None)
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)

    res = geneve.reach_overlay('172.31.31.1', 5000, '10.123.123.1',
                               '10.123.123.253', 'eth0', port=6081,
                               src_mac='02:11:22:33:44:55', timeout=0,
                               resolve=False)
    assert res['reached'] is True
    assert res['reply_src_ip'] == '10.123.123.1'
    assert res['rtt_ms'] is not None


def test_reach_overlay_no_reply(monkeypatch):
    monkeypatch.setattr(geneve.random, 'randint', lambda a, b: 0x4321)
    monkeypatch.setattr(geneve, 'AsyncSniffer', _FakeSniffer([]))
    monkeypatch.setattr(geneve, 'sendp', lambda *a, **kw: None)
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)

    res = geneve.reach_overlay('172.31.31.1', 5000, '10.123.123.1',
                               '10.123.123.253', 'eth0', timeout=0, resolve=False)
    assert res['reached'] is False
    assert res['reply_src_ip'] is None


def test_reach_overlay_ignores_wrong_icmp_id(monkeypatch):
    monkeypatch.setattr(geneve.random, 'randint', lambda a, b: 0x1111)
    reply = _encapsulated_icmp_reply(icmp_id=0x9999, dst_overlay='10.123.123.253')
    monkeypatch.setattr(geneve, 'AsyncSniffer', _FakeSniffer([reply]))
    monkeypatch.setattr(geneve, 'sendp', lambda *a, **kw: None)
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)

    res = geneve.reach_overlay('172.31.31.1', 5000, '10.123.123.1',
                               '10.123.123.253', 'eth0', timeout=0, resolve=False)
    assert res['reached'] is False


# --- Phase 2: sniff_overlay --------------------------------------------------

def test_sniff_overlay_decodes_inner_frames(monkeypatch):
    frame = _encapsulated_icmp_reply(vni=5000)
    monkeypatch.setattr(geneve, 'AsyncSniffer', _FakeSniffer([frame]))
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)

    seen = geneve.sniff_overlay('172.31.31.1', 'eth0', port=6081, timeout=0, vni=5000)
    assert len(seen) == 1
    assert seen[0]['vni'] == 5000
    assert seen[0]['inner_src_ip'] == '10.123.123.1'
    assert seen[0]['eth_src'] == '02:aa:bb:cc:dd:ee'


def test_sniff_overlay_filters_by_vni(monkeypatch):
    frame = _encapsulated_icmp_reply(vni=5000)
    monkeypatch.setattr(geneve, 'AsyncSniffer', _FakeSniffer([frame]))
    monkeypatch.setattr(geneve._time, 'sleep', lambda *_: None)

    seen = geneve.sniff_overlay('172.31.31.1', 'eth0', timeout=0, vni=9999)
    assert seen == []


# --- Phase 3: kernel GENEVE plumbing -----------------------------------------

def test_geneve_interface_name():
    assert geneve.geneve_interface_name(5000) == 'gnv5000'
    assert geneve.geneve_interface_name('42') == 'gnv42'
    # 24-bit max still fits Linux's 15-char IFNAMSIZ limit.
    assert len(geneve.geneve_interface_name(16777215)) <= 15


def test_build_geneve_commands_full():
    cmds = geneve.build_geneve_commands(5000, '192.168.100.175',
                                        local_ip='10.123.123.66/24', port=6081)
    assert cmds[0] == ['ip', 'link', 'add', 'gnv5000', 'type', 'geneve',
                       'id', '5000', 'remote', '192.168.100.175',
                       'dstport', '6081', 'ttl', '64']
    assert cmds[1] == ['ip', 'link', 'set', 'gnv5000', 'up']
    assert cmds[2] == ['ip', 'addr', 'add', '10.123.123.66/24', 'dev', 'gnv5000']


def test_build_geneve_commands_without_local_ip():
    cmds = geneve.build_geneve_commands(7, '10.0.0.1')
    assert len(cmds) == 2  # no addr-add step
    assert all('addr' not in argv for argv in cmds)
    # GENEVE link is not bound to an underlay dev.
    assert 'dev' not in cmds[0]
    assert cmds[0][cmds[0].index('dstport') + 1] == '6081'


def test_build_geneve_commands_custom_name_and_port():
    cmds = geneve.build_geneve_commands(9000, '10.0.0.9', port=16081, name='ovl0')
    assert cmds[0][3] == 'ovl0'
    assert cmds[0][cmds[0].index('dstport') + 1] == '16081'
    assert cmds[1] == ['ip', 'link', 'set', 'ovl0', 'up']


def test_build_geneve_teardown_command():
    assert geneve.build_geneve_teardown_command('gnv5000') == ['ip', 'link', 'del', 'gnv5000']


def test_bring_up_geneve_runs_commands_in_order():
    calls = []
    name = geneve.bring_up_geneve(5000, '192.168.100.175',
                                  local_ip='10.123.123.66/24',
                                  runner=lambda argv: calls.append(argv))
    assert name == 'gnv5000'
    assert [c[:3] for c in calls] == [
        ['ip', 'link', 'add'],
        ['ip', 'link', 'set'],
        ['ip', 'addr', 'add'],
    ]


def test_bring_up_geneve_cleans_up_on_failure():
    calls = []

    def flaky(argv):
        calls.append(argv)
        if argv[:3] == ['ip', 'link', 'set']:
            raise RuntimeError('boom')

    with pytest.raises(RuntimeError):
        geneve.bring_up_geneve(5000, '10.0.0.1', runner=flaky)
    assert calls[-1] == ['ip', 'link', 'del', 'gnv5000']


def test_tear_down_geneve_returns_bool():
    assert geneve.tear_down_geneve('gnv5000', runner=lambda argv: None) is True

    def boom(argv):
        raise RuntimeError('no such device')
    assert geneve.tear_down_geneve('gnv5000', runner=boom) is False

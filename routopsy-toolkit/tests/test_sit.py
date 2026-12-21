from routopsy.protocols import sit
from scapy.all import IP, IPv6, ICMPv6EchoRequest, ICMPv6EchoReply


# --- encapsulation -----------------------------------------------------------

def test_encapsulate_wraps_inner_ipv6_in_outer_ipv4():
    inner = IPv6(src='2001:db8:31::66', dst='2001:db8:20::1') / ICMPv6EchoRequest()
    pkt = sit.encapsulate('172.31.31.2', inner)
    assert pkt[IP].dst == '172.31.31.2'             # outer -> endpoint
    assert pkt[IP].proto == sit.SIT_PROTO == 41     # 6in4
    # the inner IPv6 packet survives directly under the outer header (no shim)
    inner6 = pkt[IP].payload
    assert inner6.name == 'IPv6'
    assert inner6[IPv6].dst == '2001:db8:20::1'
    assert inner6[IPv6].src == '2001:db8:31::66'


def test_encapsulate_default_ttl():
    pkt = sit.encapsulate('1.1.1.1', IPv6(dst='2001:db8::2') / ICMPv6EchoRequest())
    assert pkt[IP].ttl == 64


# --- probe construction ------------------------------------------------------

def test_build_icmpv6_probe_shape():
    pkt, ident = sit.build_icmpv6_probe('172.31.31.2', '2001:db8:31::66',
                                        '2001:db8:20::1')
    assert pkt[IP].dst == '172.31.31.2'              # outer -> endpoint
    assert pkt[IP].proto == 41
    inner = pkt[IP].payload
    assert inner[IPv6].src == '2001:db8:31::66'      # reply routes back to us
    assert inner[IPv6].dst == '2001:db8:20::1'       # inner target behind endpoint
    assert inner.haslayer(ICMPv6EchoRequest)
    assert inner[ICMPv6EchoRequest].id == ident      # ident is the one returned


def test_build_icmpv6_probe_increments_seq():
    pkt, _ = sit.build_icmpv6_probe('1.1.1.1', '2001:db8::1', '2001:db8::2', seq=5)
    assert pkt[IP].payload[ICMPv6EchoRequest].seq == 5


# --- reply parsing -----------------------------------------------------------

def _echo_reply(src, dst, ident, seq=0):
    return IPv6(src=src, dst=dst) / ICMPv6EchoReply(id=ident, seq=seq)


def test_parse_echo_reply_matches_our_probe():
    reply = _echo_reply('2001:db8:20::1', '2001:db8:31::66', 0x1234)
    info = sit.parse_echo_reply(reply, '2001:db8:31::66',
                                inner_dst='2001:db8:20::1', ident=0x1234)
    assert info is not None
    assert info['responder'] == '2001:db8:20::1'
    assert info['id'] == 0x1234


def test_parse_echo_reply_rejects_wrong_dest():
    reply = _echo_reply('2001:db8:20::1', '2001:db8:99::9', 0x1234)
    assert sit.parse_echo_reply(reply, '2001:db8:31::66', ident=0x1234) is None


def test_parse_echo_reply_rejects_echo_request():
    # an echo *request* is not a reply to our probe
    req = IPv6(src='2001:db8:20::1', dst='2001:db8:31::66') / ICMPv6EchoRequest(id=0x1234)
    assert sit.parse_echo_reply(req, '2001:db8:31::66', ident=0x1234) is None


def test_parse_echo_reply_rejects_wrong_ident():
    reply = _echo_reply('2001:db8:20::1', '2001:db8:31::66', 0x0001)
    assert sit.parse_echo_reply(reply, '2001:db8:31::66', ident=0x9999) is None


# --- inner target selection --------------------------------------------------

def test_inner_probe_targets_slash64_is_just_first_host():
    # never enumerate a /64; the gateway/SVI at ::1 is the useful probe
    assert sit.inner_probe_targets('2001:db8:20::/64') == ['2001:db8:20::1']


def test_inner_probe_targets_small_prefix_first_and_last():
    assert sit.inner_probe_targets('2001:db8:20::/126') == \
        ['2001:db8:20::1', '2001:db8:20::2']


def test_inner_probe_targets_single_host():
    assert sit.inner_probe_targets('2001:db8:20::5/128') == ['2001:db8:20::5']


# --- scan --------------------------------------------------------------------

def test_scan_reports_hit_on_decapsulated_reply(monkeypatch):
    sent = []
    monkeypatch.setattr(sit, '_send', lambda pkt, iface, count=1: sent.append(pkt))

    class _FakeSniffer:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            ident = sent[0][ICMPv6EchoRequest].id
            return [_echo_reply('2001:db8:20::1', '2001:db8:31::66', ident)]

    monkeypatch.setattr(sit, 'AsyncSniffer', _FakeSniffer)
    monkeypatch.setattr(sit._time, 'sleep', lambda *_a, **_k: None)

    hits = sit.scan('172.31.31.2', ['2001:db8:20::1'], 'eth0',
                    inner_src='2001:db8:31::66', timeout=0)
    assert len(hits) == 1
    assert hits[0]['responder'] == '2001:db8:20::1'
    assert hits[0]['inner_target'] == '2001:db8:20::1'
    # every probe was 6in4 (proto 41) to the endpoint
    assert sent and sent[0][IP].dst == '172.31.31.2' and sent[0][IP].proto == 41


def test_scan_no_reply_returns_empty(monkeypatch):
    monkeypatch.setattr(sit, '_send', lambda pkt, iface, count=1: None)

    class _SilentSniffer:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return []

    monkeypatch.setattr(sit, 'AsyncSniffer', _SilentSniffer)
    monkeypatch.setattr(sit._time, 'sleep', lambda *_a, **_k: None)

    hits = sit.scan('172.31.31.2', ['2001:db8:20::1'], 'eth0',
                    inner_src='2001:db8:31::66', timeout=0)
    assert hits == []


def test_scan_without_ipv6_source_raises(monkeypatch):
    monkeypatch.setattr(sit, '_default_inner_src', lambda iface, inner_src=None: None)
    try:
        sit.scan('172.31.31.2', ['2001:db8:20::1'], 'eth0', timeout=0)
        assert False, 'expected RuntimeError when no IPv6 source'
    except RuntimeError:
        pass


# --- injection ---------------------------------------------------------------

def test_build_icmpv6_inner_shape():
    pkt, ident = sit.build_icmpv6_inner('2001:db8:31::66', '2001:db8:20::11', seq=2)
    assert pkt[IPv6].src == '2001:db8:31::66' and pkt[IPv6].dst == '2001:db8:20::11'
    assert pkt.haslayer(ICMPv6EchoRequest)
    assert pkt[ICMPv6EchoRequest].seq == 2 and pkt[ICMPv6EchoRequest].id == ident


def test_inject_sends_count_encapsulated_packets(monkeypatch):
    sent = []
    monkeypatch.setattr(sit, '_send', lambda pkt, iface, count=1: sent.append(pkt))
    res = sit.inject('172.31.31.2', '2001:db8:31::66', '2001:db8:20::11', 'eth0',
                     count=4, interval=0, listen=0)
    assert res['sent'] == 4 and len(sent) == 4
    for pkt in sent:
        assert pkt[IP].dst == '172.31.31.2' and pkt[IP].proto == 41
        inner = pkt[IP].payload
        assert inner[IPv6].src == '2001:db8:31::66'
        assert inner[IPv6].dst == '2001:db8:20::11'
    assert {pkt[ICMPv6EchoRequest].id for pkt in sent} == {res['ident']}
    assert [pkt[ICMPv6EchoRequest].seq for pkt in sent] == [0, 1, 2, 3]


def test_inject_no_listen_reports_no_replies(monkeypatch):
    monkeypatch.setattr(sit, '_send', lambda pkt, iface, count=1: None)
    res = sit.inject('172.31.31.2', '2001:db8:31::66', '2001:db8:20::11', 'eth0',
                     count=1, interval=0, listen=0)
    assert res['replies'] == []


# --- Phase 3: kernel 6in4/SIT netdev plumbing --------------------------------

def test_build_sit_tunnel_commands_basic():
    cmds = sit.build_sit_tunnel_commands('172.31.31.2', '172.31.31.66')
    assert cmds[0] == ['ip', 'tunnel', 'add', 'ropsit0', 'mode', 'sit',
                       'local', '172.31.31.66', 'remote', '172.31.31.2', 'ttl', '64']
    assert cmds[1] == ['ip', 'link', 'set', 'ropsit0', 'up']
    assert len(cmds) == 2  # no addr / routes


def test_build_sit_tunnel_commands_addr_routes_use_ipv6_and_src_pin():
    cmds = sit.build_sit_tunnel_commands(
        '172.31.31.2', '172.31.31.66', local_underlay6='2001:db8:31::66',
        inner_cidr='2001:db8:ff::66/64',
        routes=['2001:db8:20::1/128', '2001:db8:20::/64'], name='s1')
    assert cmds[0][:6] == ['ip', 'tunnel', 'add', 's1', 'mode', 'sit']
    # IPv6 address + routes go through `ip -6`
    assert ['ip', '-6', 'addr', 'add', '2001:db8:ff::66/64', 'dev', 's1'] in cmds
    # the inner route source is pinned to our underlay IPv6
    assert ['ip', '-6', 'route', 'add', '2001:db8:20::1/128', 'dev', 's1',
            'src', '2001:db8:31::66'] in cmds
    assert ['ip', '-6', 'route', 'add', '2001:db8:20::/64', 'dev', 's1',
            'src', '2001:db8:31::66'] in cmds


def test_build_sit_tunnel_commands_route_without_underlay6_has_no_src():
    cmds = sit.build_sit_tunnel_commands('1.1.1.1', '2.2.2.2',
                                         routes=['2001:db8:20::1/128'])
    assert ['ip', '-6', 'route', 'add', '2001:db8:20::1/128', 'dev', 'ropsit0'] in cmds


def test_build_sit_teardown_command():
    assert sit.build_sit_teardown_command() == ['ip', 'tunnel', 'del', 'ropsit0']
    assert sit.build_sit_teardown_command('s1') == ['ip', 'tunnel', 'del', 's1']


def test_bring_up_sit_runs_commands_in_order():
    ran = []
    name = sit.bring_up_sit('172.31.31.2', 'eth1', local_underlay='172.31.31.66',
                            local_underlay6='2001:db8:31::66',
                            inner_cidr='2001:db8:ff::66/64',
                            routes=['2001:db8:20::1/128'], runner=ran.append)
    assert name == 'ropsit0'
    assert ran[0][:6] == ['ip', 'tunnel', 'add', 'ropsit0', 'mode', 'sit']
    assert ran[-1] == ['ip', '-6', 'route', 'add', '2001:db8:20::1/128', 'dev',
                       'ropsit0', 'src', '2001:db8:31::66']


def test_bring_up_sit_cleans_up_on_failure():
    calls = []

    def flaky(argv):
        calls.append(argv)
        if argv[:2] == ['ip', 'link']:   # fail on the "set up" step
            raise RuntimeError('boom')

    try:
        sit.bring_up_sit('1.1.1.1', 'eth0', local_underlay='2.2.2.2',
                         local_underlay6='2001:db8:31::66', runner=flaky)
    except RuntimeError:
        pass
    assert ['ip', 'tunnel', 'del', 'ropsit0'] in calls


def test_tear_down_sit_true_false():
    assert sit.tear_down_sit('s1', runner=lambda argv: None) is True

    def boom(argv):
        raise RuntimeError('nope')

    assert sit.tear_down_sit('s1', runner=boom) is False


# --- outer-source spoofing (defeat tunnel-source validation) -----------------

def test_encapsulate_spoofs_outer_src():
    pkt = sit.encapsulate('172.31.31.2',
                          IPv6(dst='2001:db8::2') / ICMPv6EchoRequest(),
                          outer_src='172.31.31.99')
    assert pkt[IP].src == '172.31.31.99'            # outer (IPv4) source forged
    assert pkt[IP].dst == '172.31.31.2' and pkt[IP].proto == sit.SIT_PROTO


def test_build_icmpv6_probe_spoofs_outer_src():
    pkt, _ = sit.build_icmpv6_probe('172.31.31.2', '2001:db8:31::66',
                                    '2001:db8:20::1', outer_src='172.31.31.99')
    assert pkt[IP].src == '172.31.31.99'            # outer src = peer
    assert pkt[IPv6].src == '2001:db8:31::66'       # inner IPv6 src still ours


def test_inject_spoofs_outer_src(monkeypatch):
    sent = []
    monkeypatch.setattr(sit, '_send', lambda pkt, iface, count=1: sent.append(pkt))
    sit.inject('172.31.31.2', '2001:db8:31::66', '2001:db8:20::11', 'eth0',
               count=2, interval=0, listen=0, outer_src='172.31.31.99')
    assert sent and all(p[IP].src == '172.31.31.99' for p in sent)
    assert all(p[IPv6].src == '2001:db8:31::66' for p in sent)

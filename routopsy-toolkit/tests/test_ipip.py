from routopsy.protocols import ipip
from scapy.all import IP, ICMP


# --- encapsulation -----------------------------------------------------------

def test_encapsulate_wraps_inner_in_outer_ip():
    inner = IP(src='10.0.0.9', dst='10.20.20.11') / ICMP()
    pkt = ipip.encapsulate('172.31.31.2', inner)
    assert pkt[IP].dst == '172.31.31.2'              # outer -> endpoint
    assert pkt[IP].proto == ipip.IPIP_PROTO == 4     # IP-in-IP
    # the inner IP packet survives directly under the outer header (no shim)
    inner_ip = pkt[IP].payload
    assert inner_ip[IP].dst == '10.20.20.11'
    assert inner_ip[IP].src == '10.0.0.9'


def test_encapsulate_default_ttl():
    pkt = ipip.encapsulate('1.1.1.1', IP(dst='2.2.2.2') / ICMP())
    assert pkt[IP].ttl == 64


def test_encapsulate_has_no_gre_header():
    # IP-in-IP is bare: outer IP immediately followed by inner IP, no GRE.
    pkt = ipip.encapsulate('1.1.1.1', IP(dst='2.2.2.2') / ICMP())
    assert pkt[IP].payload.name == 'IP'


# --- probe construction ------------------------------------------------------

def test_build_icmp_probe_shape():
    pkt, ident = ipip.build_icmp_probe('172.31.31.2', '172.31.31.66', '10.20.20.1')
    assert pkt[IP].dst == '172.31.31.2'          # outer -> endpoint
    assert pkt[IP].proto == 4
    inner = pkt[IP].payload
    assert inner[IP].src == '172.31.31.66'       # reply routes back to us
    assert inner[IP].dst == '10.20.20.1'         # inner target behind endpoint
    assert inner[ICMP].type == 8                 # echo request
    assert inner[ICMP].id == ident               # ident is the one returned


def test_build_icmp_probe_increments_seq():
    pkt, _ = ipip.build_icmp_probe('1.1.1.1', '2.2.2.2', '3.3.3.3', seq=5)
    assert pkt[IP].payload[ICMP].seq == 5


# --- reply parsing -----------------------------------------------------------

def _echo_reply(src, dst, ident):
    return IP(src=src, dst=dst) / ICMP(type=0, id=ident, seq=0)


def test_parse_echo_reply_matches_our_probe():
    reply = _echo_reply('10.20.20.1', '172.31.31.66', 0x1234)
    info = ipip.parse_echo_reply(reply, '172.31.31.66',
                                 inner_dst='10.20.20.1', ident=0x1234)
    assert info is not None
    assert info['responder'] == '10.20.20.1'
    assert info['id'] == 0x1234


def test_parse_echo_reply_rejects_wrong_dest():
    # reply addressed to someone other than our inner source
    reply = _echo_reply('10.20.20.1', '9.9.9.9', 0x1234)
    assert ipip.parse_echo_reply(reply, '172.31.31.66', ident=0x1234) is None


def test_parse_echo_reply_rejects_echo_request():
    # an echo *request* (type 8) is not a reply to our probe
    req = IP(src='10.20.20.1', dst='172.31.31.66') / ICMP(type=8, id=0x1234)
    assert ipip.parse_echo_reply(req, '172.31.31.66', ident=0x1234) is None


def test_parse_echo_reply_rejects_wrong_ident():
    reply = _echo_reply('10.20.20.1', '172.31.31.66', 0x0001)
    assert ipip.parse_echo_reply(reply, '172.31.31.66', ident=0x9999) is None


# --- inner target selection --------------------------------------------------

def test_inner_probe_targets_picks_first_and_last():
    assert ipip.inner_probe_targets('10.20.20.0/24') == ['10.20.20.1', '10.20.20.254']


def test_inner_probe_targets_single_host():
    assert ipip.inner_probe_targets('10.20.20.5/32') == ['10.20.20.5']


# --- scan --------------------------------------------------------------------

def test_scan_reports_hit_on_decapsulated_reply(monkeypatch):
    # No real network: stub the send, and feed the sniffer a matching echo reply.
    sent = []
    monkeypatch.setattr(ipip, '_send', lambda pkt, iface, count=1: sent.append(pkt))

    captured = {}

    class _FakeSniffer:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            # one echo reply from the inner target back to our inner source
            ident = sent[0][IP].payload[ICMP].id
            return [_echo_reply('10.20.20.1', '172.31.31.66', ident)]

    monkeypatch.setattr(ipip, 'AsyncSniffer', _FakeSniffer)
    monkeypatch.setattr(ipip._time, 'sleep', lambda *_a, **_k: None)

    hits = ipip.scan('172.31.31.2', ['10.20.20.1'], 'eth0',
                     inner_src='172.31.31.66', timeout=0)
    assert len(hits) == 1
    assert hits[0]['responder'] == '10.20.20.1'
    assert hits[0]['inner_target'] == '10.20.20.1'
    # every probe was IP-in-IP to the endpoint
    assert sent and sent[0][IP].dst == '172.31.31.2' and sent[0][IP].proto == 4


def test_scan_no_reply_returns_empty(monkeypatch):
    monkeypatch.setattr(ipip, '_send', lambda pkt, iface, count=1: None)

    class _SilentSniffer:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return []

    monkeypatch.setattr(ipip, 'AsyncSniffer', _SilentSniffer)
    monkeypatch.setattr(ipip._time, 'sleep', lambda *_a, **_k: None)

    hits = ipip.scan('172.31.31.2', ['10.20.20.1', '10.20.20.254'], 'eth0',
                     inner_src='172.31.31.66', timeout=0)
    assert hits == []


# --- injection ---------------------------------------------------------------

def test_build_icmp_inner_shape():
    pkt, ident = ipip.build_icmp_inner('10.0.0.9', '10.20.20.11', seq=2)
    assert pkt[IP].src == '10.0.0.9' and pkt[IP].dst == '10.20.20.11'
    assert pkt[ICMP].type == 8 and pkt[ICMP].seq == 2 and pkt[ICMP].id == ident


def test_inject_sends_count_encapsulated_packets(monkeypatch):
    sent = []
    monkeypatch.setattr(ipip, '_send', lambda pkt, iface, count=1: sent.append(pkt))
    res = ipip.inject('172.31.31.2', '10.0.0.9', '10.20.20.11', 'eth0',
                      count=4, interval=0, listen=0)
    assert res['sent'] == 4 and len(sent) == 4
    # every packet is IP-in-IP to the endpoint carrying our spoofed inner src/dst
    for pkt in sent:
        assert pkt[IP].dst == '172.31.31.2' and pkt[IP].proto == 4
        inner = pkt[IP].payload
        assert inner[IP].src == '10.0.0.9' and inner[IP].dst == '10.20.20.11'
    # one ident for the whole run, sequence numbers increment
    assert {pkt[IP].payload[ICMP].id for pkt in sent} == {res['ident']}
    assert [pkt[IP].payload[ICMP].seq for pkt in sent] == [0, 1, 2, 3]


def test_inject_no_listen_reports_no_replies(monkeypatch):
    monkeypatch.setattr(ipip, '_send', lambda pkt, iface, count=1: None)
    res = ipip.inject('1.1.1.1', '2.2.2.2', '3.3.3.3', 'eth0', count=1,
                      interval=0, listen=0)
    assert res['replies'] == []


# --- Phase 3: kernel IP-in-IP netdev plumbing --------------------------------

def test_build_ipip_tunnel_commands_basic():
    cmds = ipip.build_ipip_tunnel_commands('172.31.31.2', '172.31.31.66')
    assert cmds[0] == ['ip', 'tunnel', 'add', 'ropipip0', 'mode', 'ipip',
                       'local', '172.31.31.66', 'remote', '172.31.31.2', 'ttl', '64']
    assert cmds[1] == ['ip', 'link', 'set', 'ropipip0', 'up']
    assert len(cmds) == 2  # no addr / routes


def test_build_ipip_tunnel_commands_addr_routes():
    cmds = ipip.build_ipip_tunnel_commands(
        '10.0.0.2', '10.0.0.66', inner_cidr='10.9.9.1/30',
        routes=['10.20.20.1/32', '10.20.20.0/24'], name='i1')
    assert cmds[0] == ['ip', 'tunnel', 'add', 'i1', 'mode', 'ipip',
                       'local', '10.0.0.66', 'remote', '10.0.0.2', 'ttl', '64']
    assert ['ip', 'addr', 'add', '10.9.9.1/30', 'dev', 'i1'] in cmds
    # routes pin the preferred source to our underlay IP so replies come back
    assert ['ip', 'route', 'add', '10.20.20.1/32', 'dev', 'i1', 'src', '10.0.0.66'] in cmds
    assert ['ip', 'route', 'add', '10.20.20.0/24', 'dev', 'i1', 'src', '10.0.0.66'] in cmds


def test_build_ipip_tunnel_commands_route_without_local_has_no_src():
    cmds = ipip.build_ipip_tunnel_commands('1.1.1.1', '', routes=['9.9.9.9/32'])
    assert ['ip', 'route', 'add', '9.9.9.9/32', 'dev', 'ropipip0'] in cmds


def test_build_ipip_teardown_command():
    assert ipip.build_ipip_teardown_command() == ['ip', 'tunnel', 'del', 'ropipip0']
    assert ipip.build_ipip_teardown_command('i1') == ['ip', 'tunnel', 'del', 'i1']


def test_bring_up_ipip_runs_commands_in_order():
    ran = []
    name = ipip.bring_up_ipip('172.31.31.2', 'eth1', local_underlay='172.31.31.66',
                              inner_cidr='10.9.9.1/30', routes=['10.20.20.1/32'],
                              runner=ran.append)
    assert name == 'ropipip0'
    assert ran[0][:4] == ['ip', 'tunnel', 'add', 'ropipip0']
    assert ran[-1] == ['ip', 'route', 'add', '10.20.20.1/32', 'dev', 'ropipip0',
                       'src', '172.31.31.66']


def test_bring_up_ipip_cleans_up_on_failure():
    calls = []

    def flaky(argv):
        calls.append(argv)
        if argv[:2] == ['ip', 'link']:   # fail on the "set up" step
            raise RuntimeError('boom')

    try:
        ipip.bring_up_ipip('1.1.1.1', 'eth0', local_underlay='2.2.2.2', runner=flaky)
    except RuntimeError:
        pass
    # a teardown was attempted after the failure
    assert ['ip', 'tunnel', 'del', 'ropipip0'] in calls


def test_tear_down_ipip_true_false():
    assert ipip.tear_down_ipip('i1', runner=lambda argv: None) is True

    def boom(argv):
        raise RuntimeError('nope')

    assert ipip.tear_down_ipip('i1', runner=boom) is False


# --- outer-source spoofing (defeat tunnel-source validation) -----------------

def test_encapsulate_spoofs_outer_src():
    pkt = ipip.encapsulate('172.31.31.2', IP(dst='2.2.2.2') / ICMP(),
                           outer_src='172.31.31.99')
    assert pkt[IP].src == '172.31.31.99'            # outer source forged
    assert pkt[IP].dst == '172.31.31.2' and pkt[IP].proto == ipip.IPIP_PROTO


def test_build_icmp_probe_spoofs_outer_src():
    pkt, _ = ipip.build_icmp_probe('172.31.31.2', '172.31.31.66', '10.20.20.1',
                                   outer_src='172.31.31.99')
    assert pkt[IP].src == '172.31.31.99'            # outer src = peer
    assert pkt[IP].payload[IP].src == '172.31.31.66'  # inner src still ours


def test_inject_spoofs_outer_src(monkeypatch):
    sent = []
    monkeypatch.setattr(ipip, '_send', lambda pkt, iface, count=1: sent.append(pkt))
    ipip.inject('172.31.31.2', '172.31.31.66', '10.20.20.11', 'eth0', count=2,
                interval=0, listen=0, outer_src='172.31.31.99')
    assert sent and all(p[IP].src == '172.31.31.99' for p in sent)
    assert all(p[IP].payload[IP].src == '172.31.31.66' for p in sent)

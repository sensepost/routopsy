from routopsy.protocols import gre
from scapy.all import IP, GRE, ICMP


# --- encapsulation -----------------------------------------------------------

def test_encapsulate_wraps_inner_in_gre():
    inner = IP(src='10.0.0.9', dst='10.20.20.11') / ICMP()
    pkt = gre.encapsulate('172.31.31.2', inner)
    assert pkt[IP].dst == '172.31.31.2'
    assert pkt[IP].proto == gre.GRE_PROTO == 47
    assert pkt.haslayer(GRE)
    # the inner packet survives under the GRE header
    assert pkt[GRE].payload[IP].dst == '10.20.20.11'
    assert pkt[GRE].payload[IP].src == '10.0.0.9'


def test_encapsulate_no_key_by_default():
    pkt = gre.encapsulate('1.1.1.1', IP(dst='2.2.2.2') / ICMP())
    assert pkt[GRE].key_present == 0


def test_encapsulate_sets_key():
    pkt = gre.encapsulate('1.1.1.1', IP(dst='2.2.2.2') / ICMP(), key=0xDEADBEEF)
    assert pkt[GRE].key_present == 1
    assert pkt[GRE].key == 0xDEADBEEF


def test_encapsulate_sets_seqnum():
    pkt = gre.encapsulate('1.1.1.1', IP(dst='2.2.2.2') / ICMP(), seqnum=7)
    assert pkt[GRE].seqnum_present == 1
    assert pkt[GRE].sequence_number == 7


# --- probe construction ------------------------------------------------------

def test_build_icmp_probe_shape():
    pkt, ident = gre.build_icmp_probe('172.31.31.2', '172.31.31.66', '10.20.20.1')
    assert pkt[IP].dst == '172.31.31.2'          # outer -> endpoint
    assert pkt.haslayer(GRE)
    inner = pkt[GRE].payload
    assert inner[IP].src == '172.31.31.66'       # reply routes back to us
    assert inner[IP].dst == '10.20.20.1'         # inner target behind endpoint
    assert inner[ICMP].type == 8                 # echo request
    assert inner[ICMP].id == ident               # ident is the one returned


def test_build_icmp_probe_with_key():
    pkt, _ = gre.build_icmp_probe('1.1.1.1', '2.2.2.2', '3.3.3.3', key=4242)
    assert pkt[GRE].key_present == 1 and pkt[GRE].key == 4242


# --- reply parsing -----------------------------------------------------------

def _echo_reply(src, dst, ident):
    return IP(src=src, dst=dst) / ICMP(type=0, id=ident, seq=0)


def test_parse_echo_reply_matches_our_probe():
    reply = _echo_reply('10.20.20.1', '172.31.31.66', 0x1234)
    info = gre.parse_echo_reply(reply, '172.31.31.66',
                                inner_dst='10.20.20.1', ident=0x1234)
    assert info is not None
    assert info['responder'] == '10.20.20.1'
    assert info['id'] == 0x1234


def test_parse_echo_reply_rejects_wrong_dest():
    # reply addressed to someone other than our inner source
    reply = _echo_reply('10.20.20.1', '9.9.9.9', 0x1234)
    assert gre.parse_echo_reply(reply, '172.31.31.66', ident=0x1234) is None


def test_parse_echo_reply_rejects_echo_request():
    # an echo *request* (type 8) is not a reply to our probe
    req = IP(src='10.20.20.1', dst='172.31.31.66') / ICMP(type=8, id=0x1234)
    assert gre.parse_echo_reply(req, '172.31.31.66', ident=0x1234) is None


def test_parse_echo_reply_rejects_wrong_ident():
    reply = _echo_reply('10.20.20.1', '172.31.31.66', 0x0001)
    assert gre.parse_echo_reply(reply, '172.31.31.66', ident=0x9999) is None


# --- inner target selection --------------------------------------------------

def test_inner_probe_targets_picks_first_and_last():
    assert gre.inner_probe_targets('10.20.20.0/24') == ['10.20.20.1', '10.20.20.254']


def test_inner_probe_targets_single_host():
    assert gre.inner_probe_targets('10.20.20.5/32') == ['10.20.20.5']

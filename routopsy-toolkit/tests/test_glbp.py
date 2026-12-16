"""Tests for the GLBP parser and packet crafter.

GLBP has no scapy layer, so Routopsy parses and builds it byte-by-byte. These
tests pin the on-the-wire layout (validated against tshark's GLBP dissector in
the containerlab GLBP lab) so it can't drift silently.
"""
import struct

from routopsy.protocols import glbp
from routopsy.protocols.glbp_packet import GLBP_PACKET


def _build_pdu(group=1, owner=b"\xaa\xbb\xcc\xdd\xee\xff", state=0x20,
               priority=100, hello=3000, hold=10000, vip=b"\x0a\x47\x47\x64",
               auth=None):
    header = struct.pack('B', 1) + struct.pack('B', 0) + struct.pack('>H', group) \
        + struct.pack('>H', 0) + owner
    hello_tlv = (
        struct.pack('B', 1) + struct.pack('B', 28) +
        struct.pack('B', 0) + struct.pack('B', state) +
        struct.pack('B', 0) + struct.pack('B', priority) +
        struct.pack('>H', 0) +
        struct.pack('>I', hello) + struct.pack('>I', hold) +
        struct.pack('>H', 0) + struct.pack('>H', 0) + struct.pack('>H', 0) +
        struct.pack('B', 1) + struct.pack('B', 4) + vip
    )
    pdu = header + hello_tlv
    if auth is not None:
        body = auth.encode() + b'\x00' * (8 - len(auth))
        auth_tlv = struct.pack('B', glbp.TLV_AUTH) + struct.pack('B', 4 + len(body)) \
            + struct.pack('B', 1) + struct.pack('B', 0) + body
        pdu += auth_tlv
    return pdu


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def test_parse_active_hello():
    parsed = glbp.parse_glbp(_build_pdu())
    assert parsed['group'] == 1
    assert parsed['owner_id'] == 'aa:bb:cc:dd:ee:ff'
    assert parsed['vg_state'] == glbp.GLBP_STATE_ACTIVE
    assert parsed['priority'] == 100
    assert parsed['hello_interval'] == 3000
    assert parsed['hold_interval'] == 10000
    assert parsed['virtual_ip'] == '10.71.71.100'
    assert parsed['authentication'] is None


def test_parse_cleartext_auth():
    parsed = glbp.parse_glbp(_build_pdu(auth='cisco'))
    assert parsed['authentication'] == 'cisco'


def test_parse_rejects_runt():
    assert glbp.parse_glbp(b'\x01\x00\x00\x01') is None
    assert glbp.parse_glbp(b'') is None
    assert glbp.parse_glbp(None) is None


def test_parse_tolerates_trailing_forwarder_tlv():
    # A GLBP packet can carry a type-2 (request/response) TLV after the hello;
    # the parser must skip it without choking and still read the hello.
    pdu = _build_pdu()
    reqresp = struct.pack('B', glbp.TLV_REQRESP) + struct.pack('B', 20) + b'\x00' * 18
    parsed = glbp.parse_glbp(pdu + reqresp)
    assert parsed['virtual_ip'] == '10.71.71.100'
    assert parsed['vg_state'] == glbp.GLBP_STATE_ACTIVE


# --------------------------------------------------------------------------- #
# Crafting
# --------------------------------------------------------------------------- #

def test_build_hello_tlv_is_28_bytes_and_round_trips():
    pkt = GLBP_PACKET()
    pkt.set_data('aa:bb:cc:dd:ee:ff', '10.71.71.2', '01:00:5e:00:00:66',
                 glbp.GLBP_MCAST_V4, 1, 'aa:bb:cc:dd:ee:ff',
                 glbp.GLBP_STATE_ACTIVE, 100, 3000, 10000, '10.71.71.100', None, True)

    tlv = glbp.build_hello_tlv(pkt, glbp.GLBP_MAX_PRIORITY)
    assert len(tlv) == 28
    assert tlv[0] == glbp.TLV_HELLO and tlv[1] == 28

    # Wrap the crafted TLV in a header and parse it back.
    header = struct.pack('B', 1) + struct.pack('B', 0) + struct.pack('>H', 1) \
        + struct.pack('>H', 0) + b'\x11\x22\x33\x44\x55\x66'
    parsed = glbp.parse_glbp(header + tlv)
    assert parsed['vg_state'] == glbp.GLBP_STATE_ACTIVE
    assert parsed['priority'] == glbp.GLBP_MAX_PRIORITY
    assert parsed['virtual_ip'] == '10.71.71.100'
    assert parsed['hello_interval'] == 3000


def _active_packet(authentication=None):
    pkt = GLBP_PACKET()
    pkt.set_data('aa:bb:cc:dd:ee:ff', '10.71.71.2', '01:00:5e:00:00:66',
                 glbp.GLBP_MCAST_V4, 1, 'aa:bb:cc:dd:ee:ff',
                 glbp.GLBP_STATE_ACTIVE, 100, 3000, 10000, '10.71.71.100',
                 authentication, True)
    return pkt


def _build_payload(pkt, priority, monkeypatch=None):
    # build_payload() stamps our interface MAC into the owner-id field, which
    # needs a real NIC; stub it so the test runs anywhere (incl. CI).
    orig = glbp._owner_id_bytes
    glbp._owner_id_bytes = lambda _iface: b'\x11\x22\x33\x44\x55\x66'
    try:
        return glbp.build_payload(pkt, priority)
    finally:
        glbp._owner_id_bytes = orig


def test_glbp_auth_password_selection():
    # No password anywhere -> nothing to echo.
    assert glbp.glbp_auth_password(_active_packet(None)) is None
    # Sniffed cleartext string is echoed back.
    assert glbp.glbp_auth_password(_active_packet('cisco')) == 'cisco'
    # MD5 marker is never a usable cleartext string.
    assert glbp.glbp_auth_password(_active_packet('<md5>')) is None


def test_build_auth_tlv_round_trips():
    tlv = glbp.build_auth_tlv('cisco')
    assert tlv[0] == glbp.TLV_AUTH
    assert tlv[1] == len(tlv)  # length covers the whole TLV
    # Wrap header + hello + this auth TLV and parse it back.
    pkt = _active_packet()
    pdu = (struct.pack('B', 1) + struct.pack('B', 0) + struct.pack('>H', 1)
           + struct.pack('>H', 0) + b'\x11\x22\x33\x44\x55\x66'
           + glbp.build_hello_tlv(pkt, glbp.GLBP_MAX_PRIORITY) + tlv)
    assert glbp.parse_glbp(pdu)['authentication'] == 'cisco'


def test_build_auth_tlv_pads_and_truncates():
    assert len(glbp.build_auth_tlv('')) == 4 + glbp.GLBP_AUTH_LEN
    assert len(glbp.build_auth_tlv('waytoolongpassword')) == 4 + glbp.GLBP_AUTH_LEN


def test_build_payload_echoes_sniffed_cleartext_auth():
    # A group with cleartext auth must get an auth TLV carrying the sniffed
    # password, or the real AVG drops our advert and the takeover fails.
    pkt = _active_packet(authentication='cisco')
    parsed = glbp.parse_glbp(_build_payload(pkt, glbp.GLBP_MAX_PRIORITY))
    assert parsed['vg_state'] == glbp.GLBP_STATE_ACTIVE
    assert parsed['priority'] == glbp.GLBP_MAX_PRIORITY
    assert parsed['authentication'] == 'cisco'


def test_build_payload_omits_auth_for_unauthenticated_group():
    pkt = _active_packet(authentication=None)
    assert glbp.parse_glbp(_build_payload(pkt, glbp.GLBP_MAX_PRIORITY))['authentication'] is None


def test_explicit_password_overrides_sniffed_auth():
    pkt = _active_packet(authentication='sniffed')
    saved = glbp.user_var.password
    glbp.user_var.password = 'override'
    try:
        parsed = glbp.parse_glbp(_build_payload(pkt, glbp.GLBP_MAX_PRIORITY))
    finally:
        glbp.user_var.password = saved
    assert parsed['authentication'] == 'override'


def test_state_constants_are_distinct():
    states = [glbp.GLBP_STATE_DISABLED, glbp.GLBP_STATE_INIT, glbp.GLBP_STATE_LISTEN,
              glbp.GLBP_STATE_SPEAK, glbp.GLBP_STATE_STANDBY, glbp.GLBP_STATE_ACTIVE]
    assert len(set(states)) == len(states)


# --------------------------------------------------------------------------- #
# Hello interval -> resend gap (ms always converted to seconds)
# --------------------------------------------------------------------------- #

def _pkt_with_hello(hello_ms):
    pkt = GLBP_PACKET()
    pkt.hello_interval = hello_ms
    return pkt


def test_hello_interval_default_is_three_seconds():
    assert glbp.hello_interval_seconds(_pkt_with_hello(3000)) == 3.0


def test_hello_interval_missing_falls_back_to_default():
    assert glbp.hello_interval_seconds(_pkt_with_hello(None)) == 3.0


def test_hello_interval_sub_second_is_not_treated_as_seconds():
    # Regression: 1000 ms must be 1.0 s, not a 1000 s resend gap.
    assert glbp.hello_interval_seconds(_pkt_with_hello(1000)) == 1.0
    assert glbp.hello_interval_seconds(_pkt_with_hello(50)) == 0.05

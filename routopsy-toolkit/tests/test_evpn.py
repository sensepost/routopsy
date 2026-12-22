"""EVPN control-plane recon unit tests.

The NLRI fixtures below are REAL bytes captured from FRRouting 10.7 on the
containerlab evpn/ lab (VNI 10100), so these tests pin the decoder to genuine
wire output, not assumptions.
"""

import socket
import struct

import pytest

from routopsy.protocols import evpn


# --- real captured EVPN NLRI values (route-type-specific part only) ----------

# Type-2 MAC-only (host1 aa:c1:ab:fa:da:4a behind leaf1 10.0.0.1, VNI 10100)
T2_MAC_ONLY = "00010a0000010002000000000000000000000000000030aac1abfada4a00002774"
# Type-2 MAC/IP with the host's IPv6 link-local
T2_MAC_IP = ("00010a0000010002000000000000000000000000000030aac1abfada4a80"
             "fe80000000000000a8c1abfffefada4a002774")
# Type-3 IMET from leaf1 (originating router 10.0.0.1)
T3_IMET = "00010a000001000200000000200a000001"
LEAF1_NH = "0a000001"  # 10.0.0.1


def _nlri(route_type, value_hex):
    """Frame a route-type-specific value into a full NLRI entry."""
    val = bytes.fromhex(value_hex)
    return bytes([route_type, len(val)]) + val


# --- RD decoding -------------------------------------------------------------

def test_decode_rd_type1_ipv4():
    # 0001 <ipv4=10.0.0.1> <2-byte 2>
    raw = bytes.fromhex("00010a0000010002")
    assert evpn.decode_rd(raw) == "10.0.0.1:2"


def test_decode_rd_type0_asn():
    raw = struct.pack("!HHI", 0, 65000, 100)
    assert evpn.decode_rd(raw) == "65000:100"


def test_decode_rd_type2_4byte_asn():
    raw = struct.pack("!HIH", 2, 4200000000, 7)
    assert evpn.decode_rd(raw) == "4200000000:7"


def test_decode_rd_bad_length_is_hex():
    assert evpn.decode_rd(b"\x01\x02") == "0102"


# --- label / VNI -------------------------------------------------------------

def test_decode_label_vni_direct():
    # FRR encodes VNI 10100 directly: 00 27 74
    assert evpn._decode_label(bytes.fromhex("002774")) == 10100


def test_decode_label_bad_length():
    assert evpn._decode_label(b"\x00\x27") is None


# --- Type-2 MAC/IP -----------------------------------------------------------

def test_parse_type2_mac_only():
    routes = evpn.parse_evpn_nlri(_nlri(2, T2_MAC_ONLY))
    assert len(routes) == 1
    r = routes[0]
    assert r["route_type"] == evpn.EVPN_RT_MAC_IP
    assert r["mac"] == "aa:c1:ab:fa:da:4a"
    assert r["ip"] == ""
    assert r["vni"] == 10100
    assert r["rd"] == "10.0.0.1:2"
    assert r["eth_tag"] == 0


def test_parse_type2_mac_ip_v6():
    routes = evpn.parse_evpn_nlri(_nlri(2, T2_MAC_IP))
    r = routes[0]
    assert r["mac"] == "aa:c1:ab:fa:da:4a"
    assert r["ip"] == "fe80::a8c1:abff:fefa:da4a"
    assert r["vni"] == 10100


def test_parse_type2_mac_ip_v4_synthetic():
    # Same shape but iplen=32 with an IPv4 host -- synthesize to cover v4 path.
    rd = "00010a0000010002"
    esi = "00" * 10
    ethtag = "00000000"
    body = rd + esi + ethtag + "30" + "aabbccddeeff" + "20" + socket.inet_aton(
        "10.100.100.11").hex() + "002774"
    routes = evpn.parse_evpn_nlri(_nlri(2, body))
    r = routes[0]
    assert r["mac"] == "aa:bb:cc:dd:ee:ff"
    assert r["ip"] == "10.100.100.11"
    assert r["vni"] == 10100


# --- Type-3 IMET -------------------------------------------------------------

def test_parse_type3_imet():
    routes = evpn.parse_evpn_nlri(_nlri(3, T3_IMET))
    r = routes[0]
    assert r["route_type"] == evpn.EVPN_RT_IMET
    assert r["orig_ip"] == "10.0.0.1"
    assert r["rd"] == "10.0.0.1:2"


def test_parse_multiple_nlri_in_one_run():
    blob = _nlri(2, T2_MAC_ONLY) + _nlri(3, T3_IMET)
    routes = evpn.parse_evpn_nlri(blob)
    assert [r["route_type"] for r in routes] == [2, 3]


def test_parse_unknown_route_type_kept_raw():
    blob = _nlri(4, "deadbeef")
    routes = evpn.parse_evpn_nlri(blob)
    assert routes[0]["route_type"] == 4
    assert routes[0]["raw"] == "deadbeef"


def test_parse_truncated_nlri_stops():
    # Claims length 20 but only 2 bytes follow -> stop cleanly, no crash.
    blob = bytes([2, 20, 0x00, 0x01])
    assert evpn.parse_evpn_nlri(blob) == []


# --- MP_REACH + UPDATE -------------------------------------------------------

def _mp_reach_value(next_hop_hex, *nlri_entries):
    afi_safi = struct.pack("!HB", evpn.AFI_L2VPN, evpn.SAFI_EVPN)
    nh = bytes.fromhex(next_hop_hex)
    return afi_safi + bytes([len(nh)]) + nh + b"\x00" + b"".join(nlri_entries)


def test_parse_mp_reach():
    val = _mp_reach_value(LEAF1_NH, _nlri(2, T2_MAC_ONLY), _nlri(3, T3_IMET))
    afi, safi, nh, routes = evpn.parse_mp_reach(val)
    assert (afi, safi) == (evpn.AFI_L2VPN, evpn.SAFI_EVPN)
    assert nh == "10.0.0.1"
    assert len(routes) == 2


def _update_body(*attrs):
    attr_bytes = b"".join(attrs)
    return struct.pack("!H", 0) + struct.pack("!H", len(attr_bytes)) + attr_bytes


def _mp_reach_attr(value):
    # optional (0x80), type 14, 1-byte length
    return bytes([0x80, evpn.BGP_ATTR_MP_REACH_NLRI, len(value)]) + value


def test_parse_update_returns_reach_events():
    val = _mp_reach_value(LEAF1_NH, _nlri(2, T2_MAC_ONLY))
    body = _update_body(_mp_reach_attr(val))
    events = evpn.parse_update(body)
    assert len(events) == 1
    kind, nh, routes = events[0]
    assert kind == "reach"
    assert nh == "10.0.0.1"
    assert routes[0]["mac"] == "aa:c1:ab:fa:da:4a"


def test_parse_update_ignores_non_evpn_attrs():
    # ORIGIN attribute (type 1) only -> no EVPN events.
    origin = bytes([0x40, 1, 1, 0])
    assert evpn.parse_update(_update_body(origin)) == []


# --- summarize ---------------------------------------------------------------

def test_summarize_builds_overlay_map():
    events = [
        ("reach", "10.0.0.1", evpn.parse_evpn_nlri(_nlri(2, T2_MAC_ONLY))),
        ("reach", "10.0.0.1", evpn.parse_evpn_nlri(_nlri(3, T3_IMET))),
        ("reach", "10.0.0.2", evpn.parse_evpn_nlri(
            _nlri(2, "00010a0000020002" + "00" * 10 + "00000000" + "30"
                  + "aac1ab741483" + "00" + "002774"))),
    ]
    overlay = evpn.summarize(events)
    assert overlay["vnis"] == [10100]
    assert "10.0.0.1" in overlay["vteps"] and "10.0.0.2" in overlay["vteps"]
    macs = {m["mac"]: m for m in overlay["macs"]}
    assert macs["aa:c1:ab:fa:da:4a"]["vtep"] == "10.0.0.1"
    assert macs["aa:c1:ab:74:14:83"]["vtep"] == "10.0.0.2"


def test_summarize_skips_zero_mac():
    events = [("reach", "10.0.0.1",
               evpn.parse_evpn_nlri(_nlri(2, "00010a0000010002" + "00" * 10
                                          + "00000000" + "30" + "000000000000"
                                          + "00" + "002774")))]
    assert evpn.summarize(events)["macs"] == []


# --- OPEN / KEEPALIVE framing ------------------------------------------------

def test_build_keepalive_is_19_byte_header():
    ka = evpn.build_keepalive()
    assert len(ka) == 19
    assert ka[:16] == evpn.BGP_MARKER
    assert struct.unpack("!HB", ka[16:19]) == (19, evpn.BGP_KEEPALIVE)


def test_build_open_announces_evpn_capability():
    msg = evpn.build_open(65000, "10.0.0.66")
    assert msg[:16] == evpn.BGP_MARKER
    total, mtype = struct.unpack("!HB", msg[16:19])
    assert mtype == evpn.BGP_OPEN
    assert total == len(msg)
    # version, my_as, holdtime
    version, my_as, hold = struct.unpack("!BHH", msg[19:24])
    assert version == 4 and my_as == 65000
    # the L2VPN/EVPN multiprotocol capability AFI/SAFI appears in the opt params
    assert struct.pack("!HBB", evpn.AFI_L2VPN, 0, evpn.SAFI_EVPN) in msg


def test_parse_open_hold_reads_negotiated_hold():
    # build_open frames the message; strip the 19-byte header to get the body.
    _, body = evpn.split_messages(evpn.build_open(65000, "10.0.0.1", hold_time=9))[0][0]
    assert evpn.parse_open_hold(body) == 9
    assert evpn.parse_open_hold(b"\x04\x00") is None


def test_build_open_four_byte_asn_uses_as_trans():
    msg = evpn.build_open(4200000000, "10.0.0.66")
    _, my_as, _ = struct.unpack("!BHH", msg[19:24])
    assert my_as == 23456  # AS_TRANS
    assert struct.pack("!I", 4200000000) in msg


# --- split_messages framing --------------------------------------------------

def test_split_messages_handles_partial_and_multiple():
    a = evpn.build_keepalive()
    b = evpn.build_open(65000, "10.0.0.66")
    msgs, rem = evpn.split_messages(a + b[:-3])
    assert [m[0] for m in msgs] == [evpn.BGP_KEEPALIVE]
    assert rem == b[:-3]
    msgs2, rem2 = evpn.split_messages(rem + b[-3:])
    assert [m[0] for m in msgs2] == [evpn.BGP_OPEN]
    assert rem2 == b""


# --- scan() with an injected fake socket -------------------------------------

class _FakeSock:
    def __init__(self, inbound):
        self._queue = list(inbound)
        self.sent = []
        self.closed = False

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, n):
        if self._queue:
            return self._queue.pop(0)
        return b""  # closed

    def settimeout(self, t):
        pass

    def close(self):
        self.closed = True


def test_scan_establishes_and_maps_overlay():
    peer_open = evpn.build_open(65000, "10.0.0.254")
    keepalive = evpn.build_keepalive()
    val = _mp_reach_value(LEAF1_NH, _nlri(2, T2_MAC_ONLY), _nlri(3, T3_IMET))
    update = evpn._frame(evpn.BGP_UPDATE, _update_body(_mp_reach_attr(val)))
    fake = _FakeSock([peer_open, keepalive, update, b""])

    captured = []
    result = evpn.scan("10.0.0.254", 65000, "10.0.0.66", listen=1,
                       connect=lambda *a, **k: fake,
                       progress=lambda kind, obj: captured.append(kind))

    assert result["established"] is True
    assert result["overlay"]["vnis"] == [10100]
    assert result["overlay"]["macs"][0]["mac"] == "aa:c1:ab:fa:da:4a"
    assert "established" in captured
    assert fake.closed is True
    # We advertised nothing beyond OPEN + KEEPALIVE(s): no UPDATE sent.
    assert all(not s[16:19].endswith(bytes([evpn.BGP_UPDATE])) for s in fake.sent)


# =============================================================================
# Phase 2 -- the inject side (encoders + the Type-2 MAC hijack)
#
# The encoders are the exact mirror of the Phase-1 decoder, so the strongest
# tests re-encode the SAME real FRR 10.7 bytes the decoder tests capture and
# assert byte-for-byte equality -- a genuine round-trip, not a self-consistent
# invention.
# =============================================================================

# --- RD / label / MAC encoding (mirror of the decoders) ----------------------

def test_encode_rd_type1_matches_real_bytes():
    assert evpn.encode_rd("10.0.0.1:2") == bytes.fromhex("00010a0000010002")


def test_encode_rd_roundtrips_all_types():
    for rd in ("10.0.0.1:2", "65000:100", "4200000000:7"):
        assert evpn.decode_rd(evpn.encode_rd(rd)) == rd


def test_encode_label_vni_direct():
    assert evpn.encode_label(10100) == bytes.fromhex("002774")
    assert evpn._decode_label(evpn.encode_label(10100)) == 10100


def test_encode_mac_roundtrips():
    assert evpn.encode_mac("aa:c1:ab:fa:da:4a") == bytes.fromhex("aac1abfada4a")


# --- Type-2 / Type-3 NLRI encoding: byte-identical to captured FRR output ----

def test_build_mac_only_nlri_matches_captured():
    built = evpn.build_mac_ip_nlri("10.0.0.1:2", "aa:c1:ab:fa:da:4a", 10100)
    assert built == _nlri(2, T2_MAC_ONLY)


def test_build_mac_ip_v6_nlri_matches_captured():
    built = evpn.build_mac_ip_nlri("10.0.0.1:2", "aa:c1:ab:fa:da:4a", 10100,
                                   ip="fe80::a8c1:abff:fefa:da4a")
    assert built == _nlri(2, T2_MAC_IP)


def test_build_imet_nlri_matches_captured():
    assert evpn.build_imet_nlri("10.0.0.1:2", "10.0.0.1") == _nlri(3, T3_IMET)


def test_build_mac_ip_nlri_roundtrips_through_decoder():
    built = evpn.build_mac_ip_nlri("10.0.0.2:5", "aa:bb:cc:dd:ee:ff", 20200,
                                   ip="10.100.100.50")
    r = evpn.parse_evpn_nlri(built)[0]
    assert r["mac"] == "aa:bb:cc:dd:ee:ff"
    assert r["ip"] == "10.100.100.50"
    assert r["vni"] == 20200
    assert r["rd"] == "10.0.0.2:5"


# --- extended communities ----------------------------------------------------

def test_ext_comm_route_target_auto_as_vni():
    # AS 65000, VNI 10100 -> 2-octet-AS RT: 00 02 | fde8 | 00002774
    assert evpn.ext_comm_route_target(65000, 10100) == \
        bytes.fromhex("0002fde800002774")


def test_ext_comm_encap_vxlan():
    assert evpn.ext_comm_encap_vxlan() == bytes.fromhex("030c000000000008")


def test_ext_comm_mac_mobility_sticky_and_seq():
    assert evpn.ext_comm_mac_mobility(5, sticky=True) == \
        bytes.fromhex("0600" + "01" + "00" + "00000005")
    assert evpn.ext_comm_mac_mobility(5, sticky=False)[2] == 0x00


# --- full UPDATE round-trip through the recon parser -------------------------

def test_build_update_parses_back_as_reach_event():
    nlri = evpn.build_mac_ip_nlri("10.0.0.66:2", "aa:c1:ab:fa:da:4a", 10100)
    rt = evpn.ext_comm_route_target(65000, 10100)
    msg = evpn.build_update("10.0.0.66", [nlri], ext_comms=(rt,))
    # msg is a framed BGP message; strip the 19-byte header to get the body.
    msgs, rem = evpn.split_messages(msg)
    assert rem == b"" and len(msgs) == 1
    mtype, body = msgs[0]
    assert mtype == evpn.BGP_UPDATE
    events = evpn.parse_update(body)
    assert len(events) == 1
    kind, nh, routes = events[0]
    assert kind == "reach"
    assert nh == "10.0.0.66"
    assert routes[0]["mac"] == "aa:c1:ab:fa:da:4a"
    assert routes[0]["vni"] == 10100


def test_build_hijack_updates_announces_vtep_then_poisons_mac():
    updates = evpn.build_hijack_updates(
        "aa:c1:ab:74:14:83", "10.0.0.66", 10100, 65000, "10.0.0.66:2")
    assert len(updates) == 2  # Type-3 IMET + Type-2 MAC

    def _routes_of(framed):
        (_mtype, body), _rem = evpn.split_messages(framed)[0][0], \
            evpn.split_messages(framed)[1]
        return evpn.parse_update(body)[0]

    # first update is the Type-3 registering the attacker as a VTEP
    assert _routes_of(updates[0])[2][0]["route_type"] == evpn.EVPN_RT_IMET
    # last update is the MAC poison, next-hop the attacker VTEP
    kind, nh, routes = _routes_of(updates[-1])
    assert nh == "10.0.0.66"
    assert routes[0]["route_type"] == evpn.EVPN_RT_MAC_IP
    assert routes[0]["mac"] == "aa:c1:ab:74:14:83"


def test_build_hijack_updates_no_vtep_announce_is_mac_only():
    updates = evpn.build_hijack_updates(
        "aa:c1:ab:74:14:83", "10.0.0.66", 10100, 65000, "10.0.0.66:2",
        announce_vtep=False)
    assert len(updates) == 1


# --- hijack() session with an injected fake socket ---------------------------

def test_hijack_establishes_then_injects_update():
    peer_open = evpn.build_open(65000, "10.0.0.254")
    keepalive = evpn.build_keepalive()
    fake = _FakeSock([peer_open, keepalive, b""])

    seen = []
    result = evpn.hijack(
        "10.0.0.254", 65000, "10.0.0.66", "aa:c1:ab:74:14:83", "10.0.0.66",
        10100, duration=1, connect=lambda *a, **k: fake,
        progress=lambda kind, obj: seen.append(kind))

    assert result["established"] is True
    assert result["advertised"] is True
    assert result["updates_sent"] == 2
    assert "advertised" in seen
    assert fake.closed is True
    # A real BGP UPDATE was put on the wire (unlike the receive-only scan).
    assert any(s[16:19].endswith(bytes([evpn.BGP_UPDATE])) for s in fake.sent)

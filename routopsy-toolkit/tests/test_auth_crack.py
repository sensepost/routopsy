"""Known-answer tests for the offline auth cracker.

Every fixture is a *real* authenticated packet captured from FRR in the
containerlab auth labs, with a key we set ourselves. A wrong digest
construction simply never matches, so these double as correctness tests for the
crypto.
"""
from routopsy import auth_crack


# --- OSPFv2 keyed-MD5 (message-digest-key 1 md5 ospfkey123) -----------------
OSPF_MD5_FRAME = (
    "01005e000005aac1abf3de9c080045c0005092f900000159278c0a0a1401"
    "e00000050201002c0a0a14010000000000000002000001106b1692f8"
    "ffffff00000102010000000400000000000000009396ff02dcfa1ea2"
    "1ce114f09e25c6ce"
)
OSPF_MD5_KEY = "ospfkey123"

# --- RIPv2 keyed-MD5 (key-chain cryptographic-algorithm md5, ripkey123) -----
RIP_MD5_FRAME = (
    "01005e000009aac1ab207525080045c0005c44ef400001111dac0a2c2c01e000"
    "0009020802080048697902020000ffff0003002c011400000002000000000000"
    "000000020000ac141400ffffff000000000000000001ffff0001ad34e2801b60"
    "35711fed569b0ef95335"
)
RIP_MD5_KEY = "ripkey123"

# --- BGP TCP-MD5 (neighbor ... password bgpkey123) --------------------------
BGP_MD5_FRAME = (
    "aac1ab5cee13aac1ab3f7a8f080045c00053bcbe4000010639b60a3737010a3737"
    "02ba2000b3723bad872712ab05a01801bc1370000001011312867a51cdd50cd796"
    "2ff78099180ca997ffffffffffffffffffffffffffffffff00170306090604"
)
BGP_MD5_KEY = "bgpkey123"

# --- HSRPv1 MD5 (standby authentication md5 key-string openwall) ------------
# Real capture from the openwall HSRP-MD5 test set (kholia/my-pcaps), speaker
# 172.16.40.10; the documented key for this group is "openwall".
HSRP_MD5_FRAME = (
    "01005e00000200000c07ac01080045c0004e00000000011104c3ac10280ae000"
    "000207c107c1003a94a5000010030a6401000000000000000000ac102801041c"
    "01000000ac10280a00000000117bda86cd987901693a3deff46e1051"
)
HSRP_MD5_KEY = "openwall"

# --- EIGRP MD5 (Cisco, key "password12345") ---------------------------------
# Real Cisco EIGRP hello from the kholia/my-pcaps EIGRP test set, speaker
# 172.16.12.1. The frame carries parameter/version TLVs after the auth TLV,
# which the MD5 does NOT cover -- a good regression against including them.
EIGRP_MD5_FRAME = (
    "01005e00000aaabbcc000a00080045c000640000000002581f67ac100c01e000"
    "000a020598e30000000000000000000000000000002a00020028000200100000"
    "00010000000000000000000000001a42aaf8ebe2f766100ea1fa05a5fa550001"
    "000c010001000000000f0004000805000300"
)
EIGRP_MD5_KEY = "password12345"

# --- IS-IS HMAC-MD5 (isis password md5 isiskey123), hello padding disabled --
ISIS_MD5_FRAME = (
    "0180c2000015aac1ab8f49b50040fefe03831b01001001000002000000000001000a"
    "003d40000000000000000a1136b8266ac76846f6d207dafd0eb12c11158101cc0104"
    "0349000084040a3c3c01"
)
ISIS_MD5_KEY = "isiskey123"


def _ospf_packet():
    from scapy.layers.l2 import Ether
    return Ether(bytes.fromhex(OSPF_MD5_FRAME))


def _rip_packet():
    from scapy.layers.l2 import Ether
    return Ether(bytes.fromhex(RIP_MD5_FRAME))


def _bgp_packet():
    from scapy.layers.l2 import Ether
    return Ether(bytes.fromhex(BGP_MD5_FRAME))


def _hsrp_packet():
    from scapy.layers.l2 import Ether
    return Ether(bytes.fromhex(HSRP_MD5_FRAME))


def _eigrp_packet():
    from scapy.layers.l2 import Ether
    return Ether(bytes.fromhex(EIGRP_MD5_FRAME))


def _isis_packet():
    from scapy.layers.l2 import Dot3     # 802.3 + LLC, not EthernetII
    return Dot3(bytes.fromhex(ISIS_MD5_FRAME))


# --------------------------------------------------------------------------- #
# OSPF
# --------------------------------------------------------------------------- #

def test_ospf_md5_challenge_is_extracted():
    (ch,) = auth_crack.extract_challenges(_ospf_packet())
    assert ch.protocol == "ospf"
    assert "MD5" in ch.algo_label
    assert len(ch.digest) == 16


def test_ospf_md5_correct_key_verifies_and_wrong_key_does_not():
    ch = auth_crack.extract_challenges(_ospf_packet())[0]
    assert ch.verify(OSPF_MD5_KEY) is True
    assert ch.verify("wrongkey") is False
    assert ch.verify("") is False


def test_ospf_md5_recovered_from_wordlist(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("cisco\npassword\n{}\nadmin\n".format(OSPF_MD5_KEY))
    (challenge, key), = auth_crack.crack_packets([_ospf_packet()], str(wl))
    assert key == OSPF_MD5_KEY


# --------------------------------------------------------------------------- #
# RIPv2 keyed-MD5
# --------------------------------------------------------------------------- #

def test_rip_md5_challenge_is_extracted():
    (ch,) = auth_crack.extract_challenges(_rip_packet())
    assert ch.protocol == "rip"
    assert ch.source_ip == "10.44.44.1"
    assert "MD5" in ch.algo_label
    assert len(ch.digest) == 16


def test_rip_md5_key_verifies():
    ch = auth_crack.extract_challenges(_rip_packet())[0]
    assert ch.verify(RIP_MD5_KEY) is True
    assert ch.verify("wrongkey") is False
    assert ch.verify("") is False


def test_rip_md5_recovered_from_wordlist(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("cisco\npassword\n{}\nadmin\n".format(RIP_MD5_KEY))
    (challenge, key), = auth_crack.crack_packets([_rip_packet()], str(wl))
    assert key == RIP_MD5_KEY


# --------------------------------------------------------------------------- #
# BGP TCP-MD5
# --------------------------------------------------------------------------- #

def test_bgp_md5_challenge_is_extracted():
    (ch,) = auth_crack.extract_challenges(_bgp_packet())
    assert ch.protocol == "bgp"
    assert ch.source_ip == "10.55.55.1"
    assert len(ch.digest) == 16


def test_bgp_md5_key_verifies():
    ch = auth_crack.extract_challenges(_bgp_packet())[0]
    assert ch.verify(BGP_MD5_KEY) is True
    assert ch.verify("nope") is False


def test_bgp_md5_recovered_from_wordlist(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("a\nb\n{}\nc\n".format(BGP_MD5_KEY))
    (challenge, key), = auth_crack.crack_packets([_bgp_packet()], str(wl))
    assert key == BGP_MD5_KEY


# --------------------------------------------------------------------------- #
# HSRPv1 MD5
# --------------------------------------------------------------------------- #

def test_hsrp_md5_challenge_is_extracted():
    (ch,) = auth_crack.extract_challenges(_hsrp_packet())
    assert ch.protocol == "hsrp"
    assert ch.source_ip == "172.16.40.10"
    assert "MD5" in ch.algo_label
    assert len(ch.digest) == 16


def test_hsrp_md5_key_verifies():
    ch = auth_crack.extract_challenges(_hsrp_packet())[0]
    assert ch.verify(HSRP_MD5_KEY) is True
    assert ch.verify("wrongkey") is False
    assert ch.verify("") is False


def test_hsrp_md5_recovered_from_wordlist(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("cisco\npassword\n{}\nadmin\n".format(HSRP_MD5_KEY))
    (challenge, key), = auth_crack.crack_packets([_hsrp_packet()], str(wl))
    assert key == HSRP_MD5_KEY


# --------------------------------------------------------------------------- #
# EIGRP MD5
# --------------------------------------------------------------------------- #

def test_eigrp_md5_challenge_is_extracted():
    (ch,) = auth_crack.extract_challenges(_eigrp_packet())
    assert ch.protocol == "eigrp"
    assert ch.source_ip == "172.16.12.1"
    assert "MD5" in ch.algo_label
    assert len(ch.digest) == 16


def test_eigrp_md5_key_verifies():
    ch = auth_crack.extract_challenges(_eigrp_packet())[0]
    assert ch.verify(EIGRP_MD5_KEY) is True
    assert ch.verify("wrongkey") is False
    assert ch.verify("") is False


def test_eigrp_md5_recovered_from_wordlist(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("cisco\npassword\n{}\nadmin\n".format(EIGRP_MD5_KEY))
    (challenge, key), = auth_crack.crack_packets([_eigrp_packet()], str(wl))
    assert key == EIGRP_MD5_KEY


# --------------------------------------------------------------------------- #
# IS-IS HMAC-MD5
# --------------------------------------------------------------------------- #

def test_isis_hmac_md5_challenge_is_extracted():
    (ch,) = auth_crack.extract_challenges(_isis_packet())
    assert ch.protocol == "isis"
    assert "HMAC-MD5" in ch.algo_label
    assert len(ch.digest) == 16


def test_isis_hmac_md5_key_verifies():
    ch = auth_crack.extract_challenges(_isis_packet())[0]
    assert ch.verify(ISIS_MD5_KEY) is True
    assert ch.verify("wrong") is False


def test_isis_hmac_md5_recovered_from_wordlist(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("one\ntwo\n{}\n".format(ISIS_MD5_KEY))
    (challenge, key), = auth_crack.crack_packets([_isis_packet()], str(wl))
    assert key == ISIS_MD5_KEY


# --------------------------------------------------------------------------- #
# Dedup + negative
# --------------------------------------------------------------------------- #

def test_one_challenge_per_speaker():
    # Two BGP segments from the same peer collapse to a single crack.
    results = auth_crack.crack_packets([_bgp_packet(), _bgp_packet()], _devnull())
    assert len(results) == 1


def test_non_auth_packet_yields_no_challenges():
    from scapy.layers.l2 import Ether
    from scapy.layers.inet import IP, UDP
    assert auth_crack.extract_challenges(Ether() / IP() / UDP()) == []


# --------------------------------------------------------------------------- #
# John the Ripper export
# --------------------------------------------------------------------------- #

def _john_for(packet):
    return auth_crack.extract_challenges(packet)[0].john


def test_john_lines_use_the_right_format_tag():
    assert _john_for(_ospf_packet()).startswith("$netmd5$")
    assert _john_for(_rip_packet()).startswith("$netmd5$")
    assert _john_for(_bgp_packet()).startswith("$tcpmd5$")
    assert _john_for(_hsrp_packet()).startswith("$hsrp$")
    assert _john_for(_eigrp_packet()).startswith("$eigrp$2$")


def test_john_line_embeds_the_observed_digest():
    # The hash half of every line is the digest seen on the wire.
    for pkt in (_ospf_packet(), _rip_packet(), _bgp_packet(),
                _hsrp_packet(), _eigrp_packet()):
        ch = auth_crack.extract_challenges(pkt)[0]
        assert ch.john.rsplit("$", 1)[-1] == ch.digest.hex()


def test_isis_has_no_john_line():
    # IS-IS HMAC-MD5 has no John format, so it must not be exported.
    assert auth_crack.extract_challenges(_isis_packet())[0].john is None


def test_export_john_dedupes_and_skips_isis():
    packets = [_ospf_packet(), _bgp_packet(), _bgp_packet(),
               _hsrp_packet(), _isis_packet()]
    lines = auth_crack.export_john(packets)
    # ospf + bgp (deduped to one) + hsrp = 3; IS-IS excluded.
    assert len(lines) == 3
    assert not any(ln.startswith("$isis") for ln in lines)


def _devnull():
    import os
    return os.devnull

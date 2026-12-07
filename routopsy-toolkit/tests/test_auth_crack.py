"""Known-answer tests for the offline auth cracker.

The fixtures are *real* authenticated packets captured from FRR in the
containerlab auth labs, with keys we set ourselves. A wrong digest construction
simply never matches, so these double as correctness tests for the crypto.
"""
import auth_crack


# A real MD5-authenticated OSPFv2 hello captured from FRR (message-digest-key
# 1 md5 ospfkey123). Full Ethernet frame, hex. authtype 2, key-id 1.
OSPF_MD5_FRAME = (
    "01005e000005aac1abf3de9c080045c0005092f900000159278c0a0a1401"
    "e00000050201002c0a0a14010000000000000002000001106b1692f8"
    "ffffff00000102010000000400000000000000009396ff02dcfa1ea2"
    "1ce114f09e25c6ce"
)
OSPF_MD5_KEY = "ospfkey123"


def _ospf_packet():
    from scapy.layers.l2 import Ether
    return Ether(bytes.fromhex(OSPF_MD5_FRAME))


def test_ospf_md5_challenge_is_extracted():
    challenges = auth_crack.extract_challenges(_ospf_packet())
    assert len(challenges) == 1
    ch = challenges[0]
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
    results = auth_crack.crack_packets([_ospf_packet()], str(wl))
    assert len(results) == 1
    challenge, key = results[0]
    assert key == OSPF_MD5_KEY


def test_ospf_md5_not_in_wordlist_returns_none(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("cisco\npassword\nadmin\n")
    (challenge, key), = auth_crack.crack_packets([_ospf_packet()], str(wl))
    assert key is None
    # A John line must still be offered for offline/GPU cracking.
    assert challenge.john.startswith("$netmd5$")


def test_non_auth_packet_yields_no_challenges():
    from scapy.layers.l2 import Ether
    from scapy.layers.inet import IP, UDP
    assert auth_crack.extract_challenges(Ether() / IP() / UDP()) == []

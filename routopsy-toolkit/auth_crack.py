"""Offline cracking of routing / FHRP authentication captured off the wire.

Routopsy's scanner finds *unauthenticated* speakers. This module handles the
other case: an authenticated speaker whose key we do not yet have. We take the
authenticated packets (captured live on ``--interface`` or read from a
``--pcap``), recompute each protocol's keyed digest for every word in a
``--wordlist``, and recover the key. Recovering it is not just trophy-hunting:
with the key, Routopsy can inject into the authenticated session that it would
otherwise have to skip (e.g. HSRP/OSPF/BGP with MD5).

Design
------
Each protocol contributes an *extractor* ``_<proto>_challenges(packet) -> list``
that turns a scapy packet into zero or more :class:`AuthChallenge` objects. A
challenge carries:

* ``digest``   -- the authentication value observed on the wire (bytes), and
* ``compute``  -- a closure ``key:str -> bytes`` that recomputes that value for a
  candidate key, capturing whatever packet bytes / offsets the construction
  needs.

Cracking is then protocol-agnostic: for each word, call ``challenge.verify(word)``
until one matches. Each challenge can also emit a John the Ripper line so the
heavy lifting can run on a GPU rig instead of in-tool.

Every construction here is validated against a real captured packet from the
containerlab auth labs before it is trusted -- the digests are unforgiving, so a
wrong offset simply never cracks.
"""

import hashlib
import hmac

# Protocol dissectors must be bound BEFORE any packet is read, or scapy parses
# the payload as Raw and the extractors never see the protocol layer. Loading
# the contribs here (at import) guarantees the bindings exist as long as
# auth_crack is imported before the pcap read / live sniff.
try:
    from scapy.all import load_contrib
    load_contrib("ospf")
    load_contrib("eigrp")
except Exception:
    pass


class AuthChallenge:
    """One crackable authentication value captured from one packet."""

    def __init__(self, protocol, source_ip, algo_label, digest, compute,
                 john=None, description=""):
        self.protocol = protocol          # 'ospf', 'rip', 'eigrp', 'isis', 'hsrp', 'bgp'
        self.source_ip = source_ip
        self.algo_label = algo_label      # human label, e.g. 'OSPFv2 keyed-MD5'
        self.digest = digest              # bytes: the value observed on the wire
        self._compute = compute           # key:str -> bytes
        self.john = john                  # John the Ripper line, or None
        self.description = description

    def verify(self, key):
        """True if ``key`` reproduces the observed digest (constant-time compare)."""
        try:
            return hmac.compare_digest(self._compute(key), self.digest)
        except Exception:
            # A malformed word (bad encoding, etc.) is just a non-match.
            return False

    def __repr__(self):
        return "<AuthChallenge {} {} {}>".format(
            self.protocol, self.source_ip, self.algo_label)


# --------------------------------------------------------------------------- #
# Per-protocol extractors
# --------------------------------------------------------------------------- #

def _ip_src(packet):
    try:
        from scapy.layers.inet import IP
        if packet.haslayer(IP):
            return packet[IP].src
    except Exception:
        pass
    return "?"


def _ospf_challenges(packet):
    """OSPFv2 cryptographic authentication (RFC 2328, Appendix D.3).

    authtype 2 = keyed-MD5: a 16-byte MD5 digest is appended *after* the OSPF
    packet (header.len bytes). The digest is::

        MD5( ospf_packet[0:header.len]  ||  key_padded_to_16_bytes )

    authtype 1 (cleartext) needs no cracking -- the password is on the wire; we
    skip it here and let the scanner report it.
    """
    try:
        from scapy.contrib.ospf import OSPF_Hdr
    except Exception:
        return []
    if not packet.haslayer(OSPF_Hdr):
        return []
    o = packet[OSPF_Hdr]
    if getattr(o, "authtype", None) != 2:
        return []
    raw = bytes(o)
    hlen = o.len
    digest = raw[hlen:hlen + 16]
    if len(digest) != 16:
        return []
    message = raw[:hlen]

    def compute(key):
        kb = key.encode("utf-8", "ignore")
        return hashlib.md5(message + kb.ljust(16, b"\x00")[:16]).digest()

    john = "$netmd5$" + message.hex() + "$" + digest.hex()
    return [AuthChallenge(
        "ospf", _ip_src(packet), "OSPFv2 keyed-MD5 (RFC 2328-D)",
        digest, compute, john,
        "key-id {}, seq {}".format(o.keyid, o.seq))]


# Registry of extractors. Protocols are added here as each is implemented and
# validated against a real capture.
_EXTRACTORS = [
    _ospf_challenges,
]


def extract_challenges(packet):
    """All crackable auth challenges contained in one scapy packet."""
    out = []
    for extractor in _EXTRACTORS:
        try:
            out.extend(extractor(packet))
        except Exception:
            # One malformed/unexpected packet must not abort the whole capture.
            continue
    return out


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def _dedupe(challenges):
    """Collapse identical challenges (same protocol, source, digest)."""
    seen = set()
    unique = []
    for c in challenges:
        fingerprint = (c.protocol, c.source_ip, bytes(c.digest))
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        unique.append(c)
    return unique


def crack_challenge(challenge, words):
    """Return the first word in ``words`` that satisfies ``challenge``, else None."""
    for word in words:
        if challenge.verify(word):
            return word
    return None


def iter_words(wordlist_path):
    """Yield candidate keys from a wordlist file (utf-8, latin-1 fallback)."""
    with open(wordlist_path, "rb") as fh:
        for raw in fh:
            word = raw.rstrip(b"\r\n")
            if not word:
                continue
            try:
                yield word.decode("utf-8")
            except UnicodeDecodeError:
                yield word.decode("latin-1")


def crack_packets(packets, wordlist_path):
    """Crack every auth challenge found in ``packets`` using ``wordlist_path``.

    Returns a list of ``(challenge, recovered_key_or_None)`` tuples. The wordlist
    is streamed once per challenge so memory stays flat for large lists.
    """
    challenges = _dedupe(
        [c for p in packets for c in extract_challenges(p)])
    results = []
    for challenge in challenges:
        recovered = crack_challenge(challenge, iter_words(wordlist_path))
        results.append((challenge, recovered))
    return results

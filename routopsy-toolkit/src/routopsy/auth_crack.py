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
import struct

# Protocol dissectors must be bound BEFORE any packet is read, or scapy parses
# the payload as Raw and the extractors never see the protocol layer. Loading
# the contribs here (at import) guarantees the bindings exist as long as
# auth_crack is imported before the pcap read / live sniff.
try:
    from scapy.all import load_contrib
    load_contrib("ospf")
    load_contrib("eigrp")
    load_contrib("isis")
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
# John the Ripper hash export
# --------------------------------------------------------------------------- #
# Each keyed-MD5 / HMAC construction maps onto a John the Ripper "jumbo" format
# so the recovered challenges can be handed to a GPU rig. The salt bytes here
# are exactly what each format hashes before the key, so the lines reproduce
# the formats' own self-test vectors. (IS-IS HMAC-MD5 has no JtR format, so
# those challenges simply carry no John line.)

def _john_netmd5(salt, digest):
    # net-md5: OSPFv2 / RIPv2 keyed-MD5, key zero-padded to 16 bytes.
    return "$netmd5$" + salt.hex() + "$" + digest.hex()


def _john_tcpmd5(salt, digest):
    # tcp-md5: BGP TCP-MD5 signature (RFC 2385).
    return "$tcpmd5$" + salt.hex() + "$" + digest.hex()


def _john_hsrp(salt, digest):
    # hsrp: HSRPv1 MD5 (salt is the 50-byte payload with the digest zeroed).
    return "$hsrp$" + salt.hex() + "$" + digest.hex()


def _john_eigrp(salt, digest):
    # eigrp: algo 2 = MD5, have_extra_salt = 0 ("x" placeholder), no IP.
    return "$eigrp$2$" + salt.hex() + "$0$x$" + digest.hex()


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

    return [AuthChallenge(
        "ospf", _ip_src(packet), "OSPFv2 keyed-MD5 (RFC 2328-D)",
        digest, compute, _john_netmd5(message, digest),
        "key-id {}, seq {}".format(o.keyid, o.seq))]


def _rip_challenges(packet):
    """RIPv2 keyed-MD5 authentication (RFC 2082).

    An MD5-authenticated RIPv2 datagram carries an authentication header as its
    first entry (AFI 0xFFFF, auth-type 0x0003) and a 16-byte MD5 digest in a
    trailer (AFI 0xFFFF, auth-type 0x0001) at the very end of the UDP payload.
    The digest is computed by first substituting the key (padded to 16 bytes)
    into the trailer's digest field, then MD5-ing the whole datagram::

        MD5( rip_datagram[:-16]  ||  key_padded_to_16_bytes )

    Validated against real FRR RIPv2 responses captured in the auth lab.
    """
    try:
        from scapy.layers.inet import UDP
    except Exception:
        return []
    if not packet.haslayer(UDP):
        return []
    udp = packet[UDP]
    if 520 not in (udp.sport, udp.dport):
        return []
    payload = bytes(udp.payload)
    # command (1=request, 2=response), version 2, then the auth header entry:
    # AFI 0xFFFF, auth-type 0x0003 (keyed MD5). Need room for the 16-byte trailer.
    if len(payload) < 24 + 20:
        return []
    if payload[1] != 2:                       # RIP version 2
        return []
    if payload[4:6] != b"\xff\xff" or payload[6:8] != b"\x00\x03":
        return []
    digest = payload[-16:]
    if len(digest) != 16:
        return []
    message = payload[:-16]
    key_id = payload[9]

    def compute(key):
        kb = key.encode("utf-8", "ignore")
        return hashlib.md5(message + kb.ljust(16, b"\x00")[:16]).digest()

    return [AuthChallenge(
        "rip", _ip_src(packet), "RIPv2 keyed-MD5 (RFC 2082)",
        digest, compute, _john_netmd5(message, digest),
        "key-id {}".format(key_id))]


def _bgp_challenges(packet):
    """BGP TCP-MD5 signature (RFC 2385, TCP option kind 19).

    Every segment of an MD5-protected BGP session carries an 18-byte option
    (kind 19, len 18, 16-byte digest)::

        MD5( tcp_pseudo_header || tcp_header[:20] (checksum zeroed)
             || segment_data || key )

    where the pseudo-header's TCP length counts header+options+data. The key is
    appended as-is (no padding). Validated against real FRR BGP segments.
    """
    try:
        from scapy.layers.inet import IP, TCP
    except Exception:
        return []
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return []
    raw = bytes(packet[TCP])
    if len(raw) < 20:
        return []
    data_off = (raw[12] >> 4) * 4
    if data_off < 20 or data_off > len(raw):
        return []
    # Walk the TCP options for kind 19 (MD5 signature).
    opts = raw[20:data_off]
    i = 0
    digest = None
    while i < len(opts):
        kind = opts[i]
        if kind == 0:          # End of options
            break
        if kind == 1:          # NOP
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        length = opts[i + 1]
        if length < 2:
            break
        if kind == 19 and length == 18:
            digest = opts[i + 2:i + 18]
            break
        i += length
    if digest is None or len(digest) != 16:
        return []

    ip = packet[IP]
    data = raw[data_off:]
    hdr20 = bytearray(raw[:20])
    hdr20[16] = 0              # zero the TCP checksum
    hdr20[17] = 0
    try:
        src = bytes(int(x) for x in ip.src.split("."))
        dst = bytes(int(x) for x in ip.dst.split("."))
    except (ValueError, AttributeError):
        return []
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, len(raw))
    message = pseudo + bytes(hdr20) + data

    def compute(key):
        return hashlib.md5(message + key.encode("utf-8", "ignore")).digest()

    return [AuthChallenge(
        "bgp", ip.src, "BGP TCP-MD5 (RFC 2385)",
        digest, compute, _john_tcpmd5(message, digest),
        "{} -> {}".format(ip.src, ip.dst))]


def _hsrp_md5_block(key_bytes):
    """First MD5 block for the RFC 1828 keyed construction HSRP uses.

    The key is laid into a single 64-byte MD5 block, padded exactly as if the
    key alone were the whole message (0x80 terminator, bit-length at offset 56).
    Feeding this block, then the salt, then the key again, and finalising
    reproduces ``MD5( key_block || salt || key )``.
    """
    block = bytearray(64)
    block[:len(key_bytes)] = key_bytes
    block[len(key_bytes)] = 0x80
    struct.pack_into("<I", block, 56, len(key_bytes) * 8)
    return bytes(block)


def _hsrp_challenges(packet):
    """HSRPv1 MD5 authentication (Cisco, RFC 1828 keyed-MD5).

    A router with ``standby authentication md5`` appends an MD5 authentication
    TLV (type 4, length 28) after the 20-byte HSRPv1 hello, carrying a 16-byte
    digest. The digest is keyed-MD5 (RFC 1828) over the 50-byte HSRP payload
    with its own digest field zeroed::

        salt   = hsrp_payload[:50] with bytes [34:50] (the digest) zeroed
        digest = MD5( key_block(key) || salt || key )

    where ``key_block`` is the key in a single padded 64-byte MD5 block. The key
    must fit a single block (<= 55 bytes), matching Cisco / John the Ripper.
    Validated against the openwall HSRP-MD5 capture (key "openwall").
    """
    try:
        from scapy.layers.inet import UDP
    except Exception:
        return []
    if not packet.haslayer(UDP):
        return []
    udp = packet[UDP]
    if 1985 not in (udp.sport, udp.dport):     # HSRPv1 is UDP/1985
        return []
    payload = bytes(udp.payload)
    if len(payload) < 20 or payload[0] != 0:   # version 0 = HSRPv1
        return []
    # Scan the TLVs after the 20-byte hello for the MD5 auth TLV (type 4,
    # length 28): type(1) len(1) algo(1) pad(1) flags(2) ip(4) keyid(4) md5(16).
    i = 20
    md5_off = None
    while i + 2 <= len(payload):
        ttype, tlen = payload[i], payload[i + 1]
        if ttype == 4 and tlen == 28:
            md5_off = i
            break
        if tlen == 0:
            break
        i += 2 + tlen
    if md5_off is None or md5_off + 30 > len(payload):
        return []
    dig_off = md5_off + 14                      # skip type,len,algo,pad,flags,ip,keyid
    digest = payload[dig_off:dig_off + 16]
    if len(digest) != 16:
        return []
    key_id = struct.unpack("!I", payload[md5_off + 10:md5_off + 14])[0]

    salt = bytearray(payload[:md5_off + 30])
    for k in range(dig_off, dig_off + 16):
        salt[k] = 0
    salt = bytes(salt)

    def compute(key):
        kb = key.encode("utf-8", "ignore")
        if len(kb) > 55:                        # will not fit one MD5 block
            return b""
        return hashlib.md5(_hsrp_md5_block(kb) + salt + kb).digest()

    return [AuthChallenge(
        "hsrp", _ip_src(packet), "HSRPv1 MD5 (RFC 1828 keyed-MD5)",
        digest, compute, _john_hsrp(salt, digest),
        "key-id {}".format(key_id))]


def _eigrp_challenges(packet):
    """EIGRP MD5 authentication (Cisco, IP protocol 88).

    An EIGRP packet with MD5 authentication carries an Authentication TLV
    (type 0x0002, auth-type 0x0002 = MD5) whose last 16 bytes are the digest.
    Cisco computes it as plain keyed-MD5 over the packet header and the
    authentication TLV (up to the digest field), with the key spliced in where
    the digest sits::

        salt   = eigrp_packet[:digest_off], EIGRP header checksum zeroed
        digest = MD5( salt || key || zeropad(key, 16) )

    where the key is zero-padded up to a minimum of 16 bytes (longer keys are
    used as-is). TLVs that follow the authentication TLV (hello parameters,
    software version, routes) are *not* covered -- confirmed by real captures
    whose on-wire digest matches the construction above despite trailing TLVs
    being present. Construction verified against John the Ripper's
    eigrp_fmt_plug known-answer vectors and two real Cisco EIGRP captures
    (key "password12345").
    """
    try:
        from scapy.layers.inet import IP
    except Exception:
        return []
    if not packet.haslayer(IP):
        return []
    ip = packet[IP]
    if getattr(ip, "proto", None) != 88:        # 88 = EIGRP
        return []
    payload = bytes(ip.payload)
    if len(payload) < 20 or payload[0] != 2:    # EIGRP version 2
        return []
    # Walk the TLVs after the 20-byte header for the authentication TLV.
    i = 20
    auth_off = auth_len = None
    while i + 4 <= len(payload):
        ttype = (payload[i] << 8) | payload[i + 1]
        tlen = (payload[i + 2] << 8) | payload[i + 3]
        if tlen < 4:
            break
        if ttype == 0x0002:                     # authentication TLV
            auth_off, auth_len = i, tlen
            break
        i += tlen
    if auth_off is None or auth_off + auth_len > len(payload):
        return []
    # auth-type 0x0002 = MD5, auth-length field gives the digest size.
    if (payload[auth_off + 4] << 8) | payload[auth_off + 5] != 0x0002:
        return []
    dig_len = (payload[auth_off + 6] << 8) | payload[auth_off + 7]
    if dig_len != 16:
        return []
    dig_off = auth_off + auth_len - dig_len
    digest = payload[dig_off:dig_off + 16]
    if len(digest) != 16:
        return []
    key_id = struct.unpack("!I", payload[auth_off + 8:auth_off + 12])[0]

    salt = bytearray(payload[:dig_off])
    salt[2] = 0                                 # EIGRP header checksum is
    salt[3] = 0                                 # zeroed before hashing
    salt = bytes(salt)

    def compute(key):
        kb = key.encode("utf-8", "ignore")
        buf = salt + kb
        if len(kb) < 16:
            buf += b"\x00" * (16 - len(kb))
        return hashlib.md5(buf).digest()

    return [AuthChallenge(
        "eigrp", ip.src, "EIGRP MD5 (Cisco keyed-MD5)",
        digest, compute, _john_eigrp(salt, digest),
        "key-id {}".format(key_id))]


def _isis_challenges(packet):
    """IS-IS HMAC-MD5 authentication (RFC 5304).

    The Authentication TLV (type 10) with authtype 54 carries a 16-byte
    HMAC-MD5 over the *entire* PDU (padding included) with the auth value field
    zeroed::

        HMAC-MD5( key, PDU_with_auth_value_zeroed )

    Validated against a real FRR IS-IS hello.
    """
    try:
        from scapy.contrib.isis import ISIS_CommonHdr, ISIS_AuthenticationTlv
        from scapy.contrib.isis import ISIS_IpInterfaceAddressTlv
    except Exception:
        return []
    if not packet.haslayer(ISIS_CommonHdr):
        return []
    isis = packet[ISIS_CommonHdr]
    if not isis.haslayer(ISIS_AuthenticationTlv):
        return []
    auth = isis[ISIS_AuthenticationTlv]
    if getattr(auth, "authtype", None) != 54:      # 54 = HMAC-MD5
        return []
    authval = bytes(auth.password)
    if len(authval) != 16:
        return []

    pdu = bytearray(bytes(isis))
    offset = pdu.find(authval)
    if offset < 0:
        return []
    for k in range(16):
        pdu[offset + k] = 0
    message = bytes(pdu)

    def compute(key):
        return hmac.new(key.encode("utf-8", "ignore"), message,
                        hashlib.md5).digest()

    # IS-IS rides on L2, so there is no IP layer; prefer the advertised
    # interface address, else fall back to the source MAC.
    source = None
    if isis.haslayer(ISIS_IpInterfaceAddressTlv):
        try:
            source = isis[ISIS_IpInterfaceAddressTlv].addresses[0]
        except Exception:
            source = None
    if source is None:
        source = getattr(packet, "src", "?")

    return [AuthChallenge(
        "isis", source, "IS-IS HMAC-MD5 (RFC 5304)",
        authval, compute, None,
        "pdu-type {}".format(isis.pdutype))]


# Registry of extractors. Protocols are added here as each is implemented and
# validated against a real capture.
_EXTRACTORS = [
    _ospf_challenges,
    _rip_challenges,
    _bgp_challenges,
    _hsrp_challenges,
    _eigrp_challenges,
    _isis_challenges,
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
    """One challenge per (protocol, speaker).

    The key is per-speaker, not per-packet: a BGP session or OSPF/IS-IS speaker
    emits many authenticated packets with different digests but the *same* key,
    so cracking the first is enough -- keep it and drop the rest.
    """
    seen = set()
    unique = []
    for c in challenges:
        fingerprint = (c.protocol, c.source_ip)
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


def export_john(packets):
    """John the Ripper hash lines for every challenge in ``packets``.

    One line per speaker (same dedup as cracking). Challenges whose protocol
    has no John format (IS-IS) are skipped. Feed the output to a jumbo build::

        john --format=net-md5 --wordlist=rockyou.txt hashes.txt
    """
    challenges = _dedupe(
        [c for p in packets for c in extract_challenges(p)])
    return [c.john for c in challenges if c.john]

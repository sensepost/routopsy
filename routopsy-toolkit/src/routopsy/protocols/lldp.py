"""LLDP (802.1AB) link-layer reconnaissance.

LLDP is a one-way *announcement* protocol: every participating device
periodically multicasts an LLDPDU (default once every 30 s) to the nearest-bridge
group MAC ``01:80:c2:00:00:0e`` with EtherType ``0x88cc``, describing itself.
There is no request/response -- you simply listen. That makes LLDP a cheap,
zero-touch recon primitive on any access port: without sending a single frame an
attacker learns each neighbour's identity, model/firmware (system description),
the physical port you are plugged into, its management IP, and -- via the 802.1
organisational TLVs -- the port's VLAN membership and VLAN names. Mapping the
management VLAN/IP and the switch model is exactly the groundwork the DRP/FHRP/
VXLAN attacks build on.

This module is a self-contained passive capture + a hand-rolled TLV decoder. We
parse the LLDPDU bytes ourselves (rather than lean on a dissector) because the
TLV walk is trivial, keeps the discovery output stable across scapy versions,
and makes the parser unit-testable from raw bytes.
"""

import struct

from scapy.all import AsyncSniffer, Ether


# Nearest-bridge group address is the common case; the other two scopes
# (nearest-non-TPMR ...03, nearest-customer-bridge ...00) are also LLDP.
LLDP_MULTICAST_MACS = (
    '01:80:c2:00:00:0e',
    '01:80:c2:00:00:03',
    '01:80:c2:00:00:00',
)
LLDP_ETHERTYPE = 0x88CC

# TLV type numbers (IEEE 802.1AB Table 8-1).
TLV_END = 0
TLV_CHASSIS_ID = 1
TLV_PORT_ID = 2
TLV_TTL = 3
TLV_PORT_DESC = 4
TLV_SYSTEM_NAME = 5
TLV_SYSTEM_DESC = 6
TLV_SYSTEM_CAPABILITIES = 7
TLV_MANAGEMENT_ADDRESS = 8
TLV_ORG_SPECIFIC = 127

# Chassis ID subtypes (802.1AB Table 8-2) we render specially.
CHASSIS_SUBTYPE_MAC = 4
CHASSIS_SUBTYPE_NETWORK_ADDRESS = 5
# Port ID subtypes (Table 8-3).
PORT_SUBTYPE_MAC = 3
PORT_SUBTYPE_NETWORK_ADDRESS = 4

# System-capability bit positions (802.1AB Table 8-4), LSB first.
CAPABILITY_BITS = [
    'Other', 'Repeater', 'Bridge', 'WLAN AP', 'Router',
    'Telephone', 'DOCSIS', 'Station Only', 'C-VLAN', 'S-VLAN',
    'Two-port MAC Relay',
]

# Organisationally-specific OUIs we decode.
OUI_8021 = b'\x00\x80\xc2'   # IEEE 802.1 (VLAN membership / VLAN names)
OUI_8023 = b'\x00\x12\x0f'   # IEEE 802.3 (MAC/PHY, max frame size)

# Management-address interface-address subtypes (IANA address family).
ADDR_FAMILY_IPV4 = 1
ADDR_FAMILY_IPV6 = 2


def _mac(raw):
    """Render raw 6-byte MAC as colon-hex."""
    return ':'.join('%02x' % b for b in raw)


def _text(raw):
    """Decode a TLV string value, tolerant of trailing NULs / non-UTF8."""
    return raw.split(b'\x00', 1)[0].decode('utf-8', 'replace').strip()


def parse_tlvs(payload):
    """Walk an LLDPDU into a list of ``(tlv_type, value_bytes)`` tuples.

    Each TLV is a 16-bit header: 7 bits type, 9 bits length, then ``length``
    bytes of value. Stops at the End-of-LLDPDU TLV (type 0) or when the buffer
    is exhausted. Malformed/truncated TLVs end the walk rather than raising, so
    a partial capture still yields whatever parsed cleanly.
    """
    tlvs = []
    i = 0
    n = len(payload)
    while i + 2 <= n:
        header = struct.unpack('!H', payload[i:i + 2])[0]
        tlv_type = (header >> 9) & 0x7F
        tlv_len = header & 0x1FF
        i += 2
        if tlv_type == TLV_END:
            break
        if i + tlv_len > n:
            break  # truncated value -- stop cleanly
        tlvs.append((tlv_type, payload[i:i + tlv_len]))
        i += tlv_len
    return tlvs


def _decode_chassis_id(value):
    if not value:
        return None
    subtype = value[0]
    body = value[1:]
    if subtype == CHASSIS_SUBTYPE_MAC and len(body) == 6:
        return _mac(body)
    return _text(body)


def _decode_port_id(value):
    if not value:
        return None
    subtype = value[0]
    body = value[1:]
    if subtype == PORT_SUBTYPE_MAC and len(body) == 6:
        return _mac(body)
    return _text(body)


def _decode_capabilities(value):
    """Return the list of *enabled* capability names from a System Caps TLV.

    Two 16-bit fields: supported bitmap, then enabled bitmap. We report the
    enabled set (what the device actually is right now).
    """
    if len(value) < 4:
        return []
    enabled = struct.unpack('!H', value[2:4])[0]
    names = []
    for bit, name in enumerate(CAPABILITY_BITS):
        if enabled & (1 << bit):
            names.append(name)
    return names


def _decode_management_address(value):
    """Decode a Management Address TLV into a printable address string or None.

    Layout: addr-string-len(1) | addr-subtype(1) | address(addr-string-len-1) |
    iface-subtype(1) | iface-number(4) | oid-len(1) | oid(...). We only surface
    the management address itself (the most useful bit for recon).
    """
    if len(value) < 2:
        return None
    addr_len = value[0]
    if addr_len < 1 or 1 + addr_len > len(value):
        return None
    family = value[1]
    addr = value[2:1 + addr_len]
    if family == ADDR_FAMILY_IPV4 and len(addr) == 4:
        return '.'.join(str(b) for b in addr)
    if family == ADDR_FAMILY_IPV6 and len(addr) == 16:
        groups = [struct.unpack('!H', addr[i:i + 2])[0] for i in range(0, 16, 2)]
        return ':'.join('%x' % g for g in groups)
    return None


def _decode_org_specific(value, neighbor):
    """Decode the org-specific TLVs we care about into ``neighbor`` in place.

    802.1 (OUI 00:80:c2): subtype 1 = Port VLAN ID, subtype 3 = VLAN Name.
    802.3 (OUI 00:12:0f): subtype 4 = Maximum Frame Size.
    """
    if len(value) < 4:
        return
    oui = value[0:3]
    subtype = value[3]
    body = value[4:]
    if oui == OUI_8021:
        if subtype == 1 and len(body) >= 2:          # Port VLAN ID
            neighbor['port_vlan_id'] = struct.unpack('!H', body[0:2])[0]
        elif subtype == 3 and len(body) >= 3:        # VLAN Name
            vlan_id = struct.unpack('!H', body[0:2])[0]
            name_len = body[2]
            name = _text(body[3:3 + name_len])
            neighbor.setdefault('vlans', []).append({'id': vlan_id, 'name': name})
    elif oui == OUI_8023:
        if subtype == 4 and len(body) >= 2:           # Max Frame Size
            neighbor['max_frame_size'] = struct.unpack('!H', body[0:2])[0]


def parse_lldpdu(payload):
    """Parse raw LLDPDU bytes into a neighbour dict.

    Returns ``None`` if the buffer carries none of the three mandatory TLVs
    (chassis id / port id / ttl) -- i.e. it is not a usable LLDPDU.
    """
    neighbor = {
        'chassis_id': None,
        'port_id': None,
        'ttl': None,
        'port_desc': None,
        'system_name': None,
        'system_desc': None,
        'capabilities': [],
        'mgmt_addresses': [],
        'port_vlan_id': None,
        'vlans': [],
        'max_frame_size': None,
    }
    saw_mandatory = False
    for tlv_type, value in parse_tlvs(payload):
        if tlv_type == TLV_CHASSIS_ID:
            neighbor['chassis_id'] = _decode_chassis_id(value)
            saw_mandatory = True
        elif tlv_type == TLV_PORT_ID:
            neighbor['port_id'] = _decode_port_id(value)
            saw_mandatory = True
        elif tlv_type == TLV_TTL and len(value) >= 2:
            neighbor['ttl'] = struct.unpack('!H', value[0:2])[0]
            saw_mandatory = True
        elif tlv_type == TLV_PORT_DESC:
            neighbor['port_desc'] = _text(value)
        elif tlv_type == TLV_SYSTEM_NAME:
            neighbor['system_name'] = _text(value)
        elif tlv_type == TLV_SYSTEM_DESC:
            neighbor['system_desc'] = _text(value)
        elif tlv_type == TLV_SYSTEM_CAPABILITIES:
            neighbor['capabilities'] = _decode_capabilities(value)
        elif tlv_type == TLV_MANAGEMENT_ADDRESS:
            addr = _decode_management_address(value)
            if addr and addr not in neighbor['mgmt_addresses']:
                neighbor['mgmt_addresses'].append(addr)
        elif tlv_type == TLV_ORG_SPECIFIC:
            _decode_org_specific(value, neighbor)
    if not saw_mandatory:
        return None
    return neighbor


def _lldp_payload(packet):
    """Return the LLDPDU bytes from a sniffed Ether frame, or None.

    LLDP frames carry EtherType 0x88cc; the payload after the 14-byte Ethernet
    header is the LLDPDU. We read it off the raw bytes so we don't depend on a
    particular scapy dissector being bound.
    """
    if not packet.haslayer(Ether):
        return None
    if packet[Ether].type != LLDP_ETHERTYPE:
        return None
    raw = bytes(packet)
    return raw[14:]  # strip dst(6)+src(6)+ethertype(2); no 802.1Q on LLDP group MAC


def sniff_lldp(iface, timeout=35.0, progress=None):
    """Passively capture LLDP on ``iface`` for ``timeout`` seconds.

    Returns a list of neighbour dicts (plus the sender MAC as ``src_mac``),
    de-duplicated by (chassis_id, port_id). ``timeout`` defaults to 35 s so a
    capture spans at least one default 30 s announcement interval. ``progress``
    is an optional callable(neighbor) fired the first time each neighbour is
    seen, for live reporting.
    """
    bpf = 'ether proto 0x88cc'
    sniffer = AsyncSniffer(iface=iface, filter=bpf, store=True)
    sniffer.start()

    import time as _time
    _time.sleep(timeout)
    captured = sniffer.stop() or []

    neighbors = {}
    for pkt in captured:
        payload = _lldp_payload(pkt)
        if payload is None:
            continue
        neighbor = parse_lldpdu(payload)
        if neighbor is None:
            continue
        neighbor['src_mac'] = pkt[Ether].src if pkt.haslayer(Ether) else None
        key = (neighbor['chassis_id'], neighbor['port_id'])
        if key not in neighbors:
            neighbors[key] = neighbor
            if progress:
                progress(neighbor)
    return list(neighbors.values())

import struct

from routopsy.protocols import lldp
from scapy.all import Ether


# --- TLV construction helper -------------------------------------------------

def tlv(tlv_type, value):
    """Build one LLDP TLV: 7-bit type, 9-bit length, value."""
    header = ((tlv_type & 0x7F) << 9) | (len(value) & 0x1FF)
    return struct.pack('!H', header) + value


END_TLV = tlv(lldp.TLV_END, b'')


def build_lldpdu(tlvs):
    return b''.join(tlvs) + END_TLV


# A realistic MikroTik-style LLDPDU: MAC chassis id, named port, bridge+router
# caps, an IPv4 management address, and 802.1 VLAN membership.
def mikrotik_lldpdu():
    chassis = tlv(lldp.TLV_CHASSIS_ID,
                  bytes([lldp.CHASSIS_SUBTYPE_MAC]) + b'\xcc\x2d\xe0\x11\x22\x33')
    port = tlv(lldp.TLV_PORT_ID, bytes([5]) + b'ether1')          # subtype 5 = ifname
    ttl = tlv(lldp.TLV_TTL, struct.pack('!H', 120))
    port_desc = tlv(lldp.TLV_PORT_DESC, b'ether1')
    sys_name = tlv(lldp.TLV_SYSTEM_NAME, b'MikroTik')
    sys_desc = tlv(lldp.TLV_SYSTEM_DESC, b'RouterOS RB750 7.25.2')
    # caps: Bridge (bit2) + Router (bit4) enabled -> 0b10100 = 0x14
    caps = tlv(lldp.TLV_SYSTEM_CAPABILITIES, struct.pack('!HH', 0x14, 0x14))
    # management address: IPv4 192.168.100.175
    mgmt_body = (bytes([5, lldp.ADDR_FAMILY_IPV4]) + bytes([192, 168, 100, 175])
                 + bytes([2]) + struct.pack('!I', 1) + bytes([0]))
    mgmt = tlv(lldp.TLV_MANAGEMENT_ADDRESS, mgmt_body)
    # 802.1 Port VLAN ID = 99
    pvid = tlv(lldp.TLV_ORG_SPECIFIC, lldp.OUI_8021 + bytes([1]) + struct.pack('!H', 99))
    # 802.1 VLAN Name: id 99 "MGMT"
    vname = tlv(lldp.TLV_ORG_SPECIFIC,
                lldp.OUI_8021 + bytes([3]) + struct.pack('!H', 99) + bytes([4]) + b'MGMT')
    # 802.3 Max Frame Size 1500
    mfs = tlv(lldp.TLV_ORG_SPECIFIC, lldp.OUI_8023 + bytes([4]) + struct.pack('!H', 1500))
    return build_lldpdu([chassis, port, ttl, port_desc, sys_name, sys_desc,
                         caps, mgmt, pvid, vname, mfs])


# --- parse_tlvs --------------------------------------------------------------

def test_parse_tlvs_walks_in_order():
    payload = build_lldpdu([tlv(lldp.TLV_SYSTEM_NAME, b'A'),
                            tlv(lldp.TLV_PORT_DESC, b'B')])
    types = [t for t, _ in lldp.parse_tlvs(payload)]
    assert types == [lldp.TLV_SYSTEM_NAME, lldp.TLV_PORT_DESC]


def test_parse_tlvs_stops_at_end_tlv():
    payload = tlv(lldp.TLV_SYSTEM_NAME, b'A') + END_TLV + tlv(lldp.TLV_PORT_DESC, b'ignored')
    types = [t for t, _ in lldp.parse_tlvs(payload)]
    assert types == [lldp.TLV_SYSTEM_NAME]


def test_parse_tlvs_tolerates_truncation():
    # A TLV header claiming 10 bytes but only 2 present -> stop cleanly.
    header = struct.pack('!H', ((lldp.TLV_SYSTEM_NAME & 0x7F) << 9) | 10)
    payload = header + b'XY'
    assert lldp.parse_tlvs(payload) == []


# --- field decoders ----------------------------------------------------------

def test_decode_chassis_mac():
    val = bytes([lldp.CHASSIS_SUBTYPE_MAC]) + b'\xaa\xbb\xcc\xdd\xee\xff'
    assert lldp._decode_chassis_id(val) == 'aa:bb:cc:dd:ee:ff'


def test_decode_chassis_string_subtype():
    val = bytes([7]) + b'switch-core-1'   # locally assigned
    assert lldp._decode_chassis_id(val) == 'switch-core-1'


def test_decode_port_name_vs_mac():
    assert lldp._decode_port_id(bytes([5]) + b'GigabitEthernet0/1') == 'GigabitEthernet0/1'
    assert lldp._decode_port_id(bytes([lldp.PORT_SUBTYPE_MAC]) + b'\x01\x02\x03\x04\x05\x06') == '01:02:03:04:05:06'


def test_decode_capabilities_reports_enabled_only():
    # supported = Bridge+Router+WLAN, enabled = Bridge+Router
    val = struct.pack('!HH', 0b11100, 0b10100)
    assert lldp._decode_capabilities(val) == ['Bridge', 'Router']


def test_decode_management_address_ipv4():
    val = bytes([5, lldp.ADDR_FAMILY_IPV4]) + bytes([10, 0, 0, 1]) + bytes([2]) + struct.pack('!I', 1) + bytes([0])
    assert lldp._decode_management_address(val) == '10.0.0.1'


def test_decode_management_address_ipv6():
    addr = bytes.fromhex('20010db8000000000000000000000001')
    val = bytes([17, lldp.ADDR_FAMILY_IPV6]) + addr + bytes([2]) + struct.pack('!I', 1) + bytes([0])
    assert lldp._decode_management_address(val) == '2001:db8:0:0:0:0:0:1'


# --- parse_lldpdu (end to end) ----------------------------------------------

def test_parse_lldpdu_full():
    n = lldp.parse_lldpdu(mikrotik_lldpdu())
    assert n is not None
    assert n['chassis_id'] == 'cc:2d:e0:11:22:33'
    assert n['port_id'] == 'ether1'
    assert n['ttl'] == 120
    assert n['system_name'] == 'MikroTik'
    assert n['system_desc'] == 'RouterOS RB750 7.25.2'
    assert n['capabilities'] == ['Bridge', 'Router']
    assert n['mgmt_addresses'] == ['192.168.100.175']
    assert n['port_vlan_id'] == 99
    assert n['vlans'] == [{'id': 99, 'name': 'MGMT'}]
    assert n['max_frame_size'] == 1500


def test_parse_lldpdu_requires_a_mandatory_tlv():
    # Only an optional TLV -> not a usable LLDPDU.
    payload = build_lldpdu([tlv(lldp.TLV_SYSTEM_NAME, b'orphan')])
    assert lldp.parse_lldpdu(payload) is None


def test_parse_lldpdu_minimal_mandatory_only():
    payload = build_lldpdu([
        tlv(lldp.TLV_CHASSIS_ID, bytes([lldp.CHASSIS_SUBTYPE_MAC]) + b'\x00\x11\x22\x33\x44\x55'),
        tlv(lldp.TLV_PORT_ID, bytes([5]) + b'eth0'),
        tlv(lldp.TLV_TTL, struct.pack('!H', 30)),
    ])
    n = lldp.parse_lldpdu(payload)
    assert n['chassis_id'] == '00:11:22:33:44:55'
    assert n['port_id'] == 'eth0'
    assert n['capabilities'] == []
    assert n['mgmt_addresses'] == []


# --- _lldp_payload (frame extraction) ---------------------------------------

def test_lldp_payload_extracts_after_ethernet_header():
    body = mikrotik_lldpdu()
    frame = Ether(dst='01:80:c2:00:00:0e', src='cc:2d:e0:11:22:33', type=lldp.LLDP_ETHERTYPE) / body
    extracted = lldp._lldp_payload(frame)
    # round-trips back through the parser to the same neighbour
    assert lldp.parse_lldpdu(extracted)['system_name'] == 'MikroTik'


def test_lldp_payload_ignores_non_lldp_ethertype():
    frame = Ether(dst='ff:ff:ff:ff:ff:ff', src='cc:2d:e0:11:22:33', type=0x0800) / b'not lldp'
    assert lldp._lldp_payload(frame) is None

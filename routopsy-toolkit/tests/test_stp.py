from routopsy.protocols import stp
from scapy.all import Dot3, STP


# --- bridge-id comparison / election logic -----------------------------------

def test_lower_priority_wins():
    assert stp.is_superior(0, 'aa:bb:cc:dd:ee:ff', 32768, '00:11:22:33:44:55')


def test_equal_priority_lower_mac_wins():
    assert stp.is_superior(32768, '00:00:00:00:00:01', 32768, '00:00:00:00:00:02')
    assert not stp.is_superior(32768, '00:00:00:00:00:02', 32768, '00:00:00:00:00:01')


def test_not_superior_to_self():
    assert not stp.is_superior(4096, 'aa:aa:aa:aa:aa:aa', 4096, 'aa:aa:aa:aa:aa:aa')


def test_bridge_key_orders_by_priority_then_mac():
    assert stp.bridge_key(0, 'ff:ff:ff:ff:ff:ff') < stp.bridge_key(1, '00:00:00:00:00:00')
    assert stp.bridge_key(100, '00:00:00:00:00:00') < stp.bridge_key(100, '00:00:00:00:00:01')


def test_bridge_key_mac_is_six_raw_bytes():
    assert stp.bridge_key(0, '01:02:03:04:05:06')[1] == b'\x01\x02\x03\x04\x05\x06'


def test_format_bridge_id():
    assert stp.format_bridge_id(32768, 'aa:bb:cc:dd:ee:ff') == '32768/aa:bb:cc:dd:ee:ff'


# --- BPDU crafting / wire roundtrip ------------------------------------------

def test_build_bpdu_defaults_to_self_as_root():
    pkt = stp.build_bpdu('02:11:22:33:44:55', 0, '02:11:22:33:44:55')
    s = pkt[STP]
    # claiming root: root id == bridge id, zero path cost
    assert s.rootid == 0
    assert s.rootmac == '02:11:22:33:44:55'
    assert s.bridgeid == 0
    assert s.bridgemac == '02:11:22:33:44:55'
    assert s.pathcost == 0


def test_build_bpdu_frame_addressing():
    pkt = stp.build_bpdu('02:11:22:33:44:55', 0, '02:11:22:33:44:55')
    assert pkt[Dot3].dst == stp.STP_MULTICAST_MAC
    assert pkt[Dot3].src == '02:11:22:33:44:55'


def test_bpdu_roundtrips_through_bytes():
    # Craft, serialise, re-dissect: proves the LLC/STP framing is well-formed
    # and parse_bpdu reads back what build_bpdu wrote.
    built = stp.build_bpdu('02:de:ad:be:ef:01', 4096, '02:de:ad:be:ef:01',
                           bridge_priority=8192, bridge_mac='02:de:ad:be:ef:02',
                           path_cost=7)
    redissected = Dot3(bytes(built))
    info = stp.parse_bpdu(redissected)
    assert info is not None
    assert info['root_priority'] == 4096
    assert info['root_mac'] == '02:de:ad:be:ef:01'
    assert info['bridge_priority'] == 8192
    assert info['bridge_mac'] == '02:de:ad:be:ef:02'
    assert info['path_cost'] == 7
    # default is a classic 802.1D Configuration BPDU (widest compatibility)
    assert info['version'] == stp.STP_VERSION
    assert info['bpdu_type'] == stp.BPDU_TYPE_CONFIG
    assert info['src_mac'] == '02:de:ad:be:ef:01'


def test_build_bpdu_rstp_selectable():
    pkt = stp.build_bpdu('02:11:22:33:44:55', 0, '02:11:22:33:44:55',
                         version=stp.RSTP_VERSION, bpdu_type=stp.BPDU_TYPE_RST,
                         flags=stp.RST_FLAGS_DESIGNATED_FWD)
    info = stp.parse_bpdu(Dot3(bytes(pkt)))
    assert info['version'] == stp.RSTP_VERSION
    assert info['bpdu_type'] == stp.BPDU_TYPE_RST
    assert info['flags'] == stp.RST_FLAGS_DESIGNATED_FWD


def test_parse_bpdu_ignores_non_stp():
    assert stp.parse_bpdu(Dot3(dst='ff:ff:ff:ff:ff:ff', src='00:00:00:00:00:01')) is None


def test_config_bpdu_version_and_type_selectable():
    pkt = stp.build_bpdu('02:11:22:33:44:55', 0, '02:11:22:33:44:55',
                         version=stp.STP_VERSION, bpdu_type=stp.BPDU_TYPE_CONFIG)
    info = stp.parse_bpdu(Dot3(bytes(pkt)))
    assert info['version'] == stp.STP_VERSION
    assert info['bpdu_type'] == stp.BPDU_TYPE_CONFIG

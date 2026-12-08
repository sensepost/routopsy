"""Each protocol's build_configurations() emits the expected router config.

Catches config-generation regressions (e.g. the BGP next-hop-self fix) without
needing a live interface — the interface/gateway lookups are stubbed.
"""
import pytest

from routopsy import utility
from routopsy.state import user_var

from routopsy.protocols import ospf, eigrp, rip, bgp, isis
from routopsy.protocols.ospf_packet import OSPF_PACKET
from routopsy.protocols.eigrp_packet import EIGRP_PACKET
from routopsy.protocols.rip_packet import RIP_PACKET
from routopsy.protocols.bgp_packet import BGP_PACKET
from routopsy.protocols.isis_packet import ISIS_PACKET

OUR_IP = "10.0.0.254"


@pytest.fixture(autouse=True)
def stub_env(monkeypatch):
    # No live interface in CI: stub the host lookups the builders call.
    monkeypatch.setattr(utility, "get_ip_address_from_interface", lambda iface: OUR_IP)
    monkeypatch.setattr(utility, "get_default_gateway", lambda: "10.0.0.1")
    # A baseline attacker config: no injection/redirect for the structural checks.
    user_var.interface = "eth0"
    user_var.inject = False
    user_var.redirect = False
    user_var.inject_local = False
    user_var.redirect_local = False
    user_var.ipaddress = []
    user_var.redirectaddresses = []
    user_var.password = None
    yield


def test_ospf_config():
    pkt = OSPF_PACKET()
    pkt.hello_interval, pkt.dead_interval = 10, 40
    pkt.area_id, pkt.authtype, pkt.authdata = "0.0.0.0", 0, None
    cfg = ospf.build_configurations(pkt)[0]
    assert "router ospf" in cfg
    assert "network {}/32 area 0.0.0.0".format(OUR_IP) in cfg


def test_eigrp_config():
    pkt = EIGRP_PACKET()
    pkt.asn = 100
    cfg = eigrp.build_configurations(pkt)[0]
    assert "router eigrp 100" in cfg
    assert "network {}/32".format(OUR_IP) in cfg


def test_rip_config():
    pkt = RIP_PACKET()
    pkt.version = 2
    cfg = rip.build_configurations(pkt)[0]
    assert "router rip" in cfg
    assert "version 2" in cfg


def test_bgp_config():
    pkt = BGP_PACKET()
    pkt.local_as, pkt.source_ip = 65000, "10.0.0.1"
    cfg = bgp.build_configurations(pkt)[0]
    assert "router bgp 65000" in cfg
    assert "neighbor 10.0.0.1 remote-as 65000" in cfg
    assert "next-hop-self" in cfg


def test_bgp_inject_advertises_prefix():
    user_var.inject = True
    user_var.ipaddress = ["6.6.6.0/24"]
    pkt = BGP_PACKET()
    pkt.local_as, pkt.source_ip = 65000, "10.0.0.1"
    bgpd, staticd, _ = bgp.build_configurations(pkt)
    assert "network 6.6.6.0/24" in bgpd
    assert "redistribute static" in bgpd
    assert "ip route 6.6.6.0/24 Null0" in staticd


def test_isis_config():
    pkt = ISIS_PACKET()
    pkt.level, pkt.area, pkt.authtype, pkt.authdata = 2, "49.0001", None, None
    cfg = isis.build_configurations(pkt)[0]
    assert "router isis ATTACK" in cfg
    assert "net 49.0001." in cfg
    assert "is-type level-2-only" in cfg

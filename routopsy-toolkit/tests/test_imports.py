"""Every module imports cleanly.

This is the cheapest and highest-value check: it catches syntax errors, missing
dependencies, and scapy/pyroute2 contrib API drift — the class of bit-rot that
stops the tool loading at all.
"""
import importlib

import pytest

MODULES = [
    "routopsy.data",
    "routopsy.state",
    "routopsy.utility",
    "routopsy.protocol_parser",
    "routopsy.docker_wrapper",
    "routopsy.vuln_scanner",
    "routopsy.auth_crack",
    "routopsy.main",
    "routopsy.protocols.ospf",
    "routopsy.protocols.eigrp",
    "routopsy.protocols.rip",
    "routopsy.protocols.vrrp",
    "routopsy.protocols.hsrp",
    "routopsy.protocols.bgp",
    "routopsy.protocols.isis",
    "routopsy.protocols.lldp",
    "routopsy.protocols.stp",
    "routopsy.protocols.arp",
    "routopsy.protocols.vlan",
    "routopsy.protocols.gre",
    "routopsy.protocols.geneve",
    "routopsy.protocols.evpn",
    "routopsy.protocols.ospf_packet",
    "routopsy.protocols.eigrp_packet",
    "routopsy.protocols.rip_packet",
    "routopsy.protocols.vrrp_packet",
    "routopsy.protocols.hsrp_packet",
    "routopsy.protocols.bgp_packet",
    "routopsy.protocols.isis_packet",
]


@pytest.mark.parametrize("module", MODULES)
def test_module_imports(module):
    importlib.import_module(module)

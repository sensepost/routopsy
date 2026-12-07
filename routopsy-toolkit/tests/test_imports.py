"""Every module imports cleanly.

This is the cheapest and highest-value check: it catches syntax errors, missing
dependencies, and scapy/pyroute2 contrib API drift — the class of bit-rot that
stops the tool loading at all.
"""
import importlib

import pytest

MODULES = [
    "data",
    "state",
    "utility",
    "protocol_parser",
    "docker_wrapper",
    "vuln_scanner",
    "auth_crack",
    "main",
    "protocols.ospf",
    "protocols.eigrp",
    "protocols.rip",
    "protocols.vrrp",
    "protocols.hsrp",
    "protocols.bgp",
    "protocols.isis",
    "protocols.ospf_packet",
    "protocols.eigrp_packet",
    "protocols.rip_packet",
    "protocols.vrrp_packet",
    "protocols.hsrp_packet",
    "protocols.bgp_packet",
    "protocols.isis_packet",
]


@pytest.mark.parametrize("module", MODULES)
def test_module_imports(module):
    importlib.import_module(module)

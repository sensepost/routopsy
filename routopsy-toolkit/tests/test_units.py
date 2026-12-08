"""Small pure-logic unit tests."""
from routopsy import utility
from routopsy.protocols import isis


def test_netmask_to_cidr():
    assert utility.netmask_to_cidr("255.255.255.0") == 24
    assert utility.netmask_to_cidr("255.255.0.0") == 16


def test_valid_ip_cidr():
    assert utility.check_if_valid_ipaddress_with_cidr("10.20.30.0/24") is True
    assert utility.check_if_valid_ipaddress_with_cidr("not-an-ip") is False


def test_isis_system_id_from_ip():
    # zero-pad each octet to 3 digits and regroup into 3 x 2-byte chunks
    assert isis._system_id_from_ip("10.30.30.254") == "0100.3003.0254"
    assert isis._system_id_from_ip("1.2.3.4") == "0010.0200.3004"

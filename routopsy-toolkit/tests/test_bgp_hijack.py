"""Tests for the more-specific BGP hijack helpers (Phase 2)."""
from routopsy.protocols import bgp


# --------------------------------------------------------------------------- #
# is_host_route
# --------------------------------------------------------------------------- #

def test_host_route_v4():
    assert bgp.is_host_route('192.0.2.1/32')


def test_host_route_v6():
    assert bgp.is_host_route('2001:db8::1/128')


def test_block_is_not_host_route():
    assert not bgp.is_host_route('203.0.113.0/24')
    assert not bgp.is_host_route('10.244.0.0/16')


def test_bare_ip_is_host_route():
    # ip_network of a bare address is /32 (or /128).
    assert bgp.is_host_route('192.0.2.1')


def test_invalid_target_is_not_host_route():
    assert not bgp.is_host_route('not-an-ip')


# --------------------------------------------------------------------------- #
# compute_hijack_prefixes
# --------------------------------------------------------------------------- #

def test_block_expands_to_two_more_specifics():
    assert bgp.compute_hijack_prefixes('203.0.113.0/24') == [
        '203.0.113.0/25', '203.0.113.128/25',
    ]


def test_pod_cidr_expands_one_bit_longer():
    assert bgp.compute_hijack_prefixes('10.244.0.0/16') == [
        '10.244.0.0/17', '10.244.128.0/17',
    ]


def test_host_route_returns_equal_prefix():
    assert bgp.compute_hijack_prefixes('192.0.2.1/32') == ['192.0.2.1/32']


def test_v6_block_expands():
    assert bgp.compute_hijack_prefixes('2001:db8::/48') == [
        '2001:db8::/49', '2001:db8:0:8000::/49',
    ]


def test_non_strict_host_bits_tolerated():
    # 203.0.113.5/24 has host bits set; strict=False normalises to the network.
    assert bgp.compute_hijack_prefixes('203.0.113.5/24') == [
        '203.0.113.0/25', '203.0.113.128/25',
    ]

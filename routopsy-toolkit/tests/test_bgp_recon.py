"""Tests for the cluster-aware BGP recon heuristics (Phase 1)."""
from routopsy.protocols import bgp


# --------------------------------------------------------------------------- #
# is_private_asn
# --------------------------------------------------------------------------- #

def test_private_asn_16bit_range():
    assert bgp.is_private_asn(64512)
    assert bgp.is_private_asn(65000)
    assert bgp.is_private_asn(65534)


def test_private_asn_32bit_range():
    assert bgp.is_private_asn(4200000000)
    assert bgp.is_private_asn(4294967294)


def test_public_asn_is_not_private():
    assert not bgp.is_private_asn(13335)     # Cloudflare
    assert not bgp.is_private_asn(15169)     # Google
    assert not bgp.is_private_asn(1)


def test_private_asn_handles_garbage():
    assert not bgp.is_private_asn(None)
    assert not bgp.is_private_asn("not-a-number")


# --------------------------------------------------------------------------- #
# classify_bgp_speaker
# --------------------------------------------------------------------------- #

def test_calico_default_asn_flagged_specifically():
    likely, reason = bgp.classify_bgp_speaker(64512)
    assert likely
    assert "Calico" in reason and "64512" in reason


def test_private_16bit_flagged_as_cni():
    likely, reason = bgp.classify_bgp_speaker(64513)   # e.g. MetalLB in the lab
    assert likely
    assert "16-bit" in reason and "RFC 6996" in reason


def test_private_32bit_flagged_as_cni():
    likely, reason = bgp.classify_bgp_speaker(4200000001)
    assert likely
    assert "32-bit" in reason


def test_public_asn_not_cni():
    likely, reason = bgp.classify_bgp_speaker(15169)
    assert not likely
    assert reason == ""


def test_boundary_just_outside_private_range_not_cni():
    # 64511 is the last public 16-bit ASN before the private range starts.
    assert not bgp.classify_bgp_speaker(64511)[0]
    # 65535 is reserved, not in the 64512-65534 private range.
    assert not bgp.classify_bgp_speaker(65535)[0]


def test_classify_handles_garbage():
    assert bgp.classify_bgp_speaker(None) == (False, "")
    assert bgp.classify_bgp_speaker("x") == (False, "")

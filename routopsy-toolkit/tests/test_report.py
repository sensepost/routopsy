"""Tests for the network-visibility report (pure stdlib, no scapy/Docker)."""
from routopsy import report


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def test_normalise_networks_dedupes_sorts_and_cleans():
    out = report.normalise_networks(
        ["10.0.0.0/24", "10.0.0.0/24", "1.1.1.0/24", None, "", "None/0"])
    # de-duplicated, default marker rewritten, sorted numerically
    assert out == ["0.0.0.0/0", "1.1.1.0/24", "10.0.0.0/24"]


def test_normalise_networks_drops_bare_none():
    assert report.normalise_networks(["None", None]) == []


def test_normalise_keeps_unparseable_last():
    out = report.normalise_networks(["garbage", "10.0.0.0/8"])
    assert "10.0.0.0/8" in out and "garbage" in out
    assert out.index("10.0.0.0/8") < out.index("garbage")


def test_parse_frr_routes_from_dict_and_string():
    d = {"10.0.0.0/24": [{}], "192.168.1.0/24": [{}]}
    assert sorted(report.parse_frr_routes(d)) == ["10.0.0.0/24", "192.168.1.0/24"]
    import json
    assert sorted(report.parse_frr_routes(json.dumps(d))) == ["10.0.0.0/24", "192.168.1.0/24"]


def test_parse_frr_routes_bad_input():
    assert report.parse_frr_routes("not json") == []
    assert report.parse_frr_routes(None) == []
    assert report.parse_frr_routes([1, 2]) == []


def test_parse_frr_routes_tolerates_vtysh_warning_prefix():
    # vtysh prints a warning line before the JSON; it must still parse.
    blob = ("% Can't open configuration file /etc/frr/vtysh.conf.\n"
            '{"10.0.0.0/24":[{"prefix":"10.0.0.0/24"}]}')
    assert report.parse_frr_routes(blob) == ["10.0.0.0/24"]


# --------------------------------------------------------------------------- #
# Model
# --------------------------------------------------------------------------- #

def test_newly_exposed_is_reachable_minus_accessible():
    r = report.VisibilityReport()
    r.set_accessible(["10.0.0.0/24", "192.168.0.0/24"])
    r.set_reachable(["10.0.0.0/24", "172.16.0.0/16", "8.8.8.0/24"])
    assert r.newly_exposed() == ["8.8.8.0/24", "172.16.0.0/16"]


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def _sample():
    r = report.VisibilityReport(interface="eth0", protocols=["ospf", "bgp"], target="10.10.10.1")
    r.add_speaker("ospf", "10.10.10.1", False, "area 0.0.0.0")
    r.add_speaker("ospf", "10.10.10.2", True, "area 0.0.0.0")
    r.set_accessible(["10.10.10.0/24"])
    r.set_reachable(["10.10.10.0/24", "172.16.0.0/16"])
    r.set_post_attack(["10.66.66.0/24"])
    r.intercept_mode = "inject"
    return r


def test_render_html_is_self_contained_document():
    html_out = report.render_html(_sample())
    assert html_out.startswith("<!DOCTYPE html>")
    assert "<style>" in html_out and "</style>" in html_out
    # no external resources
    assert "http://" not in html_out.split("</style>")[0]
    assert 'src="http' not in html_out


def test_render_html_shows_all_three_states_and_counts():
    html_out = report.render_html(_sample())
    assert "Accessible" in html_out
    assert "Reachable" in html_out
    assert "Post-attack (inject)" in html_out
    # the newly-exposed network is tagged "new", the accessible one is not
    assert "172.16.0.0/16" in html_out
    assert '<span class="tag new">new</span>' in html_out


def test_render_html_lists_speakers_with_auth_badges():
    html_out = report.render_html(_sample())
    assert "10.10.10.1" in html_out
    assert "unauthenticated" in html_out   # the open speaker
    assert "authenticated" in html_out     # the crypto speaker


def test_render_html_escapes_dynamic_text():
    r = report.VisibilityReport(interface="<script>x</script>")
    html_out = report.render_html(r)
    assert "<script>x</script>" not in html_out
    assert "&lt;script&gt;" in html_out


def test_write_report_roundtrips(tmp_path):
    p = tmp_path / "r.html"
    report.write_report(_sample(), str(p))
    text = p.read_text()
    assert text.startswith("<!DOCTYPE html>")
    assert "172.16.0.0/16" in text

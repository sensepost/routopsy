"""--scan against an OSPF speaker using keyed-MD5 (authtype 2).

The speaker must be reported as crypto-authenticated without the scan needing
Docker or scratch files; recovering the key is left to --crack.
"""
import builtins

import pytest
from scapy.layers.l2 import Ether

from routopsy import docker_wrapper, main, report, utility, vuln_scanner
from routopsy.protocols import ospf
from routopsy.state import user_var, vulnerable_ospf_packets

# Real FRR hello from 10.10.20.1 (message-digest-key 1 md5 ospfkey123).
OSPF_MD5_FRAME = bytes.fromhex(
    "01005e000005aac1abf3de9c080045c0005092f900000159278c0a0a1401"
    "e00000050201002c0a0a14010000000000000002000001106b1692f8"
    "ffffff00000102010000000400000000000000009396ff02dcfa1ea2"
    "1ce114f09e25c6ce"
)
SPEAKER = "10.10.20.1"


def _hello(source=SPEAKER):
    packet = Ether(OSPF_MD5_FRAME)
    packet["IP"].src = source
    return packet


@pytest.fixture(autouse=True)
def scan_env(monkeypatch):
    monkeypatch.setattr(user_var, "interface", "eth0", raising=False)
    monkeypatch.setattr(user_var, "protocol", ["ospf"], raising=False)
    monkeypatch.setattr(user_var, "count", 0, raising=False)
    monkeypatch.setattr(user_var, "scan_timeout", 1, raising=False)
    vulnerable_ospf_packets.clear()
    yield
    vulnerable_ospf_packets.clear()


@pytest.fixture
def no_docker_or_tmp(monkeypatch):
    """Fail the test if anything connects to Docker or opens a file in /tmp."""
    def no_docker(*args, **kwargs):
        pytest.fail("the scan tried to use Docker")

    real_open = builtins.open

    def guarded_open(file, *args, **kwargs):
        if str(file).startswith("/tmp/"):
            pytest.fail("the scan opened {}".format(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(docker_wrapper, "get_client", no_docker)
    monkeypatch.setattr(docker_wrapper.docker, "from_env", no_docker)
    monkeypatch.setattr(builtins, "open", guarded_open)


def _scan(monkeypatch, packets):
    def fake_sniff(prn, **kwargs):
        for packet in packets:
            prn(packet)

    monkeypatch.setattr(vuln_scanner, "sniff", fake_sniff)
    return vuln_scanner.start_scan()


def test_md5_hello_is_detected_without_docker_or_tmp(no_docker_or_tmp):
    assert ospf.detect_if_vulnerable(_hello()) is True


def test_scan_reports_md5_speaker_without_docker_or_tmp(monkeypatch, capsys, no_docker_or_tmp):
    assert _scan(monkeypatch, [_hello()]) is True

    (speaker,) = vulnerable_ospf_packets
    assert (speaker.source_ip, speaker.authtype) == (SPEAKER, 2)
    assert ("Detected a vulnerable OSPF configuration for {} but crypto "
            "authentication is being used".format(SPEAKER)) in capsys.readouterr().out


def test_crack_hint_is_printed_once_per_speaker(monkeypatch, capsys):
    _scan(monkeypatch, [_hello(), _hello(), _hello("10.10.20.2"), _hello()])

    hints = [line for line in capsys.readouterr().out.splitlines() if "--crack" in line]
    assert len(hints) == 2
    assert all("--interface eth0" in h and "--wordlist" in h and "--john" in h for h in hints)


def test_no_crack_hint_for_unauthenticated_speaker(monkeypatch, capsys):
    packet = _hello()
    packet["OSPF Header"].authtype = 0
    _scan(monkeypatch, [packet])

    out = capsys.readouterr().out
    assert "Detected a vulnerable OSPF configuration for {}".format(SPEAKER) in out
    assert "--crack" not in out


def test_report_lists_md5_speaker_as_authenticated(monkeypatch):
    _scan(monkeypatch, [_hello()])
    visibility = report.VisibilityReport("eth0", ["ospf"], None)
    main._collect_speakers(visibility)

    (speaker,) = visibility.speakers
    assert (speaker.protocol, speaker.source_ip, speaker.authenticated) == ("ospf", SPEAKER, True)


def test_password_attack_config_from_scanned_md5_speaker(monkeypatch):
    _scan(monkeypatch, [_hello()])
    monkeypatch.setattr(utility, "get_ip_address_from_interface", lambda iface: "10.10.20.254")
    monkeypatch.setattr(user_var, "password", "ospfkey123", raising=False)
    for flag in ("inject", "redirect", "inject_local", "redirect_local"):
        monkeypatch.setattr(user_var, flag, False, raising=False)

    config = ospf.build_configurations(vulnerable_ospf_packets[0])[0]
    assert " ip ospf message-digest-key 1 md5 ospfkey123\n" in config
    assert " area 0.0.0.0 authentication message-digest\n" in config

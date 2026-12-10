import csv
import errno
import json
from unittest.mock import patch

import pytest

import port_scanner as ps


def test_resolve_ports_profile():
    ports = ps._resolve_ports(profile="web")
    assert 80 in ports and 443 in ports
    assert ports == ps.PROFILES["web"]


def test_resolve_ports_explicit_sorted_and_unique():
    assert ps._resolve_ports(ports=[443, 80, 80, 22]) == [22, 80, 443]


def test_resolve_ports_range():
    assert ps._resolve_ports(start=2, end=4) == [2, 3, 4]


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"ports": [0]}, "out of range"),
        ({"ports": [65536]}, "out of range"),
        ({"start": 20, "end": 10}, "1 ≤ start ≤ end ≤ 65535"),
        ({"start": 0, "end": 10}, "1 ≤ start ≤ end ≤ 65535"),
        ({}, "Specify --profile"),
        ({"profile": "nope"}, "Unknown profile"),
    ],
)
def test_resolve_ports_rejects_invalid(kwargs, match):
    with pytest.raises(ValueError, match=match):
        ps._resolve_ports(**kwargs)


def test_resolve_targets_single_ip_and_cidr():
    assert ps._resolve_targets("192.0.2.10") == [("192.0.2.10", "192.0.2.10")]
    # /30 has two usable hosts
    assert ps._resolve_targets("192.0.2.0/30") == [
        ("192.0.2.1", "192.0.2.1"),
        ("192.0.2.2", "192.0.2.2"),
    ]
    # /32 has no "usable hosts" list, so the address itself is used
    assert ps._resolve_targets("192.0.2.10/32") == [("192.0.2.10", "192.0.2.10")]


def test_resolve_targets_hostname(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):
        return [(ps.socket.AF_INET, ps.socket.SOCK_STREAM, 0, "", ("203.0.113.5", 0))]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps._resolve_targets("example.test") == [("example.test", "203.0.113.5")]


def test_resolve_targets_unresolvable(monkeypatch):
    def fail(*args, **kwargs):
        raise ps.socket.gaierror(ps.socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(ps.socket, "getaddrinfo", fail)
    with pytest.raises(ValueError, match="Could not resolve"):
        ps._resolve_targets("no-such-host.invalid")


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_validate_timeout_rejects_non_positive(timeout):
    with pytest.raises(ValueError, match="Timeout"):
        ps._validate_timeout(timeout)


def test_validate_timeout_accepts_positive():
    assert ps._validate_timeout(0.5) == 0.5
    assert ps._validate_timeout(2) == 2.0


@pytest.mark.parametrize("threads", [0, -3, True, 1.5, "2"])
def test_validate_threads_rejects_invalid(threads):
    with pytest.raises(ValueError, match="Thread"):
        ps._validate_threads(threads)


def test_validate_threads_accepts_positive_int():
    assert ps._validate_threads(1) == 1
    assert ps._validate_threads(16) == 16
    assert ps._validate_threads(ps.THREADS_CAP) == ps.THREADS_CAP


def test_validate_threads_rejects_above_cap():
    with pytest.raises(ValueError, match="at most 500"):
        ps._validate_threads(ps.THREADS_CAP + 1)


def test_scan_one_open_closed_filtered(monkeypatch):
    class FakeSocket:
        def __init__(self, *args, **kwargs):
            self._err = None

        def settimeout(self, t):
            self.timeout = t

        def connect_ex(self, addr):
            ip, port = addr
            if port == 80:
                return 0
            if port == 81:
                return errno.ECONNREFUSED
            return errno.ETIMEDOUT

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(ps.socket, "socket", FakeSocket)
    monkeypatch.setattr(ps, "_get_service", lambda port: "http" if port == 80 else "?")
    monkeypatch.setattr(ps, "_grab_banner", lambda ip, port, timeout: "Apache")

    opened = ps._scan_one("192.0.2.10", 80, 0.1)
    assert opened.state == ps.PortState.OPEN
    assert opened.service == "http"
    assert opened.banner == "Apache"

    closed = ps._scan_one("192.0.2.10", 81, 0.1)
    assert closed.state == ps.PortState.CLOSED
    assert closed.banner == ""

    filtered = ps._scan_one("192.0.2.10", 82, 0.1)
    assert filtered.state == ps.PortState.FILTERED


def test_scan_result_save_json_and_text(tmp_path):
    from datetime import datetime

    scan = ps.ScanResult(
        target="192.0.2.10",
        target_ip="192.0.2.10",
        ports=[22, 80],
        started_at=datetime(2026, 1, 1, 0, 0, 0),
        finished_at=datetime(2026, 1, 1, 0, 0, 1),
        results=[
            ps.PortResult(22, ps.PortState.OPEN, service="ssh", banner="OpenSSH"),
            ps.PortResult(80, ps.PortState.CLOSED),
        ],
    )
    json_path = tmp_path / "report.json"
    scan.save(str(json_path))
    data = json.loads(json_path.read_text())
    assert data["summary"]["open"] == 1
    assert data["open_ports"][0]["port"] == 22
    assert "SSH" in data["open_ports"][0]["risk_hint"]

    text_path = tmp_path / "report.txt"
    scan.save(str(text_path))
    text = text_path.read_text()
    assert "Port Scan Report" in text
    assert "22" in text and "OpenSSH" in text
    assert "80" not in text  # closed ports are omitted from the text report


def test_main_rejects_bad_timeout_and_threads():
    assert ps.main(["192.0.2.10", "--ports", "80", "-t", "0"]) == 1
    assert ps.main(["192.0.2.10", "--ports", "80", "-t", "-1"]) == 1
    assert ps.main(["192.0.2.10", "--ports", "80", "-T", "0"]) == 1
    assert ps.main(["192.0.2.10", "--ports", "80", "-T", "501"]) == 1


def test_main_rejects_bad_ports():
    assert ps.main(["192.0.2.10", "--ports", "70000"]) == 1
    assert ps.main(["192.0.2.10", "--range", "20", "10"]) == 1


def test_parser_requires_a_port_selection():
    with pytest.raises(SystemExit):
        ps.build_parser().parse_args(["192.0.2.10"])


def test_wide_cidr_is_refused_before_it_is_expanded():
    with pytest.raises(ValueError, match="the limit is 256"):
        ps._resolve_targets("10.0.0.0/16")
    # A /24 is 254 hosts, just inside the default cap
    hosts = ps._resolve_targets("192.0.2.0/24")
    assert len(hosts) == 254


def test_max_hosts_can_be_raised_or_tightened():
    # /29 has 6 usable hosts
    hosts = ps._resolve_targets("192.0.2.0/29", max_hosts=6)
    assert len(hosts) == 6
    with pytest.raises(ValueError, match="the limit is 2"):
        ps._resolve_targets("192.0.2.0/29", max_hosts=2)
    with pytest.raises(ValueError, match="Host limit"):
        ps._resolve_targets("192.0.2.10", max_hosts=0)


def test_save_results_writes_all_hosts(tmp_path):
    from datetime import datetime

    def make(ip, port):
        return ps.ScanResult(
            target=ip,
            target_ip=ip,
            ports=[port],
            started_at=datetime(2026, 1, 1, 0, 0, 0),
            finished_at=datetime(2026, 1, 1, 0, 0, 1),
            results=[ps.PortResult(port, ps.PortState.OPEN, service="ssh")],
        )

    first, second = make("192.0.2.1", 22), make("192.0.2.2", 80)
    json_path = tmp_path / "net.json"
    ps.save_results([first, second], str(json_path))
    data = json.loads(json_path.read_text())
    assert [row["target_ip"] for row in data] == ["192.0.2.1", "192.0.2.2"]
    assert data[0]["open_ports"][0]["port"] == 22
    assert data[1]["open_ports"][0]["port"] == 80

    text_path = tmp_path / "net.txt"
    ps.save_results([first, second], str(text_path))
    text = text_path.read_text()
    assert "192.0.2.1" in text and "192.0.2.2" in text
    assert "22" in text and "80" in text


def test_save_results_empty_still_writes_a_file(tmp_path):
    path = tmp_path / "empty.txt"
    ps.save_results([], str(path))
    assert "No hosts with open ports" in path.read_text()
    json_path = tmp_path / "empty.json"
    ps.save_results([], str(json_path))
    assert json.loads(json_path.read_text()) == []


def test_main_saves_every_live_host_in_a_cidr(tmp_path, monkeypatch):
    from datetime import datetime

    live = [
        ps.ScanResult(
            target=ip,
            target_ip=ip,
            ports=[22],
            started_at=datetime(2026, 1, 1, 0, 0, 0),
            finished_at=datetime(2026, 1, 1, 0, 0, 1),
            results=[ps.PortResult(22, ps.PortState.OPEN, service="ssh")],
        )
        for ip in ("192.0.2.1", "192.0.2.2")
    ]

    def fake_scan_network(cidr, ports, timeout, threads, max_hosts=256, show_filtered=False):
        assert cidr == "192.0.2.0/30"
        assert show_filtered is False
        return live

    monkeypatch.setattr(ps, "scan_network", fake_scan_network)
    out = tmp_path / "out.json"
    assert ps.main(["192.0.2.0/30", "--ports", "22", "-o", str(out)]) == 0
    data = json.loads(out.read_text())
    assert len(data) == 2
    assert {row["target_ip"] for row in data} == {"192.0.2.1", "192.0.2.2"}


def test_main_rejects_a_cidr_above_the_host_cap():
    assert ps.main(["10.0.0.0/16", "--profile", "web"]) == 1
    assert ps.main(["192.0.2.0/29", "--ports", "22", "--max-hosts", "2"]) == 1
    assert ps.main(["192.0.2.0/29", "--ports", "22", "--max-hosts", "0"]) == 1


def test_resolve_targets_ipv6_literal_and_cidr():
    assert ps._resolve_targets("::1") == [("::1", "::1")]
    assert ps._resolve_targets("2001:db8::1") == [("2001:db8::1", "2001:db8::1")]
    # IPv6 has no broadcast, so /126 yields 3 addresses (all but ::0)
    hosts = ps._resolve_targets("2001:db8::/126")
    assert len(hosts) == 3
    assert hosts[0][1] == "2001:db8::1"


def test_resolve_targets_ipv6_hostname(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):
        return [
            (ps.socket.AF_INET6, ps.socket.SOCK_STREAM, 0, "", ("2001:db8::10", 0, 0, 0)),
        ]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps._resolve_targets("ipv6.test") == [("ipv6.test", "2001:db8::10")]


def test_resolve_targets_prefers_ipv4_when_both_exist(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):
        return [
            (ps.socket.AF_INET6, ps.socket.SOCK_STREAM, 0, "", ("2001:db8::1", 0, 0, 0)),
            (ps.socket.AF_INET, ps.socket.SOCK_STREAM, 0, "", ("203.0.113.9", 0)),
        ]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps._resolve_targets("dual.test") == [("dual.test", "203.0.113.9")]


def test_scan_one_uses_ipv6_sockets(monkeypatch):
    seen = {}

    class FakeSocket:
        def __init__(self, family, typ):
            seen["family"] = family

        def settimeout(self, t):
            pass

        def connect_ex(self, addr):
            seen["addr"] = addr
            return 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(ps.socket, "socket", FakeSocket)
    monkeypatch.setattr(ps, "_get_service", lambda port: "http")
    monkeypatch.setattr(ps, "_grab_banner", lambda ip, port, timeout: "")
    result = ps._scan_one("2001:db8::1", 80, 0.1)
    assert result.state == ps.PortState.OPEN
    assert seen["family"] == ps.socket.AF_INET6
    assert seen["addr"][0] == "2001:db8::1"


def test_scan_timestamps_are_utc():
    from datetime import timezone

    scan = ps.ScanResult(target="192.0.2.10", target_ip="192.0.2.10", ports=[80])
    assert scan.started_at.tzinfo is timezone.utc


def test_wide_ipv6_cidr_is_refused():
    # /120 has 255 usable addresses (256 - network), just inside the cap
    assert len(ps._resolve_targets("2001:db8::/120")) == 255
    with pytest.raises(ValueError, match="the limit is 256"):
        ps._resolve_targets("2001:db8::/119")


@pytest.mark.parametrize("target", ["", "   ", "\t"])
def test_resolve_targets_rejects_blank(target):
    with pytest.raises(ValueError, match="hostname, IP address, or CIDR"):
        ps._resolve_targets(target)


def test_resolve_targets_strips_surrounding_whitespace():
    assert ps._resolve_targets("  192.0.2.10  ") == [("192.0.2.10", "192.0.2.10")]
    assert ps._resolve_targets("\t192.0.2.0/30\n") == [
        ("192.0.2.1", "192.0.2.1"),
        ("192.0.2.2", "192.0.2.2"),
    ]
    assert ps._resolve_targets("  2001:db8::1  ") == [("2001:db8::1", "2001:db8::1")]


def test_resolve_targets_strips_whitespace_from_a_hostname(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):
        assert name == "example.test"
        return [(ps.socket.AF_INET, ps.socket.SOCK_STREAM, 0, "", ("203.0.113.5", 0))]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps._resolve_targets("  example.test  ") == [("example.test", "203.0.113.5")]


def test_resolve_targets_accepts_http_urls(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):
        assert name == "example.test"
        return [(ps.socket.AF_INET, ps.socket.SOCK_STREAM, 0, "", ("203.0.113.5", 0))]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps._resolve_targets("https://example.test/path?q=1") == [
        ("example.test", "203.0.113.5")
    ]
    assert ps._resolve_targets("http://example.test:8443/") == [
        ("example.test", "203.0.113.5")
    ]


def test_resolve_targets_url_with_ipv4_literal():
    assert ps._resolve_targets("https://192.0.2.10/foo") == [
        ("192.0.2.10", "192.0.2.10")
    ]


def test_resolve_targets_url_with_ipv6_literal():
    assert ps._resolve_targets("https://[2001:db8::1]/") == [
        ("2001:db8::1", "2001:db8::1")
    ]


def test_resolve_targets_rejects_url_credentials():
    with pytest.raises(ValueError, match="credentials"):
        ps._resolve_targets("https://user:pass@example.test/")


def test_resolve_targets_rejects_non_http_scheme():
    with pytest.raises(ValueError, match="only http and https"):
        ps._resolve_targets("ftp://example.test/")


def test_resolve_targets_bare_cidr_is_unchanged():
    assert ps._resolve_targets("192.0.2.0/30") == [
        ("192.0.2.1", "192.0.2.1"),
        ("192.0.2.2", "192.0.2.2"),
    ]


def test_parse_scan_target_reads_url_and_host_port():
    assert ps._parse_scan_target("https://example.test:8443/path") == (
        "example.test", 8443
    )
    assert ps._parse_scan_target("http://example.test/path") == (
        "example.test", None
    )
    assert ps._parse_scan_target("example.test:8443") == ("example.test", 8443)
    assert ps._parse_scan_target("192.0.2.10:22") == ("192.0.2.10", 22)
    assert ps._parse_scan_target("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert ps._parse_scan_target("2001:db8::1") == ("2001:db8::1", None)
    assert ps._parse_scan_target("192.0.2.0/30") == ("192.0.2.0/30", None)


def test_parse_scan_target_rejects_a_bad_port():
    with pytest.raises(ValueError, match="Port"):
        ps._parse_scan_target("example.test:0")
    with pytest.raises(ValueError, match="Port"):
        ps._parse_scan_target("example.test:70000")
    with pytest.raises(ValueError, match="Port"):
        ps._parse_scan_target("https://example.test:99999/")


def test_resolve_targets_strips_a_bare_host_port(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):
        assert name == "example.test"
        return [(ps.socket.AF_INET, ps.socket.SOCK_STREAM, 0, "", ("203.0.113.5", 0))]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps._resolve_targets("example.test:8443") == [
        ("example.test", "203.0.113.5")
    ]
    assert ps._resolve_targets("[2001:db8::1]:443") == [
        ("2001:db8::1", "2001:db8::1")
    ]


def test_with_explicit_port_adds_a_missing_port():
    assert ps._with_explicit_port([80, 443], 8443) == [80, 443, 8443]
    assert ps._with_explicit_port([80, 443], 443) == [80, 443]
    assert ps._with_explicit_port([80, 443], None) == [80, 443]


def test_main_includes_url_port_in_the_scan(monkeypatch):
    seen = {}

    def fake_scan_host(display, ip, port_list, timeout, max_threads, show_filtered=False):
        seen["ports"] = list(port_list)
        seen["target"] = (display, ip)
        return ps.ScanResult(target=display, target_ip=ip, ports=port_list)

    def fake_getaddrinfo(name, port, type=0):
        assert name == "192.0.2.10"
        return [(ps.socket.AF_INET, ps.socket.SOCK_STREAM, 0, "", ("192.0.2.10", 0))]

    monkeypatch.setattr(ps, "_scan_host", fake_scan_host)
    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    assert ps.main(["https://192.0.2.10:8443/", "--ports", "80", "443"]) == 0
    assert seen["ports"] == [80, 443, 8443]
    assert seen["target"] == ("192.0.2.10", "192.0.2.10")


def test_main_includes_host_port_in_the_scan(monkeypatch):
    seen = {}

    def fake_scan_host(display, ip, port_list, timeout, max_threads, show_filtered=False):
        seen["ports"] = list(port_list)
        return ps.ScanResult(target=display, target_ip=ip, ports=port_list)

    monkeypatch.setattr(ps, "_scan_host", fake_scan_host)
    assert ps.main(["192.0.2.10:22", "--profile", "web"]) == 0
    assert 22 in seen["ports"]


def test_main_rejects_url_credentials():
    assert ps.main(["https://user:secret@192.0.2.10/", "--ports", "80"]) == 1


def test_main_rejects_blank_target():
    assert ps.main(["", "--ports", "80"]) == 1
    assert ps.main(["   ", "--profile", "web"]) == 1


def test_main_returns_130_on_keyboard_interrupt(monkeypatch):
    def boom(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(ps, "_scan_host", boom)
    assert ps.main(["192.0.2.10", "--ports", "80"]) == 130


def test_sanitize_banner_escapes_control_characters():
    raw = "SSH-2.0-OpenSSH" + chr(0x1B) + "[31mowned" + chr(7)
    cleaned = ps._sanitize_banner(raw)
    assert cleaned == r"SSH-2.0-OpenSSH\x1b[31mowned\x07"
    assert chr(0x1B) not in cleaned
    assert chr(7) not in cleaned


def test_sanitize_banner_leaves_plain_text_and_caps_length():
    assert ps._sanitize_banner("OpenSSH") == "OpenSSH"
    assert ps._sanitize_banner("") == ""
    long = "A" * 200
    cleaned = ps._sanitize_banner(long)
    assert len(cleaned) == 80
    assert cleaned.endswith("…")


def test_reports_escape_control_characters_in_banners(tmp_path):
    result = ps.ScanResult(
        target="192.0.2.10",
        target_ip="192.0.2.10",
        ports=[22],
        results=[
            ps.PortResult(22, ps.PortState.OPEN, service="ssh",
                          banner="OpenSSH" + chr(0x1B) + "[0m"),
        ],
    )
    text_path = tmp_path / "report.txt"
    json_path = tmp_path / "report.json"
    result.save(str(text_path))
    result.save(str(json_path))
    text = text_path.read_text()
    data = json.loads(json_path.read_text())
    assert r"\x1b" in text
    assert chr(0x1B) not in text
    assert data["open_ports"][0]["banner"] == r"OpenSSH\x1b[0m"
    assert chr(0x1B) not in data["open_ports"][0]["banner"]



def test_save_rejects_a_directory(tmp_path):
    result = ps.ScanResult(
        target="192.0.2.10",
        target_ip="192.0.2.10",
        ports=[80],
        results=[ps.PortResult(80, ps.PortState.OPEN, service="http")],
    )
    with pytest.raises(ValueError, match="directory, not a file"):
        result.save(str(tmp_path))
    # The directory must be left empty — nothing written into it.
    assert list(tmp_path.iterdir()) == []


def test_save_results_rejects_a_directory(tmp_path):
    result = ps.ScanResult(
        target="192.0.2.10",
        target_ip="192.0.2.10",
        ports=[80],
        results=[ps.PortResult(80, ps.PortState.OPEN, service="http")],
    )
    with pytest.raises(ValueError, match="directory, not a file"):
        ps.save_results([result], str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def _csv_scan(target="192.0.2.10", results=None):
    return ps.ScanResult(target=target, target_ip=target, ports=[22, 80, 443],
                         results=results or [])


def test_save_csv_lists_open_ports(tmp_path):
    scan = _csv_scan(results=[
        ps.PortResult(22, ps.PortState.OPEN, service="ssh", banner="SSH-2.0-OpenSSH_9.6"),
        ps.PortResult(80, ps.PortState.CLOSED),
        ps.PortResult(443, ps.PortState.OPEN, service="https", banner='nginx, "edge"'),
    ])
    path = tmp_path / "report.csv"
    scan.save(str(path))
    rows = list(csv.reader(path.read_text(encoding="utf-8").splitlines()))
    assert rows[0] == ["target", "target_ip", "port", "state", "service", "banner", "risk_hint"]
    assert [r[2] for r in rows[1:]] == ["22", "443"]
    assert rows[1][:6] == ["192.0.2.10", "192.0.2.10", "22", "open", "ssh", "SSH-2.0-OpenSSH_9.6"]
    assert rows[2][5] == 'nginx, "edge"'


def test_save_results_csv_combines_hosts_and_handles_none_open(tmp_path):
    a = _csv_scan("192.0.2.1", [ps.PortResult(22, ps.PortState.OPEN, service="ssh")])
    b = _csv_scan("192.0.2.2", [ps.PortResult(80, ps.PortState.FILTERED)])
    path = tmp_path / "net.CSV"
    ps.save_results([a, b], str(path))
    rows = list(csv.reader(path.read_text(encoding="utf-8").splitlines()))
    assert len(rows) == 2
    assert rows[1][0] == "192.0.2.1" and rows[1][2] == "22"

    empty = tmp_path / "empty.csv"
    ps.save_results([], str(empty))
    assert empty.read_text(encoding="utf-8") == ",".join(ps.CSV_COLUMNS) + "\n"


def test_csv_neutralizes_formula_like_banners(tmp_path):
    scan = _csv_scan(results=[
        ps.PortResult(80, ps.PortState.OPEN, service="http", banner="=HYPERLINK(1)"),
    ])
    path = tmp_path / "f.csv"
    scan.save(str(path))
    rows = list(csv.reader(path.read_text(encoding="utf-8").splitlines()))
    assert rows[1][5] == "'=HYPERLINK(1)"

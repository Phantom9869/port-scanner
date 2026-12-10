# port_scanner.py
import errno
import csv
import io
import json
import socket
import sys
import threading
import ipaddress
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

# ── Constants ─────────────────────────────────────────────────────────

DEFAULT_TIMEOUT = 1.0
DEFAULT_THREADS = 300
THREADS_CAP     = 500
DEFAULT_MAX_HOSTS = 256

def _validate_timeout(timeout: float) -> float:
    """Require a positive, finite per-port timeout."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("Timeout must be a positive number of seconds.")
    value = float(timeout)
    if value != value or value == float("inf") or value <= 0:
        raise ValueError("Timeout must be a positive, finite number of seconds.")
    return value

def _validate_threads(threads: int) -> int:
    """Require a thread count of at least 1 and at most THREADS_CAP."""
    if isinstance(threads, bool) or not isinstance(threads, int) or threads < 1:
        raise ValueError("Thread count must be an integer of at least 1.")
    if threads > THREADS_CAP:
        raise ValueError(f"Thread count must be at most {THREADS_CAP}.")
    return threads

def _validate_max_hosts(max_hosts: int) -> int:
    """Require a host cap of at least 1."""
    if isinstance(max_hosts, bool) or not isinstance(max_hosts, int) or max_hosts < 1:
        raise ValueError("Host limit must be an integer of at least 1.")
    return max_hosts

def _usable_host_count(net: ipaddress._BaseNetwork) -> int:
    """How many addresses _resolve_targets would scan for this network.

    IPv4 networks exclude the network and broadcast addresses except for
    /31 and /32. IPv6 has no broadcast, so everything but the network
    address is included, except /127 which yields both addresses.
    """
    if net.num_addresses == 1:
        return 1
    if net.num_addresses == 2:
        return 2
    if net.version == 6:
        return int(net.num_addresses) - 1
    return int(net.num_addresses) - 2

# ── Port profiles ─────────────────────────────────────────────────────

PROFILES: dict[str, list[int]] = {
    "top20": [21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
              143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080],
    "top100": sorted({
        21, 22, 23, 25, 53, 80, 88, 110, 111, 119, 123, 135, 139, 143,
        161, 194, 389, 443, 445, 465, 514, 515, 587, 631, 636, 873,
        993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2082, 2083,
        2086, 2087, 2095, 2096, 3306, 3389, 4444, 5000, 5432, 5900,
        6379, 6667, 7001, 7070, 8000, 8008, 8080, 8443, 8888, 9090,
        9200, 9300, 10000, 27017,
    }),
    "web":  [80, 443, 8000, 8008, 8080, 8443, 8888, 9090, 9443],
    "db":   [1433, 1521, 3306, 5432, 6379, 9200, 27017, 28015],
    "mail": [25, 110, 143, 465, 587, 993, 995],
}

# ── Risk hints ────────────────────────────────────────────────────────

RISK_HINTS: dict[int, str] = {
    21:    "FTP — cleartext credentials; check for anonymous login",
    22:    "SSH — ensure key-auth only, password auth disabled",
    23:    "Telnet — cleartext protocol; replace with SSH",
    25:    "SMTP — check for open relay misconfiguration",
    53:    "DNS — test for zone transfer (AXFR) exposure",
    80:    "HTTP — no encryption; consider redirecting to HTTPS",
    110:   "POP3 — cleartext; prefer POP3S (port 995)",
    111:   "RPCBind — commonly exploited for NFS attacks",
    135:   "RPC/DCOM — high-value Windows attack surface",
    139:   "NetBIOS — legacy SMB; disable if unused",
    143:   "IMAP — cleartext; prefer IMAPS (port 993)",
    161:   "SNMP — default community strings often unchanged",
    445:   "SMB — patch for EternalBlue (MS17-010)",
    1433:  "MSSQL — database port; should not be internet-facing",
    1521:  "Oracle DB — should not be internet-facing",
    3306:  "MySQL — should not be internet-facing",
    3389:  "RDP — common brute-force target; restrict to VPN",
    4444:  "⚠  Common Metasploit/reverse shell default — investigate",
    5432:  "PostgreSQL — should not be internet-facing",
    5900:  "VNC — ensure strong authentication is configured",
    6379:  "Redis — often runs without authentication by default",
    8080:  "HTTP alt — may be proxy, dev server, or admin panel",
    9200:  "Elasticsearch — often unauthenticated by default",
    27017: "MongoDB — often unauthenticated by default",
}

# ── Enums ─────────────────────────────────────────────────────────────

class PortState(Enum):
    OPEN     = "open"
    CLOSED   = "closed"    # TCP RST received — host actively refused
    FILTERED = "filtered"  # Timeout — firewall likely dropped the packet

# ── Data ──────────────────────────────────────────────────────────────

@dataclass
class PortResult:
    port:    int
    state:   PortState
    service: str = ""
    banner:  str = ""

    @property
    def risk_hint(self) -> str:
        return RISK_HINTS.get(self.port, "")

    def to_dict(self) -> dict:
        return {
            "port": self.port, "state": self.state.value,
            "service": self.service, "banner": _sanitize_banner(self.banner),
            "risk_hint": self.risk_hint,
        }

@dataclass
class ScanResult:
    target:      str
    target_ip:   str
    ports:       list[int]        # actual list scanned — may be non-contiguous
    started_at:  datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    results:     list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self)     -> list[PortResult]:
        return [r for r in self.results if r.state == PortState.OPEN]
    @property
    def closed_ports(self)   -> list[PortResult]:
        return [r for r in self.results if r.state == PortState.CLOSED]
    @property
    def filtered_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.state == PortState.FILTERED]

    @property
    def elapsed(self) -> float:
        return (self.finished_at - self.started_at).total_seconds() if self.finished_at else 0.0

    def to_dict(self) -> dict:
        return {
            "target": self.target, "target_ip": self.target_ip,
            "ports_scanned": len(self.ports),
            "started_at":    self.started_at.isoformat(),
            "finished_at":   self.finished_at.isoformat() if self.finished_at else None,
            "elapsed_s":     round(self.elapsed, 2),
            "summary": {
                "open":     len(self.open_ports),
                "closed":   len(self.closed_ports),
                "filtered": len(self.filtered_ports),
            },
            "open_ports": [r.to_dict() for r in self.open_ports],
        }

    def save(self, path: str) -> None:
        """Infer format from extension — .json, .csv, or plain text for everything else."""
        p = _require_output_file(path)
        suffix = p.suffix.lower()
        if suffix == ".json":
            content = json.dumps(self.to_dict(), indent=2)
        elif suffix == ".csv":
            content = _results_as_csv([self])
        else:
            content = self._as_text()
        try:
            p.write_text(content, encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"Could not write report to {path}: {exc}") from exc
        print(f"  Report saved → '{path}'")

    def _as_text(self) -> str:
        lines = [
            "Port Scan Report",
            f"Target   : {self.target} ({self.target_ip})",
            f"Elapsed  : {self.elapsed:.2f}s",
            f"Open={len(self.open_ports)}  Closed={len(self.closed_ports)}  Filtered={len(self.filtered_ports)}",
            "", f"{'PORT':<8} {'SERVICE':<14} BANNER", "─" * 60,
        ]
        for r in self.open_ports:
            lines.append(f"{r.port:<8} {r.service:<14} {_sanitize_banner(r.banner)}")
            if r.risk_hint:
                lines.append(f"{'':8} ⚠  {r.risk_hint}")
        return "\n".join(lines)

CSV_COLUMNS = ["target", "target_ip", "port", "state", "service", "banner", "risk_hint"]


def _csv_safe(value: str) -> str:
    """Keep spreadsheet apps from running a banner that starts like a formula."""
    if value and value[0] in "=+-@\t\r":
        return "'" + value
    return value


def _results_as_csv(results: list["ScanResult"]) -> str:
    """One row per open port, with the host it belongs to."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for scan in results:
        for r in scan.open_ports:
            writer.writerow([
                scan.target, scan.target_ip, r.port, r.state.value,
                _csv_safe(r.service), _csv_safe(_sanitize_banner(r.banner)),
                _csv_safe(r.risk_hint),
            ])
    return buf.getvalue()


def _require_output_file(path: str) -> Path:
    """Resolve a report path, refusing a directory so we never write into one."""
    output = Path(path)
    if output.is_dir():
        raise ValueError(f"Output path is a directory, not a file: '{path}'")
    return output


def save_results(results: list["ScanResult"], path: str) -> None:
    """Write one or more scan results to path.

    A single result is saved the same way as ScanResult.save. Several
    results become a JSON array (for .json) or text reports joined with
    a blank line. An empty list still writes a file, so a CIDR scan
    that found no open ports is recorded.
    """
    p = _require_output_file(path)
    if p.suffix.lower() == ".json":
        payload = results[0].to_dict() if len(results) == 1 else [r.to_dict() for r in results]
        content = json.dumps(payload, indent=2)
    elif p.suffix.lower() == ".csv":
        content = _results_as_csv(results)
    elif not results:
        content = "No hosts with open ports.\n"
    else:
        content = "\n\n".join(r._as_text() for r in results)
    try:
        p.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Could not write report to {path}: {exc}") from exc
    print(f"  Report saved → '{path}'")


# ── Scanning helpers ──────────────────────────────────────────────────

def _ip_family(ip: str) -> int:
    """AF_INET or AF_INET6 for a literal address."""
    return socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET


def _get_service(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "?"

def _sanitize_banner(text: str, limit: int = 80) -> str:
    """Escape control characters in a service banner and cap its length.

    Banners are attacker-controlled bytes from a remote port, so raw ESC
    or other controls must not be written to the terminal or a report.
    """
    if not text:
        return ""
    out = "".join(
        c if c.isprintable() else (
            f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}"
        )
        for c in text
    )
    return out if len(out) <= limit else out[: limit - 1] + "…"


def _grab_banner(ip: str, port: int, timeout: float) -> str:
    try:
        with socket.socket(_ip_family(ip), socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            try:
                raw = s.recv(1024)
            except socket.timeout:
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                raw = s.recv(1024)
            banner = raw.decode(errors="ignore").strip()
            first = banner.splitlines()[0] if banner else ""
            return _sanitize_banner(first)
    except Exception:
        return ""

_CONN_REFUSED = {errno.ECONNREFUSED, 10061}  # 10061 = WSAECONNREFUSED on Windows

def _scan_one(ip: str, port: int, timeout: float) -> PortResult:
    """Scan one TCP port. Distinguishes open / closed (RST) / filtered (timeout)."""
    with socket.socket(_ip_family(ip), socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        err = s.connect_ex((ip, port))

    if err == 0:
        return PortResult(
            port=port, state=PortState.OPEN,
            service=_get_service(port),
            banner=_grab_banner(ip, port, timeout),
        )
    state = PortState.CLOSED if err in _CONN_REFUSED else PortState.FILTERED
    return PortResult(port=port, state=state)

# ── Resolution helpers ────────────────────────────────────────────────

def _resolve_ports(
    profile: str | None       = None,
    start:   int | None       = None,
    end:     int | None       = None,
    ports:   list[int] | None = None,
) -> list[int]:
    if profile:
        if profile not in PROFILES:
            raise ValueError(f"Unknown profile '{profile}'. Valid: {list(PROFILES)}")
        return list(PROFILES[profile])
    if ports:
        for p in ports:
            if not (1 <= p <= 65535):
                raise ValueError(f"Port {p} out of range 1–65535.")
        return sorted(set(ports))
    if start is not None and end is not None:
        if not (1 <= start <= end <= 65535):
            raise ValueError("Ports must satisfy 1 ≤ start ≤ end ≤ 65535.")
        return list(range(start, end + 1))
    raise ValueError("Specify --profile, --ports, or --range.")

def _host_from_url(target: str) -> str | None:
    """Return the host from an http(s) URL, or None if target is not a URL.

    Credentials are refused so a pasted ``https://user:pass@host/`` cannot
    leak into DNS or the report. A bare hostname or CIDR is left alone.
    """
    if "://" not in target:
        return None
    parts = urlsplit(target)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("only http and https targets are supported")
    if parts.username or parts.password:
        raise ValueError("credentials in the target URL are not allowed")
    if not parts.hostname:
        raise ValueError("Target must be a hostname, IP address, or CIDR range.")
    return parts.hostname


def _parse_port(value: str) -> int:
    if not value.isdigit():
        raise ValueError("Port must be an integer in the range 1–65535.")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError(f"Port {port} out of range 1–65535.")
    return port


def _parse_scan_target(target: str) -> tuple[str, int | None]:
    """Split a target into (host or CIDR, explicit port or None).

    An http(s) URL may carry a port (``https://host:8443/``). A bare
    ``host:port`` or ``[IPv6]:port`` is also accepted. A CIDR, a plain
    hostname, or an IPv6 literal without brackets is returned unchanged
    with no port. Credentials in a URL are still refused.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target must be a hostname, IP address, or CIDR range.")
    target = target.strip()
    host = _host_from_url(target)
    if host is not None:
        try:
            port = urlsplit(target).port
        except ValueError as exc:
            raise ValueError("Port must be an integer in the range 1–65535.") from exc
        return host, port

    if target.startswith("[") and "]" in target:
        close = target.index("]")
        host = target[1:close]
        rest = target[close + 1 :]
        if rest.startswith(":"):
            return host, _parse_port(rest[1:].split("/", 1)[0])
        if rest in ("",) or rest.startswith("/"):
            return host, None
        raise ValueError("Target must be a hostname, IP address, or CIDR range.")

    # A single colon with a numeric port, e.g. example.com:8443 or 192.0.2.1:22.
    # IPv6 literals have more than one colon and are left alone here.
    if target.count(":") == 1:
        host, port_text = target.rsplit(":", 1)
        port_text = port_text.split("/", 1)[0]
        if host and (port_text.isdigit() or port_text == ""):
            return host, _parse_port(port_text)
    return target, None


def _with_explicit_port(port_list: list[int], port: int | None) -> list[int]:
    """Return port_list, adding an explicit target port when it is missing."""
    if port is None or port in port_list:
        return list(port_list)
    return sorted(set(port_list) | {port})


def _resolve_targets(
    target: str,
    max_hosts: int = DEFAULT_MAX_HOSTS,
) -> list[tuple[str, str]]:
    """Accept hostname, single IP, CIDR, an http(s) URL, or host:port.

    Returns [(display_name, ip), …]. A CIDR wider than ``max_hosts`` is
    refused before the address list is built, so a typo like 10.0.0.0/8
    cannot expand into millions of targets. An explicit port is stripped
    before resolution; callers can read it with ``_parse_scan_target``.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target must be a hostname, IP address, or CIDR range.")
    target, _port = _parse_scan_target(target.strip())
    max_hosts = _validate_max_hosts(max_hosts)
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        net = None
    if net is not None:
        count = _usable_host_count(net)
        if count > max_hosts:
            raise ValueError(
                f"{target} has {count} hosts; the limit is {max_hosts}. "
                "Use a tighter prefix or raise --max-hosts."
            )
        hosts = list(net.hosts()) or [net.network_address]
        return [(str(h), str(h)) for h in hosts]
    try:
        infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve '{target}': {exc}") from exc
    seen = set()
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    if not ips:
        raise ValueError(f"Could not resolve '{target}'")
    def _version(ip: str) -> int:
        return ipaddress.ip_address(ip.split("%", 1)[0]).version
    v4 = [ip for ip in ips if _version(ip) == 4]
    v6 = [ip for ip in ips if _version(ip) == 6]
    return [(target, (v4 or v6)[0])]

# ── Core ──────────────────────────────────────────────────────────────

_lock = threading.Lock()

def _scan_host(
    display:       str,
    ip:            str,
    port_list:     list[int],
    timeout:       float,
    max_threads:   int,
    show_filtered: bool = False,
) -> ScanResult:
    timeout = _validate_timeout(timeout)
    max_threads = _validate_threads(max_threads)
    scan  = ScanResult(target=display, target_ip=ip, ports=port_list)
    total = len(port_list)
    _print_header(scan, total)

    done = 0
    with ThreadPoolExecutor(max_workers=min(max_threads, total, THREADS_CAP)) as pool:
        futures = {pool.submit(_scan_one, ip, p, timeout): p for p in port_list}
        for future in as_completed(futures):
            result = future.result()
            done  += 1
            with _lock:
                scan.results.append(result)
                if result.state == PortState.OPEN:
                    svc = f"({result.service})" if result.service != "?" else ""
                    print(f"  [OPEN]     {result.port:<6} {svc}")
                elif result.state == PortState.FILTERED and show_filtered:
                    print(f"  [FILTERED] {result.port}")
                pct = int(done / total * 100)
                print(f"  {done}/{total}  ({pct}%)…", end="\r", flush=True)

    print()
    scan.finished_at = datetime.now(timezone.utc)
    scan.results.sort(key=lambda r: r.port)
    _print_summary(scan)
    return scan

def scan_network(
    cidr:        str,
    port_list:   list[int],
    timeout:     float = DEFAULT_TIMEOUT,
    max_threads: int   = DEFAULT_THREADS,
    max_hosts:   int   = DEFAULT_MAX_HOSTS,
    show_filtered: bool = False,
) -> list[ScanResult]:
    """
    Scan every host in a CIDR block.
    Hosts are scanned sequentially; ports within each host are threaded.
    Returns only results with at least one open port.
    """
    if isinstance(cidr, str):
        cidr = cidr.strip()
        _, extra_port = _parse_scan_target(cidr)
        port_list = _with_explicit_port(port_list, extra_port)
    targets = _resolve_targets(cidr, max_hosts=max_hosts)
    w = 58
    print(f"\n{'─'*w}")
    print(f"  Network Scan : {cidr}")
    print(f"  Hosts        : {len(targets)}")
    print(f"  Ports each   : {len(port_list)}")
    print(f"{'─'*w}\n")

    live: list[ScanResult] = []
    for i, (display, ip) in enumerate(targets, 1):
        print(f"  [{i}/{len(targets)}] {ip}")
        try:
            r = _scan_host(display, ip, port_list, timeout, max_threads, show_filtered)
            if r.open_ports:
                live.append(r)
        except Exception as e:
            print(f"  [SKIP] {ip}: {e}")

    print(f"\n{'─'*w}")
    print(f"  Network scan complete — {len(live)}/{len(targets)} hosts with open ports")
    for r in live:
        ports_str = ", ".join(str(p.port) for p in r.open_ports)
        print(f"    {r.target_ip:<18} open: {ports_str}")
    print(f"{'─'*w}\n")
    return live

# ── Display ───────────────────────────────────────────────────────────

def _print_header(scan: ScanResult, total: int) -> None:
    w = 58
    print(f"\n{'─'*w}")
    print(f"  Target  : {scan.target}  ({scan.target_ip})")
    print(f"  Ports   : {total} port(s)")
    print(f"  Started : {scan.started_at.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'─'*w}\n")

def _print_summary(scan: ScanResult) -> None:
    w = 58
    print(f"\n{'─'*w}")
    print(f"  Done in {scan.elapsed:.2f}s")
    print(f"  open={len(scan.open_ports)}  "
          f"closed={len(scan.closed_ports)}  "
          f"filtered={len(scan.filtered_ports)}")

    if scan.open_ports:
        print(f"\n  {'PORT':<8} {'SERVICE':<14} BANNER")
        print(f"  {'─'*50}")
        for r in scan.open_ports:
            print(f"  {r.port:<8} {r.service:<14} {_sanitize_banner(r.banner)}")
            if r.risk_hint:
                print(f"  {'':8} ⚠  {r.risk_hint}")
    print(f"{'─'*w}\n")

# ── CLI ───────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scan",
        description="TCP port scanner — threaded, with banner grabbing, "
                    "risk hints, profiles, and CIDR support",
    )
    parser.add_argument("target",
                        help="IP, hostname, CIDR, http(s) URL, or host:port")

    pg = parser.add_mutually_exclusive_group(required=True)
    pg.add_argument("--profile", choices=list(PROFILES),
                    help=f"Named port set: {list(PROFILES)}")
    pg.add_argument("--range",  nargs=2, type=int, metavar=("START", "END"),
                    help="Port range  (e.g. --range 1 1024)")
    pg.add_argument("--ports",  nargs="+", type=int, metavar="PORT",
                    help="Explicit ports  (e.g. --ports 22 80 443)")

    parser.add_argument("-t", "--timeout",      type=float, default=DEFAULT_TIMEOUT,
                        help=f"Per-port timeout in seconds (default {DEFAULT_TIMEOUT})")
    parser.add_argument("-T", "--threads",      type=int,   default=DEFAULT_THREADS,
                        help=f"Thread pool size (default {DEFAULT_THREADS}, cap {THREADS_CAP})")
    parser.add_argument("--show-filtered",      action="store_true",
                        help="Print filtered (timed-out) ports during scan")
    parser.add_argument("-o", "--output",       default=None,
                        help="Save report; format inferred from extension (.json, .csv or .txt)")
    parser.add_argument("--max-hosts", type=int, default=DEFAULT_MAX_HOSTS, metavar="N",
                        help=f"Maximum hosts to scan in a CIDR block (default {DEFAULT_MAX_HOSTS})")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        timeout = _validate_timeout(args.timeout)
        threads = _validate_threads(args.threads)
        max_hosts = _validate_max_hosts(args.max_hosts)
        port_list = _resolve_ports(
            args.profile,
            *(args.range or (None, None)),
            args.ports,
        )
        args.target = args.target.strip()
        _, extra_port = _parse_scan_target(args.target)
        port_list = _with_explicit_port(port_list, extra_port)
        targets = _resolve_targets(args.target, max_hosts=max_hosts)

        if len(targets) > 1:
            results = scan_network(
                args.target, port_list, timeout, threads,
                max_hosts=max_hosts, show_filtered=args.show_filtered,
            )
            if args.output:
                save_results(results, args.output)
        else:
            display, ip = targets[0]
            result = _scan_host(display, ip, port_list,
                                timeout, threads, args.show_filtered)
            if args.output:
                result.save(args.output)
        return 0
    except ValueError as e:
        print(f"\n  Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n  Scan interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())

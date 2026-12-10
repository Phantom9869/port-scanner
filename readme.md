# Port Scanner

A command-line TCP port scanner. It can scan an IPv4 or IPv6 address, a
hostname, a CIDR block, an http(s) URL, or a ``host:port`` target, grab
banners from open ports, and print short risk hints for common services.

## Install

```
python3 -m pip install .
scan 127.0.0.1 --profile web
```

You can also run it without installing:

```
python3 port_scanner.py 127.0.0.1 --profile web
```

## Usage

```
scan TARGET --profile top20
scan TARGET --ports 22 80 443
scan TARGET --range 1 1024
scan 192.0.2.0/30 --profile web -o report.json
scan example.com --profile web -t 0.5 -T 50
```

`TARGET` may be an IPv4 or IPv6 address, a hostname, a CIDR block, an
`http://` or `https://` URL, or `host:port` (including `[IPv6]:port`).
A path and query on a URL are ignored. An explicit port in a URL or
`host:port` target is added to the ports being scanned. Credentials in a
URL are rejected. A CIDR is limited to 256 hosts by default; pass
`--max-hosts` to raise that cap.

| Flag | Description |
|---|---|
| `--profile` | Named port set: `top20`, `top100`, `web`, `db`, or `mail`. |
| `--ports` | Explicit ports, for example `--ports 22 80 443`. |
| `--range START END` | Inclusive port range, for example `--range 1 1024`. |
| `-t`, `--timeout` | Per-port timeout in seconds (default 1). |
| `-T`, `--threads` | Thread pool size (default 300, cap 500). |
| `--show-filtered` | Print filtered (timed-out) ports during the scan. |
| `-o`, `--output` | Save a report. A `.json` extension writes JSON, `.csv` writes one row per open port (with a header row), and anything else writes text. |
| `--max-hosts N` | Maximum hosts to scan in a CIDR block (default 256). |

One of `--profile`, `--ports`, or `--range` is required.

## Tests

```
python3 -m pip install pytest
python3 -m pytest -q
```

Sockets are mocked, so the tests do not send packets.

## Concepts Demonstrated

- TCP/IP socket programming
- Network reconnaissance basics
- Python scripting

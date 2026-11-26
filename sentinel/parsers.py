"""Parsers for the log formats used in the homelab.

Supported sources:
- pfSense / OPNsense firewall logs (``filterlog`` lines, sent over syslog)
- OpenSSH authentication logs (``sshd`` lines from /var/log/auth.log)

Every parser turns a raw line into a small dataclass, or returns ``None``
when the line is not relevant. Parsing never raises on bad input: logs are
messy and one malformed line must not stop the analysis.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

# "Nov 26 10:15:02 pfsense filterlog[4242]: <csv>"
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<prog>[\w\-/\.]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)


@dataclass(frozen=True)
class FirewallEvent:
    time: datetime
    interface: str
    action: str          # pass | block | reject
    direction: str       # in | out
    proto: str           # tcp | udp | icmp | ...
    src: str
    dst: str
    src_port: Optional[int]
    dst_port: Optional[int]


@dataclass(frozen=True)
class AuthEvent:
    time: datetime
    host: str
    outcome: str         # failed | accepted | invalid_user
    user: str
    src: str


def _parse_time(raw: str, year: int) -> Optional[datetime]:
    try:
        return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _int(value: str) -> Optional[int]:
    return int(value) if value.isdigit() else None


def parse_filterlog(line: str, year: int) -> Optional[FirewallEvent]:
    """Parse one pfSense ``filterlog`` line (IPv4, TCP/UDP/ICMP).

    CSV layout (pfSense filterlog format, IPv4):
    0 rule, 1 sub-rule, 2 anchor, 3 tracker, 4 interface, 5 reason, 6 action,
    7 direction, 8 ip version, 9 tos, 10 ecn, 11 ttl, 12 id, 13 offset,
    14 flags, 15 proto id, 16 proto, 17 length, 18 src, 19 dst,
    then for TCP/UDP: 20 src port, 21 dst port, 22 data length, ...
    """
    m = SYSLOG_RE.match(line.strip())
    if not m or not m.group("prog").startswith("filterlog"):
        return None
    f = m.group("msg").split(",")
    if len(f) < 20 or f[8] != "4":
        return None
    time = _parse_time(m.group("ts"), year)
    if time is None:
        return None
    proto = f[16].lower()
    src_port = dst_port = None
    if proto in ("tcp", "udp") and len(f) >= 22:
        src_port, dst_port = _int(f[20]), _int(f[21])
    return FirewallEvent(time, f[4], f[6], f[7], proto, f[18], f[19], src_port, dst_port)


SSH_PATTERNS = [
    (re.compile(r"Failed password for invalid user (?P<user>\S+) from (?P<src>[\d\.]+)"), "invalid_user"),
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<src>[\d\.]+)"), "invalid_user"),
    (re.compile(r"Failed password for (?P<user>\S+) from (?P<src>[\d\.]+)"), "failed"),
    (re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<src>[\d\.]+)"), "accepted"),
]


def parse_auth(line: str, year: int) -> Optional[AuthEvent]:
    """Parse one OpenSSH line from auth.log."""
    m = SYSLOG_RE.match(line.strip())
    if not m or not m.group("prog").startswith("sshd"):
        return None
    time = _parse_time(m.group("ts"), year)
    if time is None:
        return None
    for pattern, outcome in SSH_PATTERNS:
        hit = pattern.search(m.group("msg"))
        if hit:
            return AuthEvent(time, m.group("host"), outcome, hit.group("user"), hit.group("src"))
    return None


def read_events(lines: Iterable[str], year: int) -> tuple[list[FirewallEvent], list[AuthEvent]]:
    """Sort a mixed stream of log lines into firewall and auth events."""
    fw: list[FirewallEvent] = []
    auth: list[AuthEvent] = []
    for line in lines:
        ev = parse_filterlog(line, year)
        if ev:
            fw.append(ev)
            continue
        ev2 = parse_auth(line, year)
        if ev2:
            auth.append(ev2)
    return fw, auth


def iter_files(paths: Iterable[str]) -> Iterator[str]:
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh

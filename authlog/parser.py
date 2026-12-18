"""Parse Linux auth.log / secure lines into structured events.

Supports the common sshd and sudo formats found in /var/log/auth.log
(Debian/Ubuntu) and /var/log/secure (RHEL/CentOS). Pure standard library.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

# Dec 18 21:24:50 host sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2
_SYSLOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
# 2026-12-18T21:24:50.123456+05:00 host sshd[1234]: ...
_ISO = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)

_PATTERNS = [
    ("failed_login", re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")),
    ("failed_login", re.compile(r"authentication failure;.*(?:rhost=(?P<ip>\S+))?.*?(?:user=(?P<user>\S+))?$")),
    ("successful_login", re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)")),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")),
    ("sudo", re.compile(r"^\s*(?P<user>\S+)\s+:.*COMMAND=(?P<command>.*)$")),
    ("sudo_failed", re.compile(r"^\s*(?P<user>\S+)\s+:.*(?:incorrect password|NOT in sudoers|authentication failure)")),
    ("session_opened", re.compile(r"session opened for user (?P<user>\S+)")),
    ("session_closed", re.compile(r"session closed for user (?P<user>\S+)")),
    ("disconnect", re.compile(r"Disconnected from (?:invalid user )?(?P<user>\S+) (?P<ip>\S+)")),
    ("max_auth", re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")),
]


@dataclass
class Event:
    timestamp: datetime | None
    host: str
    service: str
    kind: str
    user: str | None = None
    ip: str | None = None
    message: str = ""
    raw: str = ""
    extra: dict = field(default_factory=dict)


def _parse_timestamp(month: str, day: str, time_: str, year: int) -> datetime | None:
    try:
        return datetime.strptime(f"{year} {month} {int(day):02d} {time_}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one log line; return None for blank/unrecognised lines."""
    line = line.rstrip("\n")
    if not line.strip():
        return None
    year = year or datetime.now().year
    ts = host = service = message = None
    m = _ISO.match(line)
    if m:
        raw_stamp = m.group("stamp").replace("Z", "+00:00")
        try:
            ts = datetime.fromisoformat(raw_stamp).replace(tzinfo=None)
        except ValueError:
            ts = None
        host, service, message = m.group("host"), m.group("service"), m.group("message")
    else:
        m = _SYSLOG.match(line)
        if not m:
            return None
        ts = _parse_timestamp(m.group("month"), m.group("day"), m.group("time"), year)
        host, service, message = m.group("host"), m.group("service"), m.group("message")

    for kind, pattern in _PATTERNS:
        pm = pattern.search(message)
        if pm:
            groups = pm.groupdict()
            return Event(
                timestamp=ts, host=host, service=service, kind=kind,
                user=groups.get("user"), ip=groups.get("ip"),
                message=message, raw=line,
                extra={k: v for k, v in groups.items() if k not in ("user", "ip") and v},
            )
    return Event(timestamp=ts, host=host, service=service, kind="other", message=message, raw=line)


def parse_lines(lines, year: int | None = None) -> list[Event]:
    return [e for e in (parse_line(line, year=year) for line in lines) if e is not None]

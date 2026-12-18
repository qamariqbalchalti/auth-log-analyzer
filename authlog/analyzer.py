"""Detection logic: brute-force bursts, top attackers, targeted users."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .parser import Event

FAILURE_KINDS = {"failed_login", "invalid_user", "max_auth"}


@dataclass
class Alert:
    ip: str
    failures: int
    users_tried: list[str]
    first_seen: str | None
    last_seen: str | None
    severity: str  # medium | high | critical
    succeeded_after: bool = False


@dataclass
class Report:
    total_events: int = 0
    counts_by_kind: dict = field(default_factory=dict)
    top_attacker_ips: list = field(default_factory=list)   # [(ip, failures)]
    top_targeted_users: list = field(default_factory=list)  # [(user, failures)]
    successful_logins: list = field(default_factory=list)   # [(user, ip, time)]
    sudo_commands: list = field(default_factory=list)       # [(user, command)]
    alerts: list = field(default_factory=list)              # [Alert]

    def to_dict(self) -> dict:
        return {
            "total_events": self.total_events,
            "counts_by_kind": self.counts_by_kind,
            "top_attacker_ips": [{"ip": ip, "failures": n} for ip, n in self.top_attacker_ips],
            "top_targeted_users": [{"user": u, "failures": n} for u, n in self.top_targeted_users],
            "successful_logins": [
                {"user": u, "ip": ip, "time": t} for u, ip, t in self.successful_logins
            ],
            "sudo_commands": [{"user": u, "command": c} for u, c in self.sudo_commands],
            "alerts": [vars(a) for a in self.alerts],
        }


def _severity(failures: int, succeeded: bool) -> str:
    if succeeded or failures >= 50:
        return "critical"
    if failures >= 20:
        return "high"
    return "medium"


def analyze(events: list[Event], threshold: int = 5, window_minutes: int = 10, top: int = 10) -> Report:
    """Analyse parsed events.

    A brute-force alert fires when one IP produces at least ``threshold``
    failures inside any sliding ``window_minutes`` window. If that same IP
    later logs in successfully, the alert is escalated to critical - that is
    the pattern that means "the guessing may have worked".
    """
    report = Report(total_events=len(events))
    report.counts_by_kind = dict(Counter(e.kind for e in events).most_common())

    failures = [e for e in events if e.kind in FAILURE_KINDS and e.ip]
    report.top_attacker_ips = Counter(e.ip for e in failures).most_common(top)
    report.top_targeted_users = Counter(e.user for e in failures if e.user).most_common(top)

    successes = [e for e in events if e.kind == "successful_login"]
    report.successful_logins = [
        (e.user, e.ip, e.timestamp.isoformat(sep=" ") if e.timestamp else None) for e in successes
    ]
    success_ips = {e.ip for e in successes if e.ip}
    report.sudo_commands = [
        (e.user, e.extra.get("command", "")) for e in events if e.kind == "sudo"
    ]

    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in failures:
        by_ip[e.ip].append(e)

    window = timedelta(minutes=window_minutes)
    for ip, ip_events in by_ip.items():
        timed = sorted([e for e in ip_events if e.timestamp], key=lambda e: e.timestamp)
        burst = 0
        if timed:
            left = 0
            for right, event in enumerate(timed):
                while event.timestamp - timed[left].timestamp > window:
                    left += 1
                burst = max(burst, right - left + 1)
        else:
            burst = len(ip_events)  # no timestamps: fall back to total count
        if burst >= threshold:
            stamps = [e.timestamp for e in ip_events if e.timestamp]
            report.alerts.append(Alert(
                ip=ip,
                failures=len(ip_events),
                users_tried=sorted({e.user for e in ip_events if e.user}),
                first_seen=min(stamps).isoformat(sep=" ") if stamps else None,
                last_seen=max(stamps).isoformat(sep=" ") if stamps else None,
                severity=_severity(len(ip_events), ip in success_ips),
                succeeded_after=ip in success_ips,
            ))
    report.alerts.sort(key=lambda a: a.failures, reverse=True)
    return report

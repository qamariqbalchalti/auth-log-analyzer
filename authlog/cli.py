"""Command-line interface."""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import sys

from .analyzer import analyze
from .parser import parse_lines


def _read_lines(path: str):
    if path == "-":
        return sys.stdin.read().splitlines()
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def render_text(report, threshold: int, window: int) -> str:
    out = []
    out.append("=" * 62)
    out.append("  AUTH LOG ANALYZER - report")
    out.append("=" * 62)
    out.append(f"Total events parsed : {report.total_events}")
    for kind, count in report.counts_by_kind.items():
        out.append(f"  {kind:<20} {count}")
    out.append("")
    out.append(f"Brute-force alerts (>= {threshold} failures / {window} min from one IP):")
    if not report.alerts:
        out.append("  none - no IP crossed the threshold")
    for a in report.alerts:
        flag = "  <-- SUCCESSFUL LOGIN FROM THIS IP AFTERWARDS" if a.succeeded_after else ""
        out.append(f"  [{a.severity.upper()}] {a.ip}  failures={a.failures}  "
                   f"users={', '.join(a.users_tried) or '-'}  {a.first_seen} -> {a.last_seen}{flag}")
    out.append("")
    out.append("Top attacker IPs (by failed attempts):")
    for ip, n in report.top_attacker_ips or [("-", 0)]:
        out.append(f"  {ip:<40} {n}")
    out.append("")
    out.append("Most targeted usernames:")
    for user, n in report.top_targeted_users or [("-", 0)]:
        out.append(f"  {user:<40} {n}")
    out.append("")
    out.append(f"Successful logins: {len(report.successful_logins)}")
    for user, ip, when in report.successful_logins:
        out.append(f"  {when or '-'}  {user} from {ip}")
    out.append("")
    out.append(f"Sudo commands run: {len(report.sudo_commands)}")
    for user, command in report.sudo_commands:
        out.append(f"  {user}: {command}")
    return "\n".join(out)


def render_csv(report) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "failures", "severity", "users_tried", "first_seen", "last_seen", "succeeded_after"])
    for a in report.alerts:
        writer.writerow([a.ip, a.failures, a.severity, ";".join(a.users_tried),
                         a.first_seen, a.last_seen, a.succeeded_after])
    return buf.getvalue()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="authlog",
        description="Analyse Linux auth.log / secure files for brute-force attacks and login activity.",
    )
    ap.add_argument("logfile", help="path to auth.log / secure (supports .gz), or - for stdin")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failures from one IP inside the window that trigger an alert (default: 5)")
    ap.add_argument("--window", type=int, default=10,
                    help="sliding window in minutes (default: 10)")
    ap.add_argument("--top", type=int, default=10, help="rows in top lists (default: 10)")
    ap.add_argument("--year", type=int, default=None,
                    help="year for classic syslog timestamps, which omit it (default: current year)")
    ap.add_argument("--format", choices=["text", "json", "csv"], default="text")
    ap.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    args = ap.parse_args(argv)

    try:
        lines = _read_lines(args.logfile)
    except OSError as exc:
        print(f"error: cannot read {args.logfile}: {exc}", file=sys.stderr)
        return 2

    events = parse_lines(lines, year=args.year)
    report = analyze(events, threshold=args.threshold, window_minutes=args.window, top=args.top)

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif args.format == "csv":
        rendered = render_csv(report)
    else:
        rendered = render_text(report, args.threshold, args.window)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
        print(f"report written to {args.output}")
    else:
        print(rendered)
    # Exit 1 when a critical alert exists, so scripts/cron can react.
    return 1 if any(a.severity == "critical" for a in report.alerts) else 0


if __name__ == "__main__":
    raise SystemExit(main())

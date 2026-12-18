import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from authlog.analyzer import analyze
from authlog.cli import main, render_csv
from authlog.parser import parse_line, parse_lines

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-auth.log"


def test_parse_failed_login():
    e = parse_line("Dec 18 09:15:44 server sshd[1310]: Failed password for invalid user admin from 203.0.113.7 port 40001 ssh2", year=2026)
    assert e.kind == "failed_login" and e.user == "admin" and e.ip == "203.0.113.7"
    assert e.timestamp.hour == 9 and e.timestamp.year == 2026


def test_parse_accepted_and_sudo():
    ok = parse_line("Dec 18 09:01:12 server sshd[1201]: Accepted publickey for qamar from 192.168.1.20 port 51200 ssh2", year=2026)
    assert ok.kind == "successful_login" and ok.user == "qamar"
    sudo = parse_line("Dec 18 09:02:03 server sudo:    qamar : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/systemctl restart ssh", year=2026)
    assert sudo.kind == "sudo" and "systemctl" in sudo.extra["command"]


def test_parse_iso_timestamp():
    e = parse_line("2026-12-18T09:15:44+05:00 server sshd[1]: Invalid user test from 203.0.113.9 port 22", year=2026)
    assert e.kind == "invalid_user" and e.ip == "203.0.113.9" and e.timestamp.day == 18


def test_blank_and_garbage_lines_ignored():
    assert parse_line("") is None
    assert parse_line("this is not a log line") is None


def test_brute_force_alert_on_sample():
    events = parse_lines(SAMPLE.read_text().splitlines(), year=2026)
    report = analyze(events, threshold=5, window_minutes=10)
    assert len(report.alerts) == 1
    alert = report.alerts[0]
    assert alert.ip == "203.0.113.7" and alert.failures >= 5
    assert "root" in alert.users_tried and "admin" in alert.users_tried
    assert report.top_attacker_ips[0][0] == "203.0.113.7"


def test_slow_failures_do_not_alert():
    lines = [
        f"Dec 18 {hour:02d}:00:00 server sshd[1]: Failed password for root from 203.0.113.8 port 22 ssh2"
        for hour in range(9, 15)
    ]
    report = analyze(parse_lines(lines, year=2026), threshold=5, window_minutes=10)
    assert report.alerts == []


def test_success_after_failures_is_critical():
    lines = [
        f"Dec 18 09:0{i}:00 server sshd[1]: Failed password for root from 203.0.113.10 port 22 ssh2"
        for i in range(6)
    ] + ["Dec 18 09:07:00 server sshd[1]: Accepted password for root from 203.0.113.10 port 22 ssh2"]
    report = analyze(parse_lines(lines, year=2026), threshold=5, window_minutes=10)
    assert report.alerts[0].severity == "critical" and report.alerts[0].succeeded_after


def test_report_serialises_to_json_and_csv():
    events = parse_lines(SAMPLE.read_text().splitlines(), year=2026)
    report = analyze(events)
    data = json.loads(json.dumps(report.to_dict()))
    assert data["total_events"] == len(events) and data["alerts"]
    assert "203.0.113.7" in render_csv(report)


def test_cli_json_exit_code(tmp_path, capsys):
    assert main([str(SAMPLE), "--format", "json", "--year", "2026"]) == 0
    assert json.loads(capsys.readouterr().out)["alerts"]


def test_cli_missing_file_returns_2(capsys):
    assert main(["/nonexistent/auth.log"]) == 2

# 🛡️ Auth Log Analyzer

A defensive, blue-team tool that reads Linux authentication logs (`/var/log/auth.log` on Debian/Ubuntu, `/var/log/secure` on RHEL/CentOS) and answers the questions a SOC analyst asks first:

- **Is someone brute-forcing SSH?** Which IP, how many failures, which usernames did they try?
- **Did they eventually get in?** A successful login from an IP that just failed many times is escalated to **CRITICAL**.
- **Who logged in successfully, and what did they run with `sudo`?**

Pure Python standard library — no dependencies, nothing to install.

## Why this matters for cybersecurity

Attackers rarely "break in" — they log in. SSH password guessing against internet-facing servers is constant background noise, and the evidence sits in `auth.log`. Tools like Fail2ban *react* to that evidence; this project teaches you to *read* it: parsing real syslog formats, sliding-window burst detection, and severity triage are the same skills used in SOC / blue-team work and in writing detection rules for a SIEM.

## Features

- Parses classic syslog **and** ISO-8601 timestamps, plain and `.gz` rotated logs, or stdin
- Detects: failed logins, invalid users, max-auth-attempts, successful logins, sudo commands, session open/close, disconnects
- **Sliding-window brute-force detection** — e.g. ≥ 5 failures from one IP within 10 minutes (both tunable); slow, spread-out failures do not false-alarm
- Severity levels: `medium` → `high` (≥ 20 failures) → `critical` (≥ 50 failures, **or** a successful login from the attacking IP afterwards)
- Top attacker IPs and most-targeted usernames
- Output as readable **text**, **JSON** (for scripts/SIEM ingestion), or **CSV** (alerts, for spreadsheets)
- Exit code `1` when a critical alert exists, so cron/scripts can react; `2` on unreadable input

## Setup

Requires Python 3.9+.

```bash
git clone https://github.com/qamariqbalchalti/auth-log-analyzer.git
cd auth-log-analyzer
```

No installation needed — or optionally `pip install .` to get the `authlog` command.

## Usage

Try it on the bundled sample log (a small brute-force burst against `admin`/`root`/`oracle`/`ubuntu`):

```bash
python3 authlog.py examples/sample-auth.log
```

```
==============================================================
  AUTH LOG ANALYZER - report
==============================================================
Total events parsed : 14
  failed_login         8
  successful_login     2
  ...

Brute-force alerts (>= 5 failures / 10 min from one IP):
  [MEDIUM] 203.0.113.7  failures=8  users=admin, oracle, root, ubuntu  ...
```

Analyse a real server log (you may need `sudo` to read it):

```bash
sudo python3 authlog.py /var/log/auth.log
sudo python3 authlog.py /var/log/auth.log.1.gz --threshold 10 --window 5
journalctl -u ssh --no-pager | python3 authlog.py -
```

Machine-readable output:

```bash
python3 authlog.py /var/log/auth.log --format json -o report.json
python3 authlog.py /var/log/auth.log --format csv  -o alerts.csv
```

| Option | Default | Meaning |
|---|---|---|
| `--threshold` | `5` | Failures from one IP inside the window that trigger an alert |
| `--window` | `10` | Sliding window, in minutes |
| `--top` | `10` | Rows shown in the top-IP / top-user lists |
| `--year` | current year | Year for classic syslog lines, which don't carry one |
| `--format` | `text` | `text`, `json`, or `csv` |
| `-o, --output` | stdout | Write the report to a file |

## How detection works

1. **Parse** — each line becomes a structured event (timestamp, host, service, kind, user, IP).
2. **Count** — failures are grouped by source IP and targeted username.
3. **Burst detection** — for each IP, a sliding window finds the densest cluster of failures; crossing the threshold raises an alert. This catches fast guessing while ignoring the occasional typo spread over a day.
4. **Escalate** — if an alerting IP also has a successful login, severity becomes `critical`: the guessing may have worked, and that account needs immediate attention (force a password reset, check `sudo` activity in the same report, consider key-only SSH).

## Tests

```bash
pip install pytest
python -m pytest tests -q   # 10 tests: parsing, burst detection, escalation, JSON/CSV, CLI
```

## Project structure

```
auth-log-analyzer/
├── authlog.py              # entry point
├── authlog/
│   ├── parser.py           # syslog / ISO line -> structured Event
│   ├── analyzer.py         # burst detection, severity, report
│   └── cli.py              # text / JSON / CSV rendering, exit codes
├── examples/sample-auth.log
└── tests/test_authlog.py
```

## Ethical use

This is a **defensive** tool for analysing logs on systems you own or are authorised to defend. Authentication logs contain usernames, IP addresses and command history — treat reports as sensitive, store them securely, and only share them with people authorised to see them. Sample IPs in this repo use the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and are not real hosts.

## About the author

Built by **Qamar Iqbal**, Cyber Security student at COMSATS University Islamabad, as part of a series of small, practical Python security tools. See the rest on [my GitHub profile](https://github.com/qamariqbalchalti) and daily cybersecurity tips on [LinkedIn](https://www.linkedin.com/in/qamar-iqbal-chalti/).

## License

MIT — see [LICENSE](LICENSE).

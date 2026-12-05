"""
SSH Log Analyzer: detect brute-force and suspicious logins in Linux auth logs.

Parses OpenSSH entries from /var/log/auth.log (Debian/Ubuntu) or /var/log/secure
(RHEL/CentOS) and flags:

  BRUTE_FORCE        One IP with many failed logins in a short time window
  PASSWORD_SPRAY     One IP trying many different usernames
  INVALID_USER_SCAN  One IP probing usernames that don't exist on the server
  BREACH_SUSPECTED   A successful login from an IP right after it failed repeatedly
  ROOT_LOGIN         Any successful login as root (should normally be disabled)
  OFF_HOURS_LOGIN    A successful login outside normal business hours

Usage:
    python log_analyzer.py sample_logs/auth.log
    python log_analyzer.py /var/log/auth.log --year 2026 --json findings.json --csv findings.csv
    python log_analyzer.py auth.log --threshold 10 --window 5 --markdown report.md

Only uses the Python standard library.
"""

import argparse
import csv
import json
import re
import sys
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta

# ----------------------------------------------------------------------------
# Log line patterns (OpenSSH, syslog format)
# Example:
#   Mar  3 14:02:11 web01 sshd[2211]: Failed password for root from 203.0.113.5 port 52144 ssh2
# ----------------------------------------------------------------------------
SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED_PASSWORD = re.compile(
    r"Failed (?:password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)
INVALID_USER = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Event:
    timestamp: datetime
    host: str
    kind: str          # "failed", "invalid_user", "accepted"
    user: str
    ip: str
    method: str = ""


@dataclass
class Finding:
    severity: str
    rule: str
    ip: str
    description: str
    first_seen: str
    last_seen: str
    count: int = 0
    users: list = field(default_factory=list)


# ----------------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------------
def parse_line(line, year):
    """Turn one log line into an Event, or return None if it isn't relevant."""
    m = SYSLOG_PREFIX.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(f"{year} {m['month']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    msg, host = m["msg"], m["host"]

    if (f := FAILED_PASSWORD.search(msg)):
        return Event(ts, host, "failed", f["user"], f["ip"])
    if (i := INVALID_USER.search(msg)):
        return Event(ts, host, "invalid_user", i["user"] or "(blank)", i["ip"])
    if (a := ACCEPTED.search(msg)):
        return Event(ts, host, "accepted", a["user"], a["ip"], a["method"])
    return None


def parse_file(path, year):
    events, skipped = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_line(line, year)
            if ev:
                events.append(ev)
            else:
                skipped += 1
    events.sort(key=lambda e: e.timestamp)
    return events, skipped


# ----------------------------------------------------------------------------
# Detection rules
# ----------------------------------------------------------------------------
def fmt(ts):
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def max_in_window(times, window):
    """Largest number of timestamps that fall inside any sliding window (two-pointer)."""
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def detect(events, threshold=5, window_minutes=10, spray_users=5,
           business_start=7, business_end=19):
    findings = []
    window = timedelta(minutes=window_minutes)

    failures_by_ip = defaultdict(list)       # ip -> [Event]
    invalid_by_ip = defaultdict(list)
    for e in events:
        if e.kind == "failed":
            failures_by_ip[e.ip].append(e)
        elif e.kind == "invalid_user":
            invalid_by_ip[e.ip].append(e)

    # Rule 1: brute force (many failures from one IP inside the time window)
    for ip, evs in failures_by_ip.items():
        times = [e.timestamp for e in evs]
        peak = max_in_window(times, window)
        if peak >= threshold:
            findings.append(Finding(
                "HIGH", "BRUTE_FORCE", ip,
                f"{peak} failed logins within {window_minutes} min ({len(evs)} failures total)",
                fmt(times[0]), fmt(times[-1]), len(evs),
                sorted({e.user for e in evs})))

    # Rule 2: password spraying (one IP, many different usernames)
    for ip, evs in failures_by_ip.items():
        users = {e.user for e in evs}
        if len(users) >= spray_users:
            findings.append(Finding(
                "HIGH", "PASSWORD_SPRAY", ip,
                f"Tried {len(users)} different usernames",
                fmt(evs[0].timestamp), fmt(evs[-1].timestamp), len(evs), sorted(users)))

    # Rule 3: invalid-user scanning (probing for accounts that don't exist)
    for ip, evs in invalid_by_ip.items():
        if len(evs) >= threshold:
            findings.append(Finding(
                "MEDIUM", "INVALID_USER_SCAN", ip,
                f"{len(evs)} attempts on usernames that don't exist",
                fmt(evs[0].timestamp), fmt(evs[-1].timestamp), len(evs),
                sorted({e.user for e in evs})))

    # Rules 4-6: look at every successful login
    for e in events:
        if e.kind != "accepted":
            continue

        prior_fails = [f for f in failures_by_ip.get(e.ip, [])
                       if timedelta(0) <= e.timestamp - f.timestamp <= window * 6]
        if len(prior_fails) >= threshold:
            findings.append(Finding(
                "CRITICAL", "BREACH_SUSPECTED", e.ip,
                f"Successful {e.method} login as '{e.user}' after {len(prior_fails)} "
                f"failed attempts from the same IP (possible compromised account)",
                fmt(prior_fails[0].timestamp), fmt(e.timestamp), len(prior_fails) + 1, [e.user]))

        if e.user == "root":
            findings.append(Finding(
                "HIGH", "ROOT_LOGIN", e.ip,
                f"Direct root login via {e.method} (best practice: PermitRootLogin no)",
                fmt(e.timestamp), fmt(e.timestamp), 1, ["root"]))

        if not (business_start <= e.timestamp.hour < business_end):
            findings.append(Finding(
                "LOW", "OFF_HOURS_LOGIN", e.ip,
                f"Login as '{e.user}' at {e.timestamp:%H:%M}, outside "
                f"{business_start:02d}:00-{business_end:02d}:00",
                fmt(e.timestamp), fmt(e.timestamp), 1, [e.user]))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
    return findings


def summarize(events, skipped):
    kinds = Counter(e.kind for e in events)
    # Count only "Failed ..." lines; sshd also logs an "Invalid user" notice for the
    # same attempt, so counting both would double-count probes of fake usernames.
    fail_ips = Counter(e.ip for e in events if e.kind == "failed")
    fail_users = Counter(e.user for e in events if e.kind == "failed")
    return {
        "events_parsed": len(events),
        "lines_skipped": skipped,
        "failed_logins": kinds["failed"],
        "invalid_user_attempts": kinds["invalid_user"],
        "successful_logins": kinds["accepted"],
        "unique_source_ips": len({e.ip for e in events}),
        "top_attacking_ips": fail_ips.most_common(5),
        "top_targeted_users": fail_users.most_common(5),
        "time_range": [fmt(events[0].timestamp), fmt(events[-1].timestamp)] if events else [],
    }


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------
def print_report(summary, findings):
    line = "=" * 78
    print(line)
    print("SSH LOG ANALYSIS REPORT")
    print(line)
    if summary["time_range"]:
        print(f"Time range:            {summary['time_range'][0]}  ->  {summary['time_range'][1]}")
    print(f"Events parsed:         {summary['events_parsed']}  ({summary['lines_skipped']} other lines skipped)")
    print(f"Failed logins:         {summary['failed_logins']}")
    print(f"Invalid-user attempts: {summary['invalid_user_attempts']}")
    print(f"Successful logins:     {summary['successful_logins']}")
    print(f"Unique source IPs:     {summary['unique_source_ips']}")

    print("\nTop attacking IPs:")
    for ip, n in summary["top_attacking_ips"]:
        print(f"  {ip:<18} {n:>5} failed attempts")
    print("\nMost targeted usernames:")
    for user, n in summary["top_targeted_users"]:
        print(f"  {user:<18} {n:>5}")

    counts = Counter(f.severity for f in findings)
    print(f"\nFINDINGS: {len(findings)}  "
          + "  ".join(f"{s}={counts.get(s, 0)}" for s in SEVERITY_ORDER))
    print(line)
    for f in findings:
        print(f"[{f.severity:<8}] {f.rule:<18} {f.ip:<16} {f.description}")
        print(f"{'':12}first: {f.first_seen}   last: {f.last_seen}")
    if not findings:
        print("No suspicious activity detected.")
    print(line)


def write_json(path, summary, findings):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "findings": [asdict(f) for f in findings]}, fh, indent=2)


def write_csv(path, findings):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["severity", "rule", "ip", "description", "first_seen", "last_seen", "count", "users"])
        for f in findings:
            w.writerow([f.severity, f.rule, f.ip, f.description, f.first_seen, f.last_seen,
                        f.count, ";".join(f.users)])


def write_markdown(path, summary, findings):
    out = ["# SSH Log Analysis Report", ""]
    if summary["time_range"]:
        out.append(f"**Time range:** {summary['time_range'][0]} to {summary['time_range'][1]}  ")
    out += [
        f"**Events parsed:** {summary['events_parsed']}  ",
        f"**Failed logins:** {summary['failed_logins']} · "
        f"**Invalid-user attempts:** {summary['invalid_user_attempts']} · "
        f"**Successful logins:** {summary['successful_logins']}",
        "",
        "## Findings",
        "",
        "| Severity | Rule | Source IP | Details | First seen | Last seen |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        out.append(f"| {f.severity} | {f.rule} | {f.ip} | {f.description} | {f.first_seen} | {f.last_seen} |")
    out += ["", "## Top attacking IPs", "", "| IP | Failed attempts |", "|---|---|"]
    out += [f"| {ip} | {n} |" for ip, n in summary["top_attacking_ips"]]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect brute-force and suspicious SSH logins in auth logs.")
    p.add_argument("logfile", help="Path to auth.log / secure")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="Year of the log entries (syslog lines don't include one)")
    p.add_argument("--threshold", type=int, default=5, help="Failed attempts that count as an attack (default 5)")
    p.add_argument("--window", type=int, default=10, help="Brute-force time window in minutes (default 10)")
    p.add_argument("--spray-users", type=int, default=5, help="Distinct usernames that count as spraying (default 5)")
    p.add_argument("--json", help="Write findings to a JSON file")
    p.add_argument("--csv", help="Write findings to a CSV file")
    p.add_argument("--markdown", help="Write a Markdown report")
    args = p.parse_args(argv)

    try:
        events, skipped = parse_file(args.logfile, args.year)
    except OSError as err:
        print(f"Error: could not read {args.logfile}: {err}", file=sys.stderr)
        return 2

    findings = detect(events, args.threshold, args.window, args.spray_users)
    summary = summarize(events, skipped)
    print_report(summary, findings)

    if args.json:
        write_json(args.json, summary, findings)
    if args.csv:
        write_csv(args.csv, findings)
    if args.markdown:
        write_markdown(args.markdown, summary, findings)

    # Exit code 1 if anything HIGH or CRITICAL was found (useful in scripts / cron jobs)
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())

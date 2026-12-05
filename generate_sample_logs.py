"""
Generate a realistic, synthetic SSH auth.log for testing log_analyzer.py.

It mixes normal employee logins with five planted attack scenarios, so you can
check that the analyzer catches each one. All IP addresses come from reserved
documentation ranges (RFC 5737) or private networks, so none of them are real hosts.

Usage:
    python generate_sample_logs.py                    # writes sample_logs/auth.log
    python generate_sample_logs.py -o my.log --seed 7
"""

import argparse
import os
import random
from datetime import datetime, timedelta

HOST = "web01"
EMPLOYEES = ["nick", "alice", "bob", "deploy", "jmartinez"]
OFFICE_IPS = ["10.0.4.21", "10.0.4.35", "10.0.4.52", "10.0.7.10"]
COMMON_USERNAMES = ["admin", "test", "oracle", "postgres", "ubuntu", "guest",
                    "user", "ftp", "pi", "support", "git", "mysql"]


class LogWriter:
    def __init__(self):
        self.lines = []
        self.pid = 1000

    def add(self, ts, msg):
        self.pid += random.randint(1, 7)
        # syslog pads single-digit days with a space: "Mar  3"
        stamp = ts.strftime("%b ") + f"{ts.day:>2}" + ts.strftime(" %H:%M:%S")
        self.lines.append((ts, f"{stamp} {HOST} sshd[{self.pid}]: {msg}"))

    def noise(self, ts):
        """Unrelated sshd lines the analyzer should ignore."""
        self.add(ts, random.choice([
            "Received disconnect from 10.0.4.21 port 51022:11: disconnected by user",
            "pam_unix(sshd:session): session closed for user deploy",
            "Server listening on 0.0.0.0 port 22.",
            "Connection closed by 10.0.4.35 port 50211 [preauth]",
        ]))

    def failed(self, ts, user, ip, invalid=False):
        port = random.randint(30000, 65000)
        if invalid:
            self.add(ts, f"Invalid user {user} from {ip} port {port}")
            self.add(ts, f"Failed password for invalid user {user} from {ip} port {port} ssh2")
        else:
            self.add(ts, f"Failed password for {user} from {ip} port {port} ssh2")

    def accepted(self, ts, user, ip, method="publickey"):
        port = random.randint(30000, 65000)
        self.add(ts, f"Accepted {method} for {user} from {ip} port {port} ssh2")
        self.add(ts, f"pam_unix(sshd:session): session opened for user {user} by (uid=0)")


def build(start):
    w = LogWriter()

    # ---- Normal activity: 3 days of employee logins during business hours ----
    for day in range(3):
        base = start + timedelta(days=day)
        for _ in range(random.randint(10, 15)):
            ts = base.replace(hour=random.randint(8, 17), minute=random.randint(0, 59),
                              second=random.randint(0, 59))
            user, ip = random.choice(EMPLOYEES), random.choice(OFFICE_IPS)
            if random.random() < 0.15:              # the occasional typo'd password
                w.failed(ts - timedelta(seconds=20), user, ip)
            w.accepted(ts, user, ip, random.choice(["publickey", "password"]))
        for _ in range(8):
            w.noise(base.replace(hour=random.randint(0, 23), minute=random.randint(0, 59)))

    # ---- Scenario 1: brute force against root (40 attempts in ~6 minutes) ----
    ts = start.replace(hour=2, minute=14)
    for _ in range(40):
        ts += timedelta(seconds=random.randint(5, 12))
        w.failed(ts, "root", "203.0.113.45")

    # ---- Scenario 2: password spraying (one IP, many usernames, slow pace) ----
    ts = (start + timedelta(days=1)).replace(hour=11, minute=3)
    for user in COMMON_USERNAMES:
        ts += timedelta(seconds=random.randint(40, 90))
        w.failed(ts, user, "198.51.100.23", invalid=True)

    # ---- Scenario 3: brute force that SUCCEEDS (likely compromised account) ----
    ts = (start + timedelta(days=1)).replace(hour=23, minute=41)
    for _ in range(18):
        ts += timedelta(seconds=random.randint(4, 9))
        w.failed(ts, "deploy", "192.0.2.77")
    w.accepted(ts + timedelta(seconds=6), "deploy", "192.0.2.77", "password")

    # ---- Scenario 4: invalid-user scanning from a second source ----
    ts = (start + timedelta(days=2)).replace(hour=4, minute=50)
    for user in ["admin", "administrator", "test1", "backup", "jenkins", "hadoop", "webmaster"]:
        ts += timedelta(seconds=random.randint(2, 6))
        w.failed(ts, user, "203.0.113.200", invalid=True)

    # ---- Scenario 5: direct root login + off-hours admin login ----
    w.accepted((start + timedelta(days=2)).replace(hour=9, minute=12), "root", "10.0.7.10", "password")
    w.accepted((start + timedelta(days=2)).replace(hour=3, minute=27), "alice", "10.0.4.52", "publickey")

    w.lines.sort(key=lambda x: x[0])
    return [line for _, line in w.lines]


def main():
    p = argparse.ArgumentParser(description="Generate a synthetic SSH auth.log with planted attacks.")
    p.add_argument("-o", "--output", default=os.path.join("sample_logs", "auth.log"))
    p.add_argument("--seed", type=int, default=42, help="Random seed (same seed = same log)")
    p.add_argument("--start", default="2026-03-03", help="First day of the log (YYYY-MM-DD)")
    args = p.parse_args()

    random.seed(args.seed)
    lines = build(datetime.strptime(args.start, "%Y-%m-%d"))
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} lines to {args.output}")


if __name__ == "__main__":
    main()

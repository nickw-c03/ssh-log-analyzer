"""Unit tests for log_analyzer.py. Run with:  python -m unittest -v"""

import unittest
from datetime import datetime, timedelta

from log_analyzer import parse_line, detect, max_in_window, Event

YEAR = 2026


def ev(kind, user, ip, minute, second=0, hour=12, method="password"):
    return Event(datetime(YEAR, 3, 3, hour, minute, second), "web01", kind, user, ip, method)


class TestParsing(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("Mar  3 14:02:11 web01 sshd[2211]: Failed password for root "
                       "from 203.0.113.5 port 52144 ssh2", YEAR)
        self.assertEqual((e.kind, e.user, e.ip), ("failed", "root", "203.0.113.5"))
        self.assertEqual(e.timestamp, datetime(YEAR, 3, 3, 14, 2, 11))

    def test_failed_invalid_user(self):
        e = parse_line("Mar 13 01:00:00 web01 sshd[1]: Failed password for invalid user oracle "
                       "from 198.51.100.9 port 4000 ssh2", YEAR)
        self.assertEqual((e.kind, e.user), ("failed", "oracle"))

    def test_invalid_user(self):
        e = parse_line("Mar  3 01:00:00 web01 sshd[1]: Invalid user test from 198.51.100.9 port 4000", YEAR)
        self.assertEqual((e.kind, e.user, e.ip), ("invalid_user", "test", "198.51.100.9"))

    def test_accepted(self):
        e = parse_line("Mar  3 09:00:00 web01 sshd[1]: Accepted publickey for nick "
                       "from 10.0.4.21 port 5000 ssh2", YEAR)
        self.assertEqual((e.kind, e.user, e.method), ("accepted", "nick", "publickey"))

    def test_irrelevant_lines_ignored(self):
        self.assertIsNone(parse_line("Mar  3 09:00:00 web01 CRON[5]: session opened", YEAR))
        self.assertIsNone(parse_line("garbage", YEAR))
        self.assertIsNone(parse_line("Mar  3 09:00:00 web01 sshd[1]: Server listening on 0.0.0.0", YEAR))


class TestWindow(unittest.TestCase):
    def test_sliding_window(self):
        t0 = datetime(YEAR, 1, 1)
        times = [t0 + timedelta(minutes=m) for m in (0, 1, 2, 30, 31)]
        self.assertEqual(max_in_window(times, timedelta(minutes=5)), 3)


class TestDetection(unittest.TestCase):
    def rules(self, findings):
        return {f.rule for f in findings}

    def test_brute_force_detected(self):
        events = [ev("failed", "root", "203.0.113.1", 0, s * 10) for s in range(6)]
        self.assertIn("BRUTE_FORCE", self.rules(detect(events)))

    def test_slow_failures_not_brute_force(self):
        # 6 failures spread over 6 hours should NOT trigger a 10-minute window rule
        events = [ev("failed", "root", "203.0.113.1", 0, hour=h) for h in range(6)]
        self.assertNotIn("BRUTE_FORCE", self.rules(detect(events)))

    def test_password_spray(self):
        events = [ev("failed", u, "198.51.100.2", i * 3) for i, u in enumerate("abcdef")]
        self.assertIn("PASSWORD_SPRAY", self.rules(detect(events)))

    def test_breach_suspected(self):
        events = [ev("failed", "deploy", "192.0.2.7", 0, s * 5) for s in range(6)]
        events.append(ev("accepted", "deploy", "192.0.2.7", 1))
        found = detect(events)
        self.assertIn("BREACH_SUSPECTED", self.rules(found))
        self.assertEqual(found[0].severity, "CRITICAL")   # sorted most severe first

    def test_root_and_off_hours(self):
        events = [ev("accepted", "root", "10.0.0.1", 0, hour=10),
                  ev("accepted", "alice", "10.0.0.2", 0, hour=3)]
        self.assertTrue({"ROOT_LOGIN", "OFF_HOURS_LOGIN"} <= self.rules(detect(events)))

    def test_normal_login_is_clean(self):
        events = [ev("failed", "nick", "10.0.4.21", 0),
                  ev("accepted", "nick", "10.0.4.21", 1)]
        self.assertEqual(detect(events), [])


if __name__ == "__main__":
    unittest.main()

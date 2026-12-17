"""Tests for host parsing, storage, and threshold evaluation."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tlsexp import cli
from tlsexp.hosts import HostEntry, HostListError, parse_hosts
from tlsexp.store import Store


class ParseHostsTest(unittest.TestCase):
    def test_comments_and_blanks(self):
        entries = parse_hosts("# prod\n\napi.internal\nmail.internal:465\n")
        self.assertEqual([e.key for e in entries], ["api.internal:443", "mail.internal:465"])

    def test_bracket_ipv6_and_dedup(self):
        entries = parse_hosts("[2001:db8::10]:443\n[2001:db8::10]:443\n")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].host, "2001:db8::10")

    def test_bad_port_rejected(self):
        with self.assertRaises(HostListError):
            parse_hosts("api.internal:99999\n")


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "checks.sqlite3")
        self.addCleanup(self.store.close)

    def row(self, days_left, status="ok"):
        return {
            "host": "api.internal",
            "port": 443,
            "not_before": "2024-01-01T00:00:00+00:00",
            "not_after": "2025-01-01T00:00:00+00:00",
            "days_left": days_left,
            "status": status,
        }

    def test_latest_keeps_newest_row(self):
        self.store.record(self.row(40), checked_at="2024-01-01T00:00:00+00:00")
        self.store.record(self.row(12, "warning"), checked_at="2024-02-01T00:00:00+00:00")
        latest = self.store.latest()
        self.assertEqual(len(latest), 1)
        self.assertEqual(latest[0]["days_left"], 12)

    def test_history_is_newest_first(self):
        self.store.record(self.row(40), checked_at="2024-01-01T00:00:00+00:00")
        self.store.record(self.row(20), checked_at="2024-02-01T00:00:00+00:00")
        stamps = [r["checked_at"] for r in self.store.history("api.internal", 443)]
        self.assertEqual(stamps, ["2024-02-01T00:00:00+00:00", "2024-01-01T00:00:00+00:00"])


class EvaluateTest(unittest.TestCase):
    def test_classify_boundaries(self):
        self.assertEqual(cli.classify(-1, 21), "expired")
        self.assertEqual(cli.classify(20, 21), "warning")
        self.assertEqual(cli.classify(21, 21), "ok")

    def test_evaluate_counts_days(self):
        now = datetime(2024, 3, 1, tzinfo=timezone.utc)
        not_after = (now + timedelta(days=9, hours=6)).timestamp()
        row = cli.evaluate(HostEntry("api.internal"), now.timestamp(), not_after, 21, now=now)
        self.assertEqual(row["days_left"], 9)
        self.assertEqual(row["status"], "warning")


class CsvReportTest(unittest.TestCase):
    def test_csv_header_and_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.csv"
            cli.write_csv(
                target,
                [
                    {
                        "host": "api.internal",
                        "port": 443,
                        "not_after": "2025-01-01T00:00:00+00:00",
                        "days_left": 9,
                        "status": "warning",
                    }
                ],
            )
            text = target.read_text(encoding="utf-8").splitlines()
        self.assertEqual(text[0], "host,port,not_after,days_left,status")
        self.assertIn("api.internal,443", text[1])


if __name__ == "__main__":
    unittest.main()

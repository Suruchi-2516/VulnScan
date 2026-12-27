import json
import unittest
from datetime import datetime, timezone

from scanner import analyze, process_record
from scanner.core import load_fixture

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


class EngineFixtureTests(unittest.TestCase):
    def setUp(self):
        records = load_fixture("fixtures/http_observations.json")
        self.reports = {rec["id"]: analyze(rec, NOW) for rec in records}

    def test_secure_site(self):
        r = self.reports["h1"]
        self.assertEqual((r["score"], r["grade"]), (100, "A+"))
        self.assertEqual(r["coverage"]["ratio"], 0.9)  # tls.protocol not observed

    def test_plain_http_site(self):
        r = self.reports["h2"]
        self.assertEqual((r["score"], r["grade"]), (0, "F"))
        self.assertEqual(r["summary"], {"pass": 0, "fail": 5, "unknown": 2})

    def test_timeout_site(self):
        r = self.reports["h3"]
        self.assertIsNone(r["score"])
        self.assertEqual(r["grade"], "N/A")
        self.assertEqual(r["summary"]["unknown"], 7)

    def test_report_shape_and_json_safe(self):
        for r in self.reports.values():
            json.dumps(r)
            self.assertEqual(r["scheme_version"], "teaching-v1")
            self.assertEqual(r["processed_at"], "2026-06-01T12:00:00Z")
            for f in r["findings"]:
                self.assertEqual(set(f), {"check_id", "status", "evidence", "remediation"})

    def test_observation_time_is_separate_from_processing_time(self):
        rec = {"url": "https://x.example.test", "headers": {},
               "tls": {"verified": True, "expires_at": "2026-06-10T00:00:00Z"},
               "observed_at": "2026-05-01T00:00:00Z"}
        r = analyze(rec, NOW)
        self.assertEqual(r["observed_at"], "2026-05-01T00:00:00Z")
        self.assertEqual(r["processed_at"], "2026-06-01T12:00:00Z")
        # judged as of observation (40 days left), not processing (9 days left)
        expiry = next(f for f in r["findings"] if f["check_id"] == "tls.expiry")
        self.assertEqual(expiry["status"], "pass")

    def test_invalid_records_rejected(self):
        for bad in (None, [], {}, {"url": 5}, {"url": "https://a.test", "headers": []},
                    {"url": "https://a.test", "observed_at": "yesterday"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                process_record(bad)
        with self.assertRaises(ValueError):
            analyze({"url": "https://a.test"}, datetime(2026, 6, 1))  # naive datetime


if __name__ == "__main__":
    unittest.main()

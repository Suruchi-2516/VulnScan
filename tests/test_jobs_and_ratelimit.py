import tempfile
import threading
import time
import unittest

from app.jobs import ManualExecutor, run_scan
from app.ratelimit import TokenBucketLimiter
from app.store import COMPLETED, FAILED, Store
from scanner.urlguard import UrlRejected
from tests.helpers import fake_fetch


class JobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(f"{self.tmp.name}/t.db")
        self.store.init()

    def tearDown(self):
        self.tmp.cleanup()

    def new(self, host="demo.example.test"):
        return self.store.create_scan(None, "a", f"http://{host}", host)

    def test_success_records_report(self):
        sid = self.new()
        self.assertTrue(run_scan(self.store, sid, fetch=fake_fetch))
        scan = self.store.get_scan(sid, with_report=True)
        self.assertEqual((scan["status"], scan["score"], scan["grade"]), (COMPLETED, 0, "F"))
        self.assertEqual(scan["report"]["scheme_version"], "teaching-v1")

    def test_timeout_observation_completes_with_no_grade(self):
        sid = self.new("unknown.example.test")
        run_scan(self.store, sid, fetch=fake_fetch)
        scan = self.store.get_scan(sid)
        self.assertEqual((scan["status"], scan["score"], scan["grade"]), (COMPLETED, None, "N/A"))

    def test_rejected_url_fails_with_safe_message(self):
        def fetch(url):
            raise UrlRejected("non_public_ip", "host resolves to non-public address 10.1.2.3")
        sid = self.new()
        run_scan(self.store, sid, fetch=fetch)
        scan = self.store.get_scan(sid)
        self.assertEqual((scan["status"], scan["error_code"]), (FAILED, "non_public_ip"))
        self.assertNotIn("10.1.2.3", scan["error_message"])  # never leak internal addresses

    def test_unexpected_crash_is_generic(self):
        def fetch(url):
            raise RuntimeError("db password is hunter2")
        sid = self.new()
        with self.assertLogs("vulnscan.jobs", "ERROR"):
            run_scan(self.store, sid, fetch=fetch)
        scan = self.store.get_scan(sid)
        self.assertEqual(scan["error_code"], "internal_error")
        self.assertNotIn("hunter2", scan["error_message"])

    def test_a_job_runs_at_most_once_even_with_two_workers(self):
        calls = []

        def slow(url):
            calls.append(url)
            time.sleep(0.2)
            return fake_fetch(url)
        sid = self.new()
        results = []
        threads = [threading.Thread(target=lambda: results.append(run_scan(self.store, sid, fetch=slow))) for _ in range(4)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(len(calls), 1)
        self.assertEqual(sorted(results), [False, False, False, True])

    def test_scan_deleted_while_running_does_not_crash(self):
        sid = self.new()

        def fetch(url):
            self.store.delete_scan(sid)
            return fake_fetch(url)
        with self.assertLogs("vulnscan.jobs", "WARNING"):
            run_scan(self.store, sid, fetch=fetch)

    def test_manual_executor(self):
        sid = self.new()
        ex = ManualExecutor(lambda j: run_scan(self.store, j, fetch=fake_fetch))
        ex.submit(sid)
        self.assertEqual(self.store.get_scan(sid)["status"], "queued")
        self.assertEqual(ex.run_pending(), [sid])
        self.assertEqual(self.store.get_scan(sid)["status"], "completed")


class RateLimitTests(unittest.TestCase):
    def test_burst_then_refill(self):
        now = [0.0]
        lim = TokenBucketLimiter(3, 1.0, clock=lambda: now[0])
        self.assertEqual([lim.take("a")[0] for _ in range(4)], [True, True, True, False])
        allowed, retry = lim.take("a")
        self.assertFalse(allowed)
        self.assertAlmostEqual(retry, 1.0, delta=0.01)
        now[0] += 1.0
        self.assertTrue(lim.take("a")[0])
        self.assertFalse(lim.take("a")[0])

    def test_keys_are_independent_and_capacity_is_a_ceiling(self):
        now = [0.0]
        lim = TokenBucketLimiter(2, 1.0, clock=lambda: now[0])
        lim.take("a"); lim.take("a")
        self.assertFalse(lim.take("a")[0])
        self.assertTrue(lim.take("b")[0])
        now[0] += 1000  # long idle must not bank unlimited tokens
        self.assertEqual([lim.take("a")[0] for _ in range(3)], [True, True, False])

    def test_memory_is_bounded(self):
        now = [0.0]
        lim = TokenBucketLimiter(1, 1.0, clock=lambda: now[0], max_keys=100)
        for i in range(100):
            lim.take(f"k{i}")
        now[0] += 10
        for i in range(100, 150):
            lim.take(f"k{i}")
        self.assertLess(len(lim._buckets), 100)


if __name__ == "__main__":
    unittest.main()

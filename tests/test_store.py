import tempfile
import unittest

from app.store import COMPLETED, FAILED, QUEUED, RUNNING, EmailTaken, Store
from tests.helpers import FakeClock

REPORT = {"score": 80, "grade": "B", "coverage": {"ratio": 0.9}, "scheme_version": "teaching-v1"}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = FakeClock()
        self.store = Store(f"{self.tmp.name}/t.db", self.clock)
        self.store.init()

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, user=None, host="a.example.test", url=None):
        return self.store.create_scan(user, "actor", url or f"https://{host}/", host)

    def test_users_unique_case_insensitive_and_cascade_delete(self):
        uid = self.store.create_user("Me@Example.com", "hash")
        with self.assertRaises(EmailTaken):
            self.store.create_user("me@example.com", "hash")
        sid = self.scan(uid)
        self.assertTrue(self.store.delete_user(uid))
        self.assertIsNone(self.store.get_scan(sid))  # scans die with the account

    def test_ids_are_opaque_and_unique(self):
        ids = {self.scan() for _ in range(50)}
        self.assertEqual(len(ids), 50)
        self.assertTrue(all(len(i) == 22 for i in ids))

    def test_happy_path_states(self):
        sid = self.scan()
        self.assertEqual(self.store.get_scan(sid)["status"], QUEUED)
        self.assertTrue(self.store.claim(sid))
        self.assertEqual(self.store.get_scan(sid)["status"], RUNNING)
        self.assertTrue(self.store.complete(sid, REPORT))
        done = self.store.get_scan(sid, with_report=True)
        self.assertEqual((done["status"], done["score"], done["grade"]), (COMPLETED, 80, "B"))
        self.assertEqual(done["report"]["score"], 80)

    def test_only_one_caller_can_claim(self):
        sid = self.scan()
        self.assertTrue(self.store.claim(sid))
        self.assertFalse(self.store.claim(sid))

    def test_illegal_transitions_are_refused(self):
        sid = self.scan()
        self.assertFalse(self.store.complete(sid, REPORT))  # queued -> completed is not allowed
        self.store.claim(sid)
        self.store.complete(sid, REPORT)
        self.assertFalse(self.store.fail(sid, "x", "y"))     # completed is final
        self.assertFalse(self.store.claim(sid))
        sid2 = self.scan()
        self.assertTrue(self.store.fail(sid2, "boom", "msg"))  # queued -> failed is allowed
        self.assertFalse(self.store.complete(sid2, REPORT))   # failed is final
        self.assertEqual(self.store.get_scan(sid2)["status"], FAILED)

    def test_query_string_is_redacted_once_finished(self):
        sid = self.scan(url="https://a.example.test/p?token=SECRET")
        self.assertIn("SECRET", self.store.get_scan(sid)["url"])  # needed while running
        self.store.claim(sid)
        self.store.complete(sid, REPORT)
        self.assertNotIn("SECRET", self.store.get_scan(sid)["url"])
        sid2 = self.scan(url="https://a.example.test/p?token=SECRET")
        self.store.fail(sid2, "c", "m")
        self.assertNotIn("SECRET", self.store.get_scan(sid2)["url"])

    def test_history_is_per_user_filterable_and_newest_first(self):
        u1, u2 = self.store.create_user("a@x.com", "h"), self.store.create_user("b@x.com", "h")
        first = self.scan(u1, "one.example.test")
        self.clock.advance(seconds=5)
        second = self.scan(u1, "two.example.test")
        self.scan(u2, "one.example.test")
        self.assertEqual([r["id"] for r in self.store.history(u1)], [second, first])
        self.assertEqual([r["id"] for r in self.store.history(u1, "one.example.test")], [first])
        self.assertEqual(set(self.store.history_hosts(u1)), {"one.example.test", "two.example.test"})
        self.assertEqual(len(self.store.history(u2)), 1)

    def test_host_cooldown(self):
        self.assertEqual(self.store.seconds_until_host_ok("a.example.test", 30), 0)
        self.scan()
        self.assertAlmostEqual(self.store.seconds_until_host_ok("a.example.test", 30), 30, delta=1)
        self.clock.advance(seconds=31)
        self.assertEqual(self.store.seconds_until_host_ok("a.example.test", 30), 0)
        self.assertEqual(self.store.seconds_until_host_ok("other.example.test", 30), 0)

    def test_count_active(self):
        a = self.scan()
        self.store.create_scan(None, "someone-else", "https://b.example.test/", "b.example.test")
        self.assertEqual(self.store.count_active(), 2)
        self.assertEqual(self.store.count_active("actor"), 1)
        self.store.claim(a); self.store.complete(a, REPORT)
        self.assertEqual(self.store.count_active(), 1)

    def test_recover_stale_running_jobs(self):
        old, fresh = self.scan(), self.scan(host="b.example.test")
        self.store.claim(old)
        self.clock.advance(seconds=100)
        self.store.claim(fresh)
        self.assertEqual(self.store.recover_stale(90), 1)
        self.assertEqual(self.store.get_scan(old)["error_code"], "worker_lost")
        self.assertEqual(self.store.get_scan(fresh)["status"], RUNNING)

    def test_retention_purges_only_old_finished_scans(self):
        old_done, old_queued = self.scan(), self.scan(host="q.example.test")
        self.store.claim(old_done); self.store.complete(old_done, REPORT)
        self.clock.advance(days=91)
        new = self.scan(host="n.example.test")
        self.assertEqual(self.store.purge_older_than(90), 1)
        self.assertIsNone(self.store.get_scan(old_done))
        self.assertIsNotNone(self.store.get_scan(old_queued))  # unfinished jobs are not purged
        self.assertIsNotNone(self.store.get_scan(new))

    def test_sql_injection_is_just_data(self):
        uid = self.store.create_user("x@x.com", "h")
        sid = self.store.create_scan(uid, "a", "https://a.example.test/", "a.example.test'; DROP TABLE scans;--")
        self.assertEqual(len(self.store.history(uid, "a.example.test'; DROP TABLE scans;--")), 1)
        self.assertIsNotNone(self.store.get_scan(sid))


if __name__ == "__main__":
    unittest.main()

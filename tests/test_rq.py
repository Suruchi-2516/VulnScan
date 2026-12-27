"""Real Redis + RQ: the web side enqueues, a worker runs the scan, the DB records the result.
Skipped automatically if redis-server / rq / redis aren't installed.

Note: we do not use rq's in-process Worker.work() here: its pub/sub teardown can hang in some
rq/redis-py combinations (a library issue, unrelated to this project). Instead we (a) execute the
queued job directly and (b) launch a REAL `rq worker` subprocess and stop it ourselves."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

try:
    import redis
    import rq
except ImportError:
    redis = rq = None

from app.jobs import RQExecutor, run_scan_job
from app.store import Store
from tests.helpers import ROOT, fake_fetch


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    return port


@unittest.skipUnless(shutil.which("redis-server") and redis and rq, "needs redis-server, redis and rq")
class RqTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.proc = subprocess.Popen(["redis-server", "--port", str(cls.port), "--save", "", "--appendonly", "no"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.conn = redis.Redis(port=cls.port)
        for _ in range(50):
            try:
                cls.conn.ping(); break
            except redis.ConnectionError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate(); cls.proc.wait(5)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = f"{self.tmp.name}/t.db"
        self.store = Store(self.db)
        self.store.init()
        self.conn.flushall()
        self.ex = RQExecutor(None, self.db, connection=self.conn)

    def tearDown(self):
        self.tmp.cleanup()

    def new_scan(self, url="http://demo.example.test", host="demo.example.test"):
        return self.store.create_scan(None, "a", url, host)

    def test_enqueue_puts_the_job_in_redis(self):
        sid = self.new_scan()
        self.ex.submit(sid)
        self.assertEqual(len(self.ex.queue), 1)
        job = self.ex.queue.fetch_job(self.ex.queue.job_ids[0])
        self.assertEqual(job.func_name, "app.jobs.run_scan_job")
        self.assertEqual(job.args, (self.db, sid))
        self.assertEqual(self.store.get_scan(sid)["status"], "queued")  # still waiting for a worker

    def test_queued_job_runs_and_records_result(self):
        sid = self.new_scan()
        self.ex.submit(sid)
        job = self.ex.queue.fetch_job(self.ex.queue.job_ids[0])
        with mock.patch("app.jobs.fetch_observation", fake_fetch):
            job.perform()
        scan = self.store.get_scan(sid)
        self.assertEqual((scan["status"], scan["grade"]), ("completed", "F"))

    def test_duplicate_delivery_runs_the_scan_only_once(self):
        sid = self.new_scan()
        calls = []

        def counting(url):
            calls.append(url)
            return fake_fetch(url)
        with mock.patch("app.jobs.fetch_observation", counting):
            self.assertTrue(run_scan_job(self.db, sid))
            self.assertFalse(run_scan_job(self.db, sid))  # at-least-once delivery: second run is a no-op
        self.assertEqual(len(calls), 1)

    def test_real_worker_process_picks_up_the_job(self):
        sid = self.new_scan("http://localhost/", "localhost")  # the real guard will refuse this one
        self.ex.submit(sid)
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        worker = subprocess.Popen([sys.executable, "-m", "rq.cli", "worker", "vulnscan", "--url",
                                   f"redis://127.0.0.1:{self.port}"], cwd=ROOT, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(150):  # up to ~15 s
                if self.store.get_scan(sid)["status"] in ("completed", "failed"):
                    break
                time.sleep(0.1)
            scan = self.store.get_scan(sid)
        finally:
            worker.terminate()
            try:
                worker.wait(5)
            except subprocess.TimeoutExpired:
                worker.kill()
        self.assertEqual((scan["status"], scan["error_code"]), ("failed", "internal_name"))


if __name__ == "__main__":
    unittest.main()

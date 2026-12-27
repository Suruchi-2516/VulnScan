"""Running scans: the worker function plus pluggable executors.

The web request only creates a 'queued' row and hands the id to an executor, then
returns immediately (HTTP 202). A worker later runs the scan and records the result in
the database. The browser polls GET /api/scan/<id>/status until the state is final.

Executors (same interface: .submit(job_id), .shutdown()):
  * InProcessExecutor  - threads inside the web process. Zero setup (default).
  * RQExecutor         - pushes the id to Redis; separate `rq worker` processes run it.
  * ManualExecutor     - collects ids; tests decide when to run them.
"""
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from scanner import analyze
from scanner.fetcher import fetch_observation
from scanner.urlguard import UrlRejected, public_message

from .store import Store

log = logging.getLogger("vulnscan.jobs")


def run_scan(store, job_id, fetch=None, logger=log):
    """Execute one queued scan. Safe to call twice: only one caller can claim the job."""
    if not store.claim(job_id):
        return False
    scan = store.get_scan(job_id)
    fetch = fetch or fetch_observation
    try:
        report = analyze(fetch(scan["url"]))
    except UrlRejected as exc:  # re-validated here: DNS may have changed since submit
        store.fail(job_id, exc.code, public_message(exc))
        logger.info("scan %s rejected: %s", job_id, exc.code)
    except Exception:  # never leak internals to the user; the details stay in the server log
        logger.exception("scan %s crashed", job_id)
        store.fail(job_id, "internal_error", "The scan failed unexpectedly. Please try again later.")
    else:
        if not store.complete(job_id, report):
            logger.warning("scan %s finished but could not be recorded (deleted meanwhile?)", job_id)
        else:
            logger.info("scan %s completed: score=%s grade=%s", job_id, report["score"], report["grade"])
    return True


def run_scan_job(db_path, job_id):
    """Entry point for RQ workers (a separate process): open the DB, run the scan."""
    return run_scan(Store(db_path), job_id)


class InProcessExecutor:
    resubmit_on_start = True

    def __init__(self, runner, workers=2):
        self.runner = runner
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scan-worker")

    def submit(self, job_id):
        self.pool.submit(self._safe, job_id)

    def _safe(self, job_id):
        try:
            self.runner(job_id)
        except Exception:
            log.exception("worker crashed on %s", job_id)

    def shutdown(self):
        self.pool.shutdown(wait=False, cancel_futures=True)


class ManualExecutor:
    """Test double: nothing runs until the test calls run_pending()."""
    resubmit_on_start = False

    def __init__(self, runner):
        self.runner, self.pending = runner, []

    def submit(self, job_id):
        self.pending.append(job_id)

    def run_pending(self):
        ids, self.pending = self.pending, []
        for job_id in ids:
            self.runner(job_id)
        return ids

    def shutdown(self):
        pass


class RQExecutor:
    """Optional: needs `pip install rq redis` and a Redis server."""
    resubmit_on_start = False

    def __init__(self, redis_url, db_path, queue_name="vulnscan", connection=None):
        from redis import Redis
        from rq import Queue
        self.db_path = str(db_path)
        self.queue = Queue(queue_name, connection=connection or Redis.from_url(redis_url))

    def submit(self, job_id):
        # job_timeout kills a stuck job; failed/finished RQ records are not kept long
        self.queue.enqueue(run_scan_job, self.db_path, job_id, job_timeout=60, result_ttl=0, failure_ttl=3600)

    def shutdown(self):
        pass


def build_executor(cfg, runner):
    if cfg.redis_url:
        import os
        return RQExecutor(cfg.redis_url, os.path.abspath(cfg.db_path))
    return InProcessExecutor(runner, cfg.workers)


def start_maintenance(store, cfg, stop_event):
    """Hourly: delete expired scans, fail jobs whose worker died."""
    def loop():
        while not stop_event.wait(3600):
            try:
                store.purge_older_than(cfg.retention_days)
                store.recover_stale(90)
            except Exception:
                log.exception("maintenance failed")
    t = threading.Thread(target=loop, name="vulnscan-maintenance", daemon=True)
    t.start()
    return t

"""SQLite persistence: users and scans. The database is the single source of truth for job state.

Why SQLite? Zero setup, one file, transactions. Each call opens a short-lived connection,
so it is safe to use from web threads, worker threads and separate worker processes (WAL mode).

Job state machine (enforced with compare-and-set UPDATEs, so two workers can never both
run the same job):

    queued --claim--> running --complete--> completed
       |                 |
       +-----fail--------+------fail------> failed
"""
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from scanner.urlguard import redact_url

QUEUED, RUNNING, COMPLETED, FAILED = "queued", "running", "completed", "failed"
TRANSITIONS = {QUEUED: {RUNNING, FAILED}, RUNNING: {COMPLETED, FAILED}, COMPLETED: set(), FAILED: set()}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,                       -- opaque random id (not guessable, not a counter)
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,   -- NULL = anonymous scan
  actor_hash TEXT NOT NULL,                  -- keyed hash of user/IP, for concurrency limits (no raw IPs stored)
  url TEXT NOT NULL,                         -- full URL while running; redacted once finished
  host TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed')),
  error_code TEXT, error_message TEXT,
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  score INTEGER, grade TEXT, coverage REAL, scheme_version TEXT,
  report_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_host ON scans(host, created_at);
"""


class EmailTaken(Exception):
    pass


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class Store:
    def __init__(self, path, clock=None):
        self.path = str(path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def now(self):
        return _iso(self.clock())

    @contextmanager
    def _tx(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init(self):
        with self._tx() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)

    # ------------------------------------------------------------------ users
    def create_user(self, email, password_hash):
        try:
            with self._tx() as c:
                cur = c.execute("INSERT INTO users(email, password_hash, created_at) VALUES (?,?,?)",
                                (email, password_hash, self.now()))
                return cur.lastrowid
        except sqlite3.IntegrityError as exc:
            raise EmailTaken() from exc

    def get_user(self, user_id):
        with self._tx() as c:
            row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return dict(row) if row else None

    def get_user_by_email(self, email):
        with self._tx() as c:
            row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        return dict(row) if row else None

    def delete_user(self, user_id):
        """Deletes the account and (by cascade) every scan it owns."""
        with self._tx() as c:
            return c.execute("DELETE FROM users WHERE id=?", (user_id,)).rowcount == 1

    # ------------------------------------------------------------------ scans
    def create_scan(self, user_id, actor_hash, url, host):
        scan_id = secrets.token_urlsafe(16)  # 128 bits of randomness -> 22 url-safe chars
        with self._tx() as c:
            c.execute("INSERT INTO scans(id,user_id,actor_hash,url,host,status,created_at) VALUES (?,?,?,?,?,?,?)",
                      (scan_id, user_id, actor_hash, url, host, QUEUED, self.now()))
        return scan_id

    def get_scan(self, scan_id, with_report=False):
        with self._tx() as c:
            row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None
        scan = dict(row)
        raw = scan.pop("report_json")
        scan["report"] = json.loads(raw) if (with_report and raw) else None
        return scan

    def claim(self, scan_id):
        """queued -> running. True only for the ONE caller that wins the race."""
        with self._tx() as c:
            return c.execute("UPDATE scans SET status=?, started_at=? WHERE id=? AND status=?",
                             (RUNNING, self.now(), scan_id, QUEUED)).rowcount == 1

    def complete(self, scan_id, report):
        with self._tx() as c:
            row = c.execute("SELECT url FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                return False
            cov = report.get("coverage", {}).get("ratio")
            return c.execute(
                "UPDATE scans SET status=?, finished_at=?, score=?, grade=?, coverage=?, scheme_version=?, "
                "report_json=?, url=? WHERE id=? AND status=?",
                (COMPLETED, self.now(), report.get("score"), report.get("grade"), cov,
                 report.get("scheme_version"), json.dumps(report), redact_url(row["url"]), scan_id, RUNNING),
            ).rowcount == 1

    def fail(self, scan_id, code, message):
        with self._tx() as c:
            row = c.execute("SELECT url FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                return False
            return c.execute(
                "UPDATE scans SET status=?, finished_at=?, error_code=?, error_message=?, url=? "
                "WHERE id=? AND status IN (?,?)",
                (FAILED, self.now(), code, message, redact_url(row["url"]), scan_id, QUEUED, RUNNING),
            ).rowcount == 1

    def delete_scan(self, scan_id):
        with self._tx() as c:
            return c.execute("DELETE FROM scans WHERE id=?", (scan_id,)).rowcount == 1

    def history(self, user_id, host=None, limit=200):
        sql = ("SELECT id,url,host,status,score,grade,coverage,scheme_version,error_code,created_at,finished_at "
               "FROM scans WHERE user_id=?")
        args = [user_id]
        if host:
            sql += " AND host=?"
            args.append(host)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        args.append(limit)
        with self._tx() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    def history_hosts(self, user_id):
        with self._tx() as c:
            return [r["host"] for r in c.execute(
                "SELECT host FROM scans WHERE user_id=? GROUP BY host ORDER BY MAX(created_at) DESC", (user_id,))]

    # ------------------------------------------------- limits & housekeeping
    def count_active(self, actor_hash=None):
        sql, args = "SELECT COUNT(*) FROM scans WHERE status IN (?,?)", [QUEUED, RUNNING]
        if actor_hash:
            sql += " AND actor_hash=?"
            args.append(actor_hash)
        with self._tx() as c:
            return c.execute(sql, args).fetchone()[0]

    def seconds_until_host_ok(self, host, cooldown_s):
        """0 if `host` may be scanned now; otherwise how long to wait."""
        with self._tx() as c:
            last = c.execute("SELECT MAX(created_at) FROM scans WHERE host=?", (host,)).fetchone()[0]
        if not last:
            return 0
        wait = cooldown_s - (self.clock() - _parse(last)).total_seconds()
        return max(0, wait)

    def queued_ids(self):
        with self._tx() as c:
            return [r["id"] for r in c.execute("SELECT id FROM scans WHERE status=? ORDER BY created_at", (QUEUED,))]

    def recover_stale(self, max_age_s):
        """A 'running' job that started long ago belongs to a worker that died. Fail it."""
        cutoff = _iso(self.clock() - timedelta(seconds=max_age_s))
        with self._tx() as c:
            return c.execute(
                "UPDATE scans SET status=?, finished_at=?, error_code=?, error_message=? "
                "WHERE status=? AND started_at < ?",
                (FAILED, self.now(), "worker_lost", "The scan was interrupted. Please run it again.", RUNNING, cutoff),
            ).rowcount

    def purge_older_than(self, days):
        cutoff = _iso(self.clock() - timedelta(days=days))
        with self._tx() as c:
            return c.execute("DELETE FROM scans WHERE created_at < ? AND status IN (?,?)",
                             (cutoff, COMPLETED, FAILED)).rowcount

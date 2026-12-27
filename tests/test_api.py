import tempfile
import time
import unittest

from app import create_app
from app.config import Config
from app.jobs import ManualExecutor
from scanner import analyze
from tests.helpers import dns, fake_fetch

H = {"X-Requested-With": "vulnscan"}


def make_app(tmp, executor_factory=ManualExecutor, **overrides):
    cfg = dict(secret_key="k" * 32, db_path=f"{tmp}/t.db", run_maintenance=False, host_cooldown_s=0,
               scan_burst=100, auth_burst=100, poll_burst=1000, max_active_per_actor=50, static_dir=f"{tmp}/none")
    kw = {k: overrides.pop(k) for k in ("fetch", "resolver") if k in overrides}
    cfg.update(overrides)
    return create_app(Config(**cfg), executor_factory=executor_factory,
                      fetch=kw.get("fetch", fake_fetch), resolver=kw.get("resolver", dns()))


class ApiCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.build()

    def build(self, **kw):
        self.app = make_app(self.tmp.name, **kw)
        self.client = self.app.test_client()
        self.ex = self.app.extensions["vulnscan"].executor

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, path, body=None, client=None, headers=H):
        return (client or self.client).post(path, json=body, headers=headers)

    def scan(self, url="demo.example.test", client=None):
        return self.post("/api/scan", {"url": url, "authorized": True}, client)

    def register(self, email="a@example.com", client=None):
        return self.post("/api/auth/register", {"email": email, "password": "correct horse battery"}, client)


class ScanFlowTests(ApiCase):
    def test_full_lifecycle_queued_to_completed_with_pdf(self):
        r = self.scan()
        self.assertEqual(r.status_code, 202)
        sid = r.json["id"]
        self.assertEqual(r.json["status"], "queued")
        self.assertEqual(self.client.get(f"/api/scan/{sid}/status").json["status"], "queued")
        self.assertEqual(self.client.get(f"/api/scan/{sid}/report.pdf").status_code, 409)  # not ready yet
        self.ex.run_pending()
        st = self.client.get(f"/api/scan/{sid}/status").json
        self.assertEqual((st["status"], st["score"], st["grade"]), ("completed", 0, "F"))
        detail = self.client.get(f"/api/scan/{sid}").json
        self.assertEqual(len(detail["report"]["findings"]), 7)
        pdf = self.client.get(f"/api/scan/{sid}/report.pdf")
        self.assertEqual((pdf.status_code, pdf.mimetype), (200, "application/pdf"))
        self.assertTrue(pdf.data.startswith(b"%PDF"))
        self.assertIn("attachment", pdf.headers["Content-Disposition"])

    def test_timeout_target_completes_without_grade(self):
        sid = self.scan("unknown.example.test").json["id"]
        self.ex.run_pending()
        st = self.client.get(f"/api/scan/{sid}/status").json
        self.assertEqual((st["status"], st["score"], st["grade"]), ("completed", None, "N/A"))

    def test_real_threads_complete_a_scan(self):
        from app.jobs import InProcessExecutor
        self.build(executor_factory=lambda r: InProcessExecutor(r, 2))
        sid = self.scan().json["id"]
        for _ in range(100):
            if self.client.get(f"/api/scan/{sid}/status").json["status"] == "completed":
                break
            time.sleep(0.05)
        else:
            self.fail("scan never completed")

    def test_worker_revalidates_dns_and_fails_if_it_now_points_inside(self):
        table = {"swap.example.test": ["93.184.216.34"]}
        # fetch=None -> the REAL fetcher (with the URL guard) runs inside the worker
        self.build(fetch=None, resolver=lambda host, port: table.get(host, []))
        sid = self.scan("swap.example.test").json["id"]
        table["swap.example.test"] = ["10.0.0.5"]  # attacker flips DNS after submission
        self.ex.run_pending()
        st = self.client.get(f"/api/scan/{sid}/status").json
        self.assertEqual((st["status"], st["error"]["code"]), ("failed", "non_public_ip"))
        self.assertNotIn("10.0.0.5", str(st))

    def test_unexpected_crash_is_generic_to_the_client(self):
        def boom(url):
            raise RuntimeError("secret internal detail /etc/passwd")
        self.build(fetch=boom)
        sid = self.scan().json["id"]
        with self.assertLogs(level="ERROR"):
            self.ex.run_pending()
        body = self.client.get(f"/api/scan/{sid}/status").get_data(as_text=True)
        self.assertIn("internal_error", body)
        self.assertNotIn("secret internal detail", body)

    def test_hostile_banner_is_returned_as_inert_data(self):
        def fetch(url):
            return dict(fake_fetch(url), headers={"Server": "<script>alert(1)</script>/1.0"})
        self.build(fetch=fetch)
        sid = self.scan().json["id"]
        self.ex.run_pending()
        r = self.client.get(f"/api/scan/{sid}")
        self.assertEqual(r.mimetype, "application/json")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("alert(1)", r.get_data(as_text=True))  # present as text, not executed anywhere
        self.assertEqual(self.client.get(f"/api/scan/{sid}/report.pdf").status_code, 200)


class InputValidationTests(ApiCase):
    def test_csrf_header_required_for_state_changing_requests(self):
        r = self.client.post("/api/scan", json={"url": "demo.example.test", "authorized": True})
        self.assertEqual((r.status_code, r.json["error"]["code"]), (403, "csrf"))
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 403)

    def test_json_and_authorization_required(self):
        r = self.client.post("/api/scan", data="url=x", headers=H)
        self.assertEqual(r.status_code, 415)
        self.assertEqual(self.post("/api/scan", {"url": "demo.example.test"}).json["error"]["code"], "authorization_required")
        self.assertEqual(self.post("/api/scan", {"url": "demo.example.test", "authorized": "yes"}).status_code, 400)
        self.assertEqual(self.post("/api/scan", ["x"]).status_code, 400)

    def test_dangerous_urls_are_rejected_without_leaking_details(self):
        cases = {"http://127.0.0.1": "non_public_ip", "http://169.254.169.254/latest": "non_public_ip",
                 "file:///etc/passwd": "scheme", "http://2130706433": "obfuscated_ip", "http://localhost": "internal_name",
                 "https://user:pw@demo.example.test": "userinfo", "http://[::1]": "non_public_ip",
                 "nope.example.test": "unresolvable"}
        for url, code in cases.items():
            with self.subTest(url=url):
                r = self.scan(url)
                self.assertEqual((r.status_code, r.json["error"]["code"]), (400, code))
        self.assertEqual(self.ex.pending, [])  # nothing was queued

    def test_oversized_body_and_unknown_routes(self):
        self.assertEqual(self.post("/api/scan", {"url": "a" * 20000, "authorized": True}).status_code, 413)
        r = self.client.get("/api/nope")
        self.assertEqual((r.status_code, r.json["error"]["code"]), (404, "not_found"))
        self.assertEqual(self.client.put("/api/scan", headers=H).status_code, 405)

    def test_scoring_endpoint_matches_the_engine(self):
        data = self.client.get("/api/scoring").json
        self.assertEqual(sum(c["weight"] for c in data["checks"]), 100)
        self.assertEqual(data["scheme_version"], "teaching-v1")


class OwnershipTests(ApiCase):
    def test_owned_scan_is_invisible_to_others_but_anonymous_scans_work_by_capability(self):
        alice, bob, anon = (self.app.test_client() for _ in range(3))
        self.register("alice@example.com", alice)
        self.register("bob@example.com", bob)
        sid = self.scan(client=alice).json["id"]
        self.ex.run_pending()
        for who, name in ((bob, "bob"), (anon, "anon")):
            for path in (f"/api/scan/{sid}", f"/api/scan/{sid}/status", f"/api/scan/{sid}/report.pdf"):
                self.assertEqual(who.get(path).status_code, 404, (name, path))
            self.assertEqual(who.delete(f"/api/scan/{sid}", headers=H).status_code, 404)
        self.assertEqual(alice.get(f"/api/scan/{sid}").status_code, 200)  # still there, owner can read
        public = self.scan("secure.example.test", anon).json["id"]
        self.ex.run_pending()
        self.assertEqual(bob.get(f"/api/scan/{public}").status_code, 200)  # whoever holds the id

    def test_bad_ids_are_plain_404s(self):
        for bad in ("short", "../../etc/passwd", "a" * 22 + "'", "%00" * 8, "A" * 40):
            with self.subTest(bad=bad):
                self.assertEqual(self.client.get(f"/api/scan/{bad}/status").status_code, 404)

    def test_owner_can_delete_and_it_is_really_gone(self):
        self.register()
        sid = self.scan().json["id"]
        self.assertEqual(self.client.delete(f"/api/scan/{sid}", headers=H).status_code, 204)
        self.assertEqual(self.client.get(f"/api/scan/{sid}").status_code, 404)

    def test_history_is_private_filtered_and_login_only(self):
        self.assertEqual(self.client.get("/api/history").status_code, 401)
        bob = self.app.test_client()
        self.register("alice@example.com")
        self.register("bob@example.com", bob)
        self.scan("demo.example.test"); self.scan("secure.example.test"); self.scan("demo.example.test", bob)
        self.ex.run_pending()
        h = self.client.get("/api/history").json
        self.assertEqual(len(h["scans"]), 2)
        self.assertEqual(set(h["hosts"]), {"demo.example.test", "secure.example.test"})
        self.assertEqual(len(self.client.get("/api/history?host=secure.example.test").json["scans"]), 1)
        self.assertEqual(len(bob.get("/api/history").json["scans"]), 1)
        self.assertEqual(h["scans"][0]["grade"] in ("A+", "F"), True)


class LimitTests(ApiCase):
    def test_rate_limit_returns_429_with_retry_after(self):
        self.build(scan_burst=2, scan_refill_per_s=0.001)
        self.assertEqual(self.scan().status_code, 202)
        self.assertEqual(self.scan("secure.example.test").status_code, 202)
        r = self.scan("other.example.test")
        self.assertEqual((r.status_code, r.json["error"]["code"]), (429, "rate_limited"))
        self.assertGreaterEqual(int(r.headers["Retry-After"]), 1)

    def test_same_host_cooldown(self):
        self.build(host_cooldown_s=60)
        self.assertEqual(self.scan().status_code, 202)
        r = self.scan()
        self.assertEqual((r.status_code, r.json["error"]["code"]), (429, "host_cooldown"))
        self.assertEqual(self.scan("secure.example.test").status_code, 202)  # other hosts unaffected

    def test_concurrency_cap_per_actor_and_global_queue(self):
        self.build(max_active_per_actor=1)
        self.assertEqual(self.scan().status_code, 202)
        self.assertEqual(self.scan("secure.example.test").json["error"]["code"], "too_many_active")
        self.ex.run_pending()  # finished scans free the slot
        self.assertEqual(self.scan("secure.example.test").status_code, 202)
        self.build(max_queue=1, db_path=f"{self.tmp.name}/queue.db")  # fresh database
        self.assertEqual(self.scan().status_code, 202)
        r = self.scan("secure.example.test", self.app.test_client())
        self.assertEqual((r.status_code, r.json["error"]["code"]), (503, "queue_full"))

    def test_queue_failure_is_reported_and_recorded(self):
        class Broken:
            resubmit_on_start = False
            def __init__(self, runner): pass
            def submit(self, job_id): raise ConnectionError("redis down")
        self.build(executor_factory=Broken)
        self.register()
        with self.assertLogs(level="ERROR"):
            r = self.scan()
        self.assertEqual((r.status_code, r.json["error"]["code"]), (503, "queue_unavailable"))
        self.assertEqual(self.client.get("/api/history").json["scans"][0]["status"], "failed")

    def test_polling_is_rate_limited_too(self):
        self.build(poll_burst=3, poll_refill_per_s=0.001)
        sid = self.scan().json["id"]
        codes = [self.client.get(f"/api/scan/{sid}/status").status_code for _ in range(5)]
        self.assertEqual(codes, [200, 200, 200, 429, 429])

    def test_queued_jobs_resume_after_restart(self):
        from app.jobs import InProcessExecutor
        sid = self.scan().json["id"]  # stays queued: ManualExecutor never ran it
        self.build(executor_factory=lambda r: InProcessExecutor(r, 1))  # "restart" with real workers, same DB
        for _ in range(100):
            if self.client.get(f"/api/scan/{sid}/status").json["status"] == "completed":
                return
            time.sleep(0.05)
        self.fail("queued scan was not resumed after restart")


class AuthTests(ApiCase):
    def test_register_login_logout_me(self):
        self.assertIsNone(self.client.get("/api/auth/me").json["user"])
        r = self.register("Me@Example.com")
        self.assertEqual((r.status_code, r.json["user"]["email"]), (201, "me@example.com"))
        self.assertEqual(self.client.get("/api/auth/me").json["user"]["email"], "me@example.com")
        self.assertEqual(self.post("/api/auth/logout").status_code, 204)
        self.assertIsNone(self.client.get("/api/auth/me").json["user"])
        other = self.app.test_client()
        ok = self.post("/api/auth/login", {"email": "ME@example.com", "password": "correct horse battery"}, other)
        self.assertEqual(ok.status_code, 200)

    def test_validation_and_duplicates(self):
        bad = {"email": "nope", "password": "correct horse battery"}
        self.assertEqual(self.post("/api/auth/register", bad).json["error"]["code"], "invalid_email")
        short = {"email": "a@example.com", "password": "short"}
        self.assertEqual(self.post("/api/auth/register", short).json["error"]["code"], "weak_password")
        huge = {"email": "a@example.com", "password": "x" * 5000}
        self.assertEqual(self.post("/api/auth/register", huge).json["error"]["code"], "weak_password")  # max 128 chars
        giant = {"email": "a@example.com", "password": "x" * 50000}
        self.assertEqual(self.post("/api/auth/register", giant).status_code, 413)  # blocked by the body-size cap
        self.register()
        self.assertEqual(self.register(client=self.app.test_client()).status_code, 409)
        self.assertEqual(self.post("/api/auth/register", {"email": 5, "password": 6}).status_code, 400)

    def test_wrong_password_and_unknown_user_look_identical(self):
        self.register()
        c = self.app.test_client()
        wrong = self.post("/api/auth/login", {"email": "a@example.com", "password": "not the password"}, c)
        ghost = self.post("/api/auth/login", {"email": "ghost@example.com", "password": "not the password"}, c)
        self.assertEqual((wrong.status_code, ghost.status_code), (401, 401))
        self.assertEqual(wrong.json, ghost.json)

    def test_login_is_rate_limited(self):
        self.build(auth_burst=3, auth_refill_per_s=0.001)
        codes = [self.post("/api/auth/login", {"email": "a@example.com", "password": "guess"}).status_code for _ in range(6)]
        self.assertEqual(codes[:2], [401, 401])
        self.assertIn(429, codes)

    def test_password_is_hashed_and_cookie_flags(self):
        r = self.register()
        cookie = r.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        user = self.app.extensions["vulnscan"].store.get_user_by_email("a@example.com")
        self.assertNotIn("correct horse", user["password_hash"])
        self.assertTrue(user["password_hash"].startswith(("scrypt:", "pbkdf2:")))

    def test_delete_account_needs_password_and_removes_everything(self):
        self.register()
        sid = self.scan().json["id"]
        self.assertEqual(self.client.delete("/api/auth/account", json={"password": "wrong"}, headers=H).status_code, 401)
        self.assertEqual(self.client.delete("/api/auth/account", json={"password": "correct horse battery"}, headers=H).status_code, 204)
        self.assertIsNone(self.app.extensions["vulnscan"].store.get_scan(sid))
        self.assertEqual(self.post("/api/auth/login", {"email": "a@example.com", "password": "correct horse battery"}).status_code, 401)


class SecurityHeaderTests(ApiCase):
    def test_headers_on_every_response(self):
        for path in ("/", "/api/health", "/api/nope"):
            r = self.client.get(path)
            self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"], path)
            self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
            self.assertEqual(r.headers["X-Frame-Options"], "DENY")
            self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.client.get("/api/health").headers["Cache-Control"], "no-store")
        self.assertNotIn("Strict-Transport-Security", self.client.get("/api/health").headers)

    def test_the_app_passes_its_own_scanner(self):
        self.build(cookie_secure=True)
        r = self.client.get("/api/health")
        obs = {"url": "https://app.example.test", "headers": dict(r.headers),
               "tls": {"verified": True, "expires_at": "2027-06-01T00:00:00Z", "protocol": "TLSv1.3"},
               "observed_at": "2026-06-01T00:00:00Z"}
        report = analyze(obs)
        status = {f["check_id"]: f["status"] for f in report["findings"]}
        for cid in ("hdr.csp", "hdr.hsts", "hdr.xfo", "tls.https", "disclosure.banner"):
            self.assertEqual(status[cid], "pass", (cid, report["findings"]))
        self.assertEqual(report["score"], 100)

    def test_static_assets_cannot_escape_their_folder(self):
        self.assertEqual(self.client.get("/assets/../../app/config.py").status_code, 404)
        self.assertEqual(self.client.get("/assets/%2e%2e/config.py").status_code, 404)


if __name__ == "__main__":
    unittest.main()

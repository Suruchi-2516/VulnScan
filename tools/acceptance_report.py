"""Runs the ACCEPTANCE.md / CONTRACT.md scenarios for real and writes docs/TEST_REPORT.md.

    python3 tools/acceptance_report.py

Each row records: the input, the expected result, the ACTUAL result and the evidence (which
test covers it). The unit-test totals at the bottom come from a live run of the whole suite."""
import io
import sys
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner import analyze, limits  # noqa: E402
from scanner.fetcher import fetch_observation  # noqa: E402
from scanner.urlguard import UrlRejected, validate_url  # noqa: E402
from tests.helpers import PUBLIC_IP, fake_fetch  # noqa: E402
from tests.test_fetcher import local_validator, send, serve  # noqa: E402

rows = []


def scenario(name, given, expected, check, evidence):
    try:
        actual, ok = check()
    except Exception as exc:  # a crash is a failed scenario, recorded honestly
        actual, ok = f"crashed: {exc!r}", False
    rows.append((name, given, expected, actual, evidence, "PASS" if ok else "FAIL"))


def statuses(obs, ids):
    r = analyze(obs, datetime(2026, 6, 1, tzinfo=timezone.utc))
    return {f["check_id"]: f["status"] for f in r["findings"] if f["check_id"] in ids}, r


def rejects(url, resolver=None):
    try:
        validate_url(url, resolver)
        return "ACCEPTED"
    except UrlRejected as exc:
        return exc.code


# 1. header names are case-insensitive
def t1():
    obs = {"url": "https://x.example.test", "headers": {"content-security-policy": "default-src 'self'",
           "STRICT-TRANSPORT-SECURITY": "max-age=31536000", "x-FRAME-options": "deny"},
           "tls": {"verified": True, "expires_at": "2027-01-01T00:00:00Z"}}
    s, _ = statuses(obs, ("hdr.csp", "hdr.hsts", "hdr.xfo"))
    return str(s), set(s.values()) == {"pass"}


scenario("Header names case-insensitive", "CSP / HSTS / XFO sent as lower, UPPER and MiXeD case",
         "all three recognised -> pass", t1, "test_checks.HeaderTests.test_header_names_are_case_insensitive")


# 2. timeout -> unknown
def t2():
    s, r = statuses(fake_fetch("https://unknown.example.test"), ("hdr.csp", "tls.https", "disclosure.banner"))
    return f"{s}; score={r['score']}, grade={r['grade']}", set(s.values()) == {"unknown"} and r["score"] is None


scenario("Timeout reports unknown", "fixture h3 (fetch_error: timeout)", "every check unknown, no score, no grade", t2,
         "test_checks.test_timeout_means_unknown_everywhere; test_fetcher.test_timeout_becomes_fetch_error")


# 3. HTTP never gets a TLS pass
def t3():
    s, _ = statuses(fake_fetch("http://demo.example.test"), ("tls.https", "tls.expiry", "tls.protocol", "hdr.hsts"))
    return str(s), s["tls.https"] == "fail" and "pass" not in (s["tls.expiry"], s["tls.protocol"], s["hdr.hsts"])


scenario("HTTP does not get a TLS pass", "fixture h2 (http://demo.example.test, tls: null)",
         "tls.https = fail; no TLS/HSTS check passes", t3, "test_checks.TlsTests.test_http_never_gets_a_tls_pass")

# 4. rejected targets for the remote scanner
bad = ["http://127.0.0.1", "http://169.254.169.254", "file:///etc/passwd", "http://10.0.0.1", "http://192.168.1.1",
       "http://[::1]", "http://[fe80::1]", "http://[::ffff:127.0.0.1]", "http://2130706433", "http://0x7f000001",
       "http://localhost", "ftp://example.com", "gopher://example.com", "javascript:alert(1)"]


def t4():
    out = {u: rejects(u) for u in bad}
    return "; ".join(f"{u} -> {c}" for u, c in out.items()), "ACCEPTED" not in out.values()


scenario("Loopback / link-local / private / non-HTTP rejected", f"{len(bad)} hostile URLs", "every one rejected with a reason code",
         t4, "test_urlguard.UrlGuardTests (7 tests); test_api.test_dangerous_urls_are_rejected_without_leaking_details")


# 5a. DNS validated
def t5a():
    r = rejects("https://evil.example.test", lambda h, p: ["127.0.0.1"])
    m = rejects("https://mixed.example.test", lambda h, p: [PUBLIC_IP, "10.0.0.5"])
    return f"DNS->127.0.0.1: {r}; DNS->[public, 10.0.0.5]: {m}", r == m == "non_public_ip"


scenario("DNS answers validated", "domain resolving to loopback; domain resolving to one public + one private IP",
         "both rejected (one bad address is enough)", t5a, "test_urlguard (dns_pointing_to_private, one_private_answer)")


# 5b. every redirect hop validated
def t5b():
    results = {}
    for loc in ("http://169.254.169.254/latest/meta-data", "file:///etc/passwd"):
        with serve({"/": lambda h, loc=loc: send(h, 302, {"Location": loc})}) as s:
            try:
                fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
                results[loc] = "FOLLOWED"
            except UrlRejected as exc:
                results[loc] = exc.code
    return "; ".join(f"redirect to {k} -> {v}" for k, v in results.items()), "FOLLOWED" not in results.values()


scenario("Every redirect hop validated", "real local server answering 302 -> metadata IP / file://",
         "redirect refused before any request is made", t5b, "test_fetcher.RedirectTests")


# 5c. pinned IP
def t5c():
    with serve({"/": lambda h: send(h, 200, {}, b"ok")}) as s:
        obs = fetch_observation(f"http://pinned.example.test:{s.server_port}/", validate=local_validator({"pinned.example.test"}))
        return f"name 'pinned.example.test' does not resolve; connected to vetted IP; status {obs['status']}; Host header '{s.hits[0]['host']}'", obs["status"] == 200


scenario("Connection pinned to the validated IP (anti DNS-rebinding)", "host name that resolves nowhere, vetted IP 127.0.0.1 supplied by the guard",
         "request reaches the vetted IP; no second DNS lookup", t5c, "test_fetcher.test_connects_to_the_pinned_ip_not_to_dns; test_api.test_worker_revalidates_dns...")


# 6. caps
def t6a():
    big = b"<html>" + b"a" * (limits.MAX_RESPONSE_BYTES * 3)
    with serve({"/": lambda h: send(h, 200, {"Content-Type": "text/html"}, big)}) as s:
        obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
    return f"3 MB body -> {len(obs['html']):,} bytes kept (cap {limits.MAX_RESPONSE_BYTES:,})", len(obs["html"]) <= limits.MAX_RESPONSE_BYTES


def t6b():
    with serve({"/loop": lambda h: send(h, 302, {"Location": "/loop"})}) as s:
        try:
            fetch_observation(f"http://127.0.0.1:{s.server_port}/loop", validate=local_validator({"127.0.0.1"}))
            return "no error", False
        except UrlRejected as exc:
            return f"{exc.code} after {len(s.hits)} requests (cap {limits.MAX_REDIRECTS} redirects)", exc.code == "too_many_redirects"


def t6c():
    import time
    with serve({"/": lambda h: (time.sleep(2), send(h, 200))}) as s, mock.patch.object(limits, "READ_TIMEOUT_S", 0.5), \
            mock.patch.object(limits, "TOTAL_TIMEOUT_S", 3):
        t0 = time.monotonic()
        obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        took = time.monotonic() - t0
    return f"server stalls 2 s, read timeout 0.5 s -> fetch_error={obs.get('fetch_error')} after {took:.1f}s", obs.get("fetch_error") == "timeout" and took < 3


scenario("Response bytes capped", "server sending a 3 MB HTML page", "body truncated at the cap", t6a, "test_fetcher.test_long_headers_truncated_and_body_capped")
scenario("Redirects capped", "server redirecting to itself forever", f"stopped after {limits.MAX_REDIRECTS} redirects", t6b, "test_fetcher.test_redirect_loop_is_capped")
scenario("Time capped", "server that stalls", "timeout observation within the time cap", t6c, "test_fetcher.test_timeout_becomes_fetch_error")


# CONTRACT.md items
def c1():
    s, r = statuses(fake_fetch("https://unknown.example.test"), ("tls.https",))
    return f"unknown checks contribute 0 to score; coverage={r['coverage']['ratio']}", r["coverage"]["ratio"] == 0.0


scenario("Contract: unknown is not pass", "all-unknown report", "no score; coverage 0", c1, "test_scoring.test_unknown_is_not_a_pass")


def c2():
    r = analyze(fake_fetch("http://demo.example.test"), datetime(2026, 6, 2, 8, 30, tzinfo=timezone.utc))
    return f"scheme_version={r['scheme_version']}; observed_at={r['observed_at']}; processed_at={r['processed_at']}", \
        r["scheme_version"] == "teaching-v1" and r["observed_at"] != r["processed_at"]


scenario("Contract: versioned scoring, UTC times, observation time != processing time", "analysis of a fixture a day after it was observed",
         "scheme_version present; two distinct UTC timestamps", c2, "test_engine_fixtures.test_observation_time_is_separate_from_processing_time")


def c3():
    from scanner.urlguard import redact_url
    out = redact_url("https://a.example.test/p?token=SECRET#frag")
    return out, "SECRET" not in out


scenario("Contract: keep secrets out of logs/storage", "URL with ?token=SECRET", "query string removed before it is stored or shown", c3,
         "test_store.test_query_string_is_redacted_once_finished; test_fetcher (redirect chain redacted)")

# ------------------------------------------------------------------ full suite
buf = io.StringIO()
suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
with redirect_stderr(io.StringIO()):
    result = unittest.TextTestRunner(stream=buf, verbosity=0).run(suite)

now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
lines = ["# Test report", "",
         f"Generated {now} by `python3 tools/acceptance_report.py`. Inputs, expected and actual results below come from a live run.", "",
         "## Acceptance scenarios (ACCEPTANCE.md / CONTRACT.md)", "",
         "| Scenario | Input | Expected | Actual | Evidence (tests) | Result |", "|---|---|---|---|---|---|"]
esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")  # noqa: E731
for r in rows:
    lines.append("| " + " | ".join(esc(c) for c in r) + " |")
lines += ["", "## Full automated suite", "",
          f"- Tests run: **{result.testsRun}**; failures: **{len(result.failures)}**; errors: **{len(result.errors)}**; skipped: **{len(result.skipped)}**",
          "- Covered areas: URL guard, fetcher (real local HTTP/TLS servers), checks, scoring, store/state machine, jobs, "
          "rate limiter, REST API (ownership, CSRF, limits, auth), PDF, Redis/RQ worker.", "",
          "## Browser check (manual run of the real UI)", "",
          "Driven with Playwright against `tools/demo_server.py`: scan -> progress -> report; PDF download; blocked address error; "
          "register -> history -> trend chart; scoring page; mobile (390 px, dark mode) with no horizontal scroll; "
          "no CSP violations in the console.", "",
          "## Not covered", "",
          "- Scanning real internet sites (needs outbound network; use `docs/DEMO_CHECKLIST.md` step 6).",
          "- TLS 1.0/1.1 servers: modern OpenSSL refuses the handshake, which is reported as `tls_error` (see THREAT_MODEL limitations).",
          "- Multi-process rate limiting, Docker images (not run in the build environment)."]
(ROOT / "docs").mkdir(exist_ok=True)
(ROOT / "docs/TEST_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
fails = [r for r in rows if r[-1] != "PASS"] 
print(f"scenarios: {len(rows) - len(fails)}/{len(rows)} pass; suite: {result.testsRun} tests, "
      f"{len(result.failures)} failures, {len(result.errors)} errors")
sys.exit(1 if fails or not result.wasSuccessful() else 0)

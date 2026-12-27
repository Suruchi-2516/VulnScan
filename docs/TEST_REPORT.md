# Test report

Generated 2026-12-19 13:22 UTC by `python3 tools/acceptance_report.py`. Inputs, expected and actual results below come from a live run.

## Acceptance scenarios (ACCEPTANCE.md / CONTRACT.md)

| Scenario | Input | Expected | Actual | Evidence (tests) | Result |
|---|---|---|---|---|---|
| Header names case-insensitive | CSP / HSTS / XFO sent as lower, UPPER and MiXeD case | all three recognised -> pass | {'hdr.csp': 'pass', 'hdr.hsts': 'pass', 'hdr.xfo': 'pass'} | test_checks.HeaderTests.test_header_names_are_case_insensitive | PASS |
| Timeout reports unknown | fixture h3 (fetch_error: timeout) | every check unknown, no score, no grade | {'tls.https': 'unknown', 'hdr.csp': 'unknown', 'disclosure.banner': 'unknown'}; score=None, grade=N/A | test_checks.test_timeout_means_unknown_everywhere; test_fetcher.test_timeout_becomes_fetch_error | PASS |
| HTTP does not get a TLS pass | fixture h2 (http://demo.example.test, tls: null) | tls.https = fail; no TLS/HSTS check passes | {'tls.https': 'fail', 'hdr.hsts': 'fail', 'tls.expiry': 'unknown', 'tls.protocol': 'unknown'} | test_checks.TlsTests.test_http_never_gets_a_tls_pass | PASS |
| Loopback / link-local / private / non-HTTP rejected | 14 hostile URLs | every one rejected with a reason code | http://127.0.0.1 -> non_public_ip; http://169.254.169.254 -> non_public_ip; file:///etc/passwd -> scheme; http://10.0.0.1 -> non_public_ip; http://192.168.1.1 -> non_public_ip; http://[::1] -> non_public_ip; http://[fe80::1] -> non_public_ip; http://[::ffff:127.0.0.1] -> non_public_ip; http://2130706433 -> obfuscated_ip; http://0x7f000001 -> obfuscated_ip; http://localhost -> internal_name; ftp://example.com -> scheme; gopher://example.com -> scheme; javascript:alert(1) -> scheme | test_urlguard.UrlGuardTests (7 tests); test_api.test_dangerous_urls_are_rejected_without_leaking_details | PASS |
| DNS answers validated | domain resolving to loopback; domain resolving to one public + one private IP | both rejected (one bad address is enough) | DNS->127.0.0.1: non_public_ip; DNS->[public, 10.0.0.5]: non_public_ip | test_urlguard (dns_pointing_to_private, one_private_answer) | PASS |
| Every redirect hop validated | real local server answering 302 -> metadata IP / file:// | redirect refused before any request is made | redirect to http://169.254.169.254/latest/meta-data -> non_public_ip; redirect to file:///etc/passwd -> scheme | test_fetcher.RedirectTests | PASS |
| Connection pinned to the validated IP (anti DNS-rebinding) | host name that resolves nowhere, vetted IP 127.0.0.1 supplied by the guard | request reaches the vetted IP; no second DNS lookup | name 'pinned.example.test' does not resolve; connected to vetted IP; status 200; Host header 'pinned.example.test:34475' | test_fetcher.test_connects_to_the_pinned_ip_not_to_dns; test_api.test_worker_revalidates_dns... | PASS |
| Response bytes capped | server sending a 3 MB HTML page | body truncated at the cap | 3 MB body -> 1,000,000 bytes kept (cap 1,000,000) | test_fetcher.test_long_headers_truncated_and_body_capped | PASS |
| Redirects capped | server redirecting to itself forever | stopped after 5 redirects | too_many_redirects after 6 requests (cap 5 redirects) | test_fetcher.test_redirect_loop_is_capped | PASS |
| Time capped | server that stalls | timeout observation within the time cap | server stalls 2 s, read timeout 0.5 s -> fetch_error=timeout after 0.5s | test_fetcher.test_timeout_becomes_fetch_error | PASS |
| Contract: unknown is not pass | all-unknown report | no score; coverage 0 | unknown checks contribute 0 to score; coverage=0.0 | test_scoring.test_unknown_is_not_a_pass | PASS |
| Contract: versioned scoring, UTC times, observation time != processing time | analysis of a fixture a day after it was observed | scheme_version present; two distinct UTC timestamps | scheme_version=teaching-v1; observed_at=2026-06-01T00:00:00Z; processed_at=2026-06-02T08:30:00Z | test_engine_fixtures.test_observation_time_is_separate_from_processing_time | PASS |
| Contract: keep secrets out of logs/storage | URL with ?token=SECRET | query string removed before it is stored or shown | https://a.example.test/p | test_store.test_query_string_is_redacted_once_finished; test_fetcher (redirect chain redacted) | PASS |

## Full automated suite

- Tests run: **119**; failures: **0**; errors: **0**; skipped: **0**
- Covered areas: URL guard, fetcher (real local HTTP/TLS servers), checks, scoring, store/state machine, jobs, rate limiter, REST API (ownership, CSRF, limits, auth), PDF, Redis/RQ worker.

## Browser check (manual run of the real UI)

Driven with Playwright against `tools/demo_server.py`: scan -> progress -> report; PDF download; blocked address error; register -> history -> trend chart; scoring page; mobile (390 px, dark mode) with no horizontal scroll; no CSP violations in the console.

## Not covered

- Scanning real internet sites (needs outbound network; use `docs/DEMO_CHECKLIST.md` step 6).
- TLS 1.0/1.1 servers: modern OpenSSL refuses the handshake, which is reported as `tls_error` (see THREAT_MODEL limitations).
- Multi-process rate limiting, Docker images (not run in the build environment).

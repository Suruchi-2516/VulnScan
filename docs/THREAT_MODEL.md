# Threat model

## Assets and trust boundaries
**What we protect**
- The scanner's host and its internal network (a scanner that fetches arbitrary URLs is an SSRF machine by design).
- Third-party sites we are pointed at (we must not become a tool to attack or flood them).
- User credentials (password hashes, session cookies) and saved reports (a report lists a site's weaknesses, so it is sensitive).
- Availability of the service (queue, workers, database).

**Trust boundaries**
1. Browser -> Flask API: untrusted input (JSON bodies, ids, headers).
2. Worker -> the internet: **every byte a target sends back is hostile** (headers, HTML, certificates, redirects, timing).
3. Web process <-> workers: job ids travel through the executor (threads or Redis); the SQLite database is the single source of truth.
4. Operator configuration (secret key, Redis URL) is trusted and kept in environment variables, never in code or logs.

## Misuse and failure cases
- **SSRF:** direct private/loopback/link-local/metadata addresses; disguised IPs (decimal, hex, octal, IPv4-mapped IPv6, NAT64);
  internal host names; credentials in the URL; backslash parser tricks; non-HTTP schemes; unusual ports.
- **DNS rebinding:** a domain that answers "public" during validation and "127.0.0.1" at connection time (or between submit and run).
- **Redirect abuse:** a public site that redirects to an internal address, to `file://`, or in an endless loop.
- **Abuse of the scanner:** scanning sites the user does not own; hammering one victim through us; queue flooding.
- **Hostile responses:** huge bodies, slow-drip responses, compressed bombs, giant headers, banners containing `<script>` or PDF/markup injection.
- **Web attacks on our own app:** CSRF, XSS, brute-forcing logins, user enumeration (timing/messages), guessing scan ids, reading another user's reports, session fixation.
- **Failures:** worker crash mid-scan, Redis down, DB row deleted while running, duplicate job delivery, server restart with queued jobs.
- **Leaks:** internal IPs in error messages, stack traces to users, tokens in URL query strings, raw IPs in the database.

## Controls and evidence
| Threat | Control | Evidence (tests) |
|---|---|---|
| SSRF | `urlguard.validate_url`: scheme/port allow-list, no userinfo/backslash, IDNA, obfuscated-IP detection, internal-name block, **every resolved IP must be public** | `test_urlguard.*`, `test_api.test_dangerous_urls_*` |
| DNS rebinding | Fetcher connects to the **vetted IP** (Host header + TLS SNI keep the name); worker re-validates at run time | `test_fetcher.test_connects_to_the_pinned_ip_not_to_dns`, `test_api.test_worker_revalidates_dns...` |
| Redirects | Each hop re-validated (fresh DNS + pin), max 5 hops | `test_fetcher.RedirectTests` |
| Resource exhaustion | Time cap 20 s total, 5 s connect, 10 s read, body cap 1 MB, `Accept-Encoding: identity`, only 80/443, kept headers truncated | `test_fetcher.NetworkFailureTests`, `test_long_headers_truncated_and_body_capped` |
| Abusing us as a weapon | Token-bucket limits (scan, auth, poll), **per-host cooldown** (DB-backed), per-actor concurrency cap, global queue cap, consent checkbox required by the API | `test_api.LimitTests` |
| Hostile text (XSS / markup) | React renders text nodes only; JSON + `nosniff`; strict CSP (`script-src 'self'`); evidence stripped of control chars and length-capped; PDF text XML-escaped | `test_api.test_hostile_banner_is_returned_as_inert_data`, `test_pdf.test_markup_in_banners_is_shown_literally`, `test_checks` |
| CSRF | Required `X-Requested-With` header on every state-changing request, SameSite=Lax HttpOnly cookie, no CORS | `test_api.test_csrf_header_required...`, `test_password_is_hashed_and_cookie_flags` |
| Auth attacks | scrypt/pbkdf2 hashes, same message and equal work for unknown email vs wrong password, login rate limit (per IP and per email), 10-128 char passwords | `test_api.AuthTests` |
| Data isolation | Random 128-bit scan ids; owned scans return **404** to everyone else; history is per user; deletion of scan/account (cascade) | `test_api.OwnershipTests` |
| Crashes and duplicates | Compare-and-set state machine (a job runs at most once), stale `running` jobs failed at startup/hourly, queued jobs resumed after restart, generic user-facing errors | `test_store`, `test_jobs_and_ratelimit`, `test_rq`, `test_api.test_queued_jobs_resume_after_restart` |
| Leaks | Public messages never echo IPs or exceptions; query strings and fragments redacted once a scan finishes; actor identity stored only as a keyed hash; logs carry job ids, not URLs | `test_jobs...test_rejected_url_fails_with_safe_message`, `test_store.test_query_string_is_redacted...` |
| Our own site | CSP, nosniff, frame-ancestors none, no-store on API, HSTS when HTTPS is declared | `test_api.test_the_app_passes_its_own_scanner` |

## Data retention and deletion
- Finished scans are deleted automatically after `VULNSCAN_RETENTION_DAYS` (default 90) by an hourly job and at startup.
- A user can delete any single report, or delete the account (which cascades to every report, after password confirmation).
- The full submitted URL exists only while the scan is queued/running; once finished only `scheme://host/path` is kept.
- Stored per scan: redacted URL, host, timestamps, the report JSON (findings, evidence, score). Not stored: raw response bodies, cookies, other headers, raw IP addresses.
- Backups and logs of the hosting platform are outside the application's control.

## Residual limitations (be honest about these in the demo)
1. **Ownership is self-declared.** The consent checkbox is a legal/ethical gate, not proof. A production service should verify ownership (DNS TXT record or a file at a well-known path) before scanning.
2. Rate-limit buckets live in process memory; run **one** web process (threads) or move buckets to Redis. DB-backed limits (host cooldown, concurrency, queue size) already work across processes.
3. URL validation does a DNS lookup inside the request (it can block for as long as the resolver takes).
4. TLS handshakes with TLS < 1.2 are refused by modern OpenSSL and show up as `tls_error`, not as a "weak protocol" finding.
5. CSP and header checks are heuristics, not full policy evaluation. Banners are unverified hints; there is no vulnerability database, on purpose.
6. Account registration reveals whether an email exists (409). There is no email verification or password reset.
7. SQLite means a single host. The Docker Compose file shares the DB file between containers on one machine only.
8. The compose/Docker files were written but not executed in the build environment.

# Learning walkthrough

Read in this order. Each stop says what to notice. Run the tests as you go: `python3 -m unittest tests.test_urlguard -v`.

## 1. `scanner/scoring.py` (60 lines): the idea
Checks have weights; score = passed weight / assessed weight; **unknown is excluded and shown as coverage**.
*Notice:* why a missing check must never look like a pass. Try changing a weight and see which tests fail.

## 2. `scanner/checks.py`: one function per check
Each returns `{check_id, status, evidence, remediation}`. *Notice:* CSP is "present" but still **fails** if it allows `unsafe-inline`; HSTS over plain HTTP is ignored by browsers, so it fails; banners are hints, not proof.

## 3. `scanner/urlguard.py`: the security heart
Read the module docstring, then `validate_url` top to bottom. *Notice:* it resolves DNS itself and demands **every** IP be public; it returns the vetted IPs. Exercises:
- Add a new hostile URL to `tests/test_urlguard.py` (try `http://0.0.0.0`, `http://[::]`, `http://127.0.0.1.nip.io`). Does the guard stop it? Why or why not?
- Why does `next_hop` exist as a separate function?

## 4. `scanner/fetcher.py`: safe networking
*Notice:* `_PinnedHTTP.connect` connects to an IP the guard approved, while `Host:` and TLS SNI still use the name. That single trick defeats DNS rebinding. Also see: total deadline, body cap, `Accept-Encoding: identity`, retry only on transient errors, and the second "unverified" connection that lets us report a bad certificate *and* still read headers.

## 5. `app/store.py` + `app/jobs.py`: jobs and state
Look at `claim()`: one SQL statement decides which worker owns a job (`UPDATE ... WHERE status='queued'`, check `rowcount`). *Notice:* this is why running a job twice is harmless. `run_scan` shows the three outcomes: completed, failed (rejected URL, safe message), failed (crash, generic message).

## 6. `app/routes.py`: the API
Follow `create_scan`: CSRF header -> JSON -> consent -> rate limit -> URL guard -> cooldown -> concurrency -> queue -> 202. Then `visible_scan`: why does it return 404 instead of 403?

## 7. `frontend/src/pages/ScanView.jsx`: polling
The `useEffect` polls every 2 s, backs off on errors, honours `Retry-After`, and stops on unmount. `Gauge.jsx` draws the dial with one SVG arc and `pathLength="100"`.

## 8. Tests that teach
`tests/test_fetcher.py` starts real local servers (HTTP and TLS with a generated certificate) so the fetcher is tested against genuine sockets, not mocks.

## Glossary
- **SSRF**: making the server fetch something it shouldn't (cloud metadata, internal admin panels).
- **DNS rebinding**: a domain whose DNS answer changes between check and use.
- **CSP / HSTS / X-Frame-Options**: headers that tell the browser to restrict scripts / force HTTPS / refuse framing.
- **Passive scan**: only requests a normal visitor would make. No guessing, no attacks.
- **Coverage**: how much of the score's weight we could actually assess.
- **Compare-and-set**: "change this only if it is still in the state I expect", the basis of safe concurrency.
- **Token bucket**: a rate limiter that allows bursts but caps the sustained rate.
- **Capability link**: a URL whose secrecy is the access control (anonymous report links).

## Try to break it (and fix what you find)
1. Send a `POST /api/scan` without the `X-Requested-With` header. What happens, and why?
2. Register two users; can user B read user A's report if B knows the id?
3. Change `MAX_REDIRECTS` to 0 and run `tests.test_fetcher`. Which tests tell you?
4. Make `tls.expiry` fail 30 days before expiry instead of 14. Update the tests, then the docs.
5. Add a sixth header check (e.g. `X-Content-Type-Options: nosniff`): remediation text, weight (keep the total at 100!), tests, `HowPage` explanation.

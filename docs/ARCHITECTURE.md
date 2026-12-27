# Architecture

```
 Browser (React SPA, hash routes)
    |  JSON over HTTPS; session cookie; X-Requested-With header
    v
 Flask app (app/)  ---------------------------->  SQLite (users, scans)   <-- single source of truth
    |  POST /api/scan: validate -> create row (queued) -> executor.submit(id) -> 202
    |  GET  /api/scan/<id>/status  (browser polls every 2 s)
    v
 Executor: threads in-process (default)  OR  Redis queue + `rq worker` processes
    v
 run_scan(id): claim (queued->running) -> fetch_observation(url) -> analyze() -> complete/fail
    |                                       |
    |                                       +-- URL guard + pinned-IP fetcher (scanner/)
    +-- writes report + score to SQLite
```

## Layers
- **scanner/** is pure Python with no web framework: `urlguard` (what may be fetched), `fetcher` (safe HTTP/TLS, built on the standard library),
  `checks` (7 checks -> findings), `scoring` (weights, coverage, grade), `engine.analyze` (observation -> report). `analyze` never touches the network,
  so the same code scores bundled fixtures and live observations.
- **app/** is the product around it: `store` (SQLite + the job state machine), `jobs` (worker function + executors), `routes` (REST API),
  `ratelimit`, `pdf`, `config`, and `__init__.create_app` (wiring, security headers, static files).
- **frontend/** is a Vite + React app. `npm run build` writes into `app/static`, so production needs no Node.

## One scan, step by step
1. The browser POSTs `{url, authorized: true}`. The API checks the CSRF header and JSON type, takes a rate-limit token, then runs `validate_url`.
2. It checks the per-host cooldown and concurrency caps, inserts a `queued` row with a random 22-character id, and hands the id to the executor. Answer: **202**.
3. A worker calls `store.claim(id)` (an atomic `UPDATE ... WHERE status='queued'`); only one worker can win.
4. `fetch_observation` validates again (DNS may have changed), connects to the vetted IP, follows redirects (each hop validated), reads headers and a capped HTML body, and records TLS facts.
5. `analyze` runs the checks and computes score, grade and coverage. The report is stored and the row becomes `completed` (or `failed` with a safe message).
6. The browser, polling `/status`, sees `completed`, fetches the report, and draws the dial. The PDF is generated on demand from the stored report.

## State machine
`queued -> running -> completed | failed` and `queued -> failed`. Terminal states never change. Transitions are compare-and-set SQL, so duplicate deliveries,
double workers and races are harmless (tested).

## Decisions and trade-offs
| Decision | Why | Cost |
|---|---|---|
| Job state lives in SQLite, not Redis | One truth readable by web and workers; survives Redis loss | Redis only carries ids |
| Executor interface (threads / RQ / manual) | Zero-setup default, production-style queue when wanted, deterministic tests | Two code paths to keep tested |
| stdlib `http.client` + `ssl` instead of `requests` | We must pin the connection to a vetted IP and read TLS details | More code than `requests.get` |
| Teaching score with unknown excluded + coverage | "Could not check" must never look like "secure" | Score and coverage are two numbers |
| Hash routes in the SPA | No server fallback routes; ids stay out of server logs | URLs contain `#` |
| Capability links for anonymous scans | Easy to use without an account | Anyone with the link can read that report (the UI says so) |

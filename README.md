# VulnScan Lite

Passive web security scanner with a plain-language **health report**: enter a URL, get a 0-100 teaching score, a grade, evidence for every
check, copy-paste fixes, a PDF, and a score history. **Only scan websites you own.** The tool performs passive analysis only.

## Quick start (offline demo, no internet or Redis needed)
```bash
pip install -r requirements.txt            # flask, reportlab, gunicorn
python3 tools/demo_server.py               # -> http://127.0.0.1:5000  (sample data)
```
Try `secure.example.test` (A+), `mixed.example.test` (C), `demo.example.test` (F), `unknown.example.test` (no grade).

## Real scanning
```bash
export VULNSCAN_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
python3 -m flask --app wsgi run            # http://127.0.0.1:5000
```
For production: `gunicorn --workers 1 --threads 8 wsgi:app` behind an HTTPS reverse proxy, with `VULNSCAN_ENV=production`,
`VULNSCAN_COOKIE_SECURE=1`, `VULNSCAN_PROXY_HOPS=1` (see `.env.example`).

## Tests and report
```bash
python3 -m unittest discover -s tests -v   # 119 tests; stdlib only (Redis tests skip if redis-server/rq are missing)
python3 tools/acceptance_report.py         # regenerates docs/TEST_REPORT.md
```

## Frontend
The built site is already in `app/static`. To change it: `cd frontend && npm install && npm run build` (or `npm run dev` with the Flask API on :5000).

## Optional: run scans in Redis-backed workers (like Celery, using RQ)
```bash
pip install -r requirements-queue.txt
export VULNSCAN_REDIS_URL=redis://127.0.0.1:6379
rq worker vulnscan --url $VULNSCAN_REDIS_URL        # one or more worker processes
python3 -m flask --app wsgi run                      # the web app now only enqueues
```
Job state still lives in SQLite, so the web app and workers must see the same `VULNSCAN_DB` file (same machine). Docker: `docker compose up --build` (written, not run in the build environment).

## Configuration
| Variable | Default | Meaning |
|---|---|---|
| `VULNSCAN_SECRET_KEY` | random per start (dev only) | signs session cookies; **required** in production |
| `VULNSCAN_ENV` | development | `production` refuses to start without a secret |
| `VULNSCAN_DB` | `vulnscan.db` | SQLite file |
| `VULNSCAN_COOKIE_SECURE` | 0 | 1 when behind HTTPS (cookie `Secure` + HSTS header) |
| `VULNSCAN_REDIS_URL` | unset | enables the RQ executor |
| `VULNSCAN_PROXY_HOPS` | 0 | trusted reverse proxies (needed for correct client IPs) |
| `VULNSCAN_RETENTION_DAYS` | 90 | auto-delete finished scans after this long |
| `VULNSCAN_WORKERS` | 2 | in-process worker threads |

## API (all JSON; state-changing requests need header `X-Requested-With: vulnscan`)
`POST /api/scan` `{url, authorized:true}` -> 202 `{id,status}` | `GET /api/scan/<id>/status` | `GET /api/scan/<id>` (with report) |
`GET /api/scan/<id>/report.pdf` | `DELETE /api/scan/<id>` | `GET /api/history[?host=]` | `POST /api/auth/register|login|logout` |
`GET /api/auth/me` | `DELETE /api/auth/account` | `GET /api/scoring` | `GET /api/health`

## Layout
`scanner/` checks, scoring, URL guard, fetcher | `app/` API, store, jobs, PDF | `frontend/` React source | `tests/` | `tools/` demo server + report |
`docs/` ARCHITECTURE, THREAT_MODEL, SCORING, TEST_REPORT, DEMO_CHECKLIST, WALKTHROUGH, `pack/` (original course documents) | `fixtures/`

## Read next
`docs/WALKTHROUGH.md` (guided reading order and exercises), then `docs/THREAT_MODEL.md` (what is and isn't protected, including known limitations).

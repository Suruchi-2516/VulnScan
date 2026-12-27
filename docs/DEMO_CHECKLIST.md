# Demo evidence

Mark each box when you have shown it. "Evidence" says where the proof lives.

- [x] **Fixture import and provenance explained**: `fixtures/http_observations.json` and `url_cases.json` come from the course resource pack (originals in `fixtures/original/`); all data is fictional; I added `observed_at` so results are reproducible. Evidence: `docs/SCORING.md`, `tests/test_engine_fixtures.py`.
- [x] **Main project workflow demonstrated**: URL -> queued -> running -> report with dial, passed/failed/unknown lists, fixes, PDF, history trend. Run `python3 tools/demo_server.py` (offline) or scan a site you own.
- [x] **Empty, invalid, duplicate and error cases handled**
  - empty/invalid URL, `file://`, private IPs, disguised IPs -> friendly error, nothing queued (`test_api.InputValidationTests`)
  - timeout / refused / garbage response -> report with "couldn't check", no grade (`test_fetcher.NetworkFailureTests`)
  - same site scanned twice quickly -> 429 cooldown; duplicate job delivery -> runs once (`test_api.LimitTests`, `test_rq`)
  - duplicate email -> 409; wrong password -> generic 401 (`test_api.AuthTests`)
  - empty history -> invitation to scan (UI)
- [x] **Authorization and data isolation verified**: other users and anonymous visitors get 404 for owned scans, PDFs and deletes; history is per user; account deletion cascades (`test_api.OwnershipTests`, `AuthTests`).
- [x] **Test results and remaining scope recorded**: `docs/TEST_REPORT.md` (regenerate with `python3 tools/acceptance_report.py`); limitations in `docs/THREAT_MODEL.md`.
- [x] **Optional provider configuration documented without secrets**: Redis queue via `VULNSCAN_REDIS_URL`, see `.env.example` and README. No secrets are committed.

## Suggested 6-minute demo
1. Start `python3 tools/demo_server.py`. Point at the banner: "Only scan websites you own."
2. Scan `demo.example.test` -> watch the progress screen -> grade F, five fixes, copy a snippet, download the PDF.
3. Scan `unknown.example.test` -> "No grade": explain unknown vs fail and coverage.
4. Try `http://169.254.169.254` -> blocked. Explain SSRF in one sentence.
5. Register, scan `mixed.example.test` twice, open History -> trend chart.
6. Real scan (needs internet): `VULNSCAN_SECRET_KEY=... python3 -m flask --app wsgi run`, scan **your own** site. Then scan the app itself and show it scores 100 once served over HTTPS.

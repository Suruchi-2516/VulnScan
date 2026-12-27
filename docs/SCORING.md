# Scanning logic & scoring (scheme `teaching-v1`)

This is a **teaching score**, not an industry standard. It only reflects the checks listed here.

| check_id | weight | PASS when | FAIL when | UNKNOWN when |
|---|---|---|---|---|
| tls.https | 25 | https URL with verified cert chain | plain HTTP, or chain not verified | https but no TLS data |
| hdr.csp | 20 | CSP restricts scripts (no `unsafe-inline`, `unsafe-eval`, `*`, `data:`, `http:`) | missing, weak, or no script restriction | fetch failed |
| hdr.hsts | 15 | https + `max-age` >= 180 days | missing/short/invalid, or site is HTTP (browsers ignore HSTS over HTTP) | fetch failed |
| hdr.xfo | 10 | `DENY`/`SAMEORIGIN`, or CSP `frame-ancestors` | missing or unreliable value (e.g. `ALLOW-FROM`) | fetch failed |
| tls.expiry | 10 | >= 14 days left | expired (by date, or reported by TLS verification) or < 14 days left | no cert data / unreadable date |
| tls.protocol | 10 | TLS 1.2/1.3 with a cipher of 128 bits or more | older protocol, or a cipher under 128 bits | version not observed |
| disclosure.banner | 10 | no `Server`/`X-Powered-By`/generator meta, or banner without a version | banner includes a version number | fetch failed |

## Formula
`score = round(100 * passed_weight / assessed_weight)`, where *assessed* = checks that are PASS or FAIL.
`unknown` is **never** a pass and is excluded from the score; it lowers **coverage** instead:
`coverage = assessed_weight / 100`.
If coverage < 50%, grade is `N/A` (a score built on too little evidence would mislead).

Grades: A+ >= 95, A >= 90, B+ >= 85, B >= 80, C >= 70, D >= 60, else F.

## Why not the brief's "+10 / -10 per header"?
That gives -30..+30 for three headers (not 0-100) and has no way to say "couldn't check".

## Deliberate limits
* Banners are **unverified hints**. We never claim "outdated WordPress/Drupal": that needs a
  maintained vulnerability feed, and stale claims are worse than none.
* Header presence is checked with simple heuristics, not a full policy evaluation.
* Reports always carry `scheme_version` so old scores stay interpretable if weights change.

## Where each observation comes from
* **Live scan:** `scanner/fetcher.py` records status, the 5 headers we use, TLS details (verified?, protocol, cipher, expiry) and a capped HTML body (only to look for `<meta name="generator">`).
* **Bundled fixtures:** `fixtures/http_observations.json` (same shape). I added `observed_at` to each so demo results do not change with today's date; the originals are in `fixtures/original/`.
* A certificate that fails verification (self-signed, wrong host name, expired) is still inspected without trusting it, so the report shows the failure *and* the headers.

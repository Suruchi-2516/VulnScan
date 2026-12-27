"""Resource limits in ONE place.

A scanner fetches strangers' URLs, so every dimension an attacker could abuse
(time, size, redirects, ports) gets a hard cap. The live fetcher (a later step)
must import these instead of hard-coding numbers.
"""
MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 5
CONNECT_TIMEOUT_S = 5
READ_TIMEOUT_S = 10
MAX_RESPONSE_BYTES = 1_000_000  # stop reading the body after ~1 MB
ALLOWED_SCHEMES = ("http", "https")
ALLOWED_PORTS = (80, 443)
TOTAL_TIMEOUT_S = 20        # wall-clock cap for one whole scan (all redirects + retries)
MAX_FETCH_ATTEMPTS = 2      # one retry, only for transient network errors
RETRY_DELAY_S = 1.0
MAX_HEADER_VALUE_LEN = 500
USER_AGENT = "VulnScanLite/1.0 (passive security check; only scans sites its user owns)"

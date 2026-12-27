"""Live fetcher: URL in -> observation dict out (same shape as fixtures/http_observations.json).

Why not just `requests.get(url)`? Because of DNS rebinding:
    1. we resolve evil.com -> 93.184.216.34 (public)  -> guard says OK
    2. `requests` resolves evil.com AGAIN -> attacker now answers 127.0.0.1 -> request hits us
So we connect to the exact IP the guard approved, and only use the host name for the
Host header and TLS SNI/certificate checking. Everything is built on the standard library.

Hard caps (see limits.py): total wall-clock time, redirects, response bytes, ports.
"""
import http.client
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import limits
from .urlguard import UrlRejected, next_hop, redact_url, validate_url  # noqa: F401

REDIRECT_STATUSES = (301, 302, 303, 307, 308)
# We only keep the headers our checks use. Less data stored = less to leak.
KEPT_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-frame-options": "X-Frame-Options",
    "server": "Server",
    "x-powered-by": "X-Powered-By",
}
_TRANSIENT = ("timeout", "connection_failed")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


class FetchError(Exception):
    """The target could not be fetched. `.code` becomes the observation's fetch_error."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tls_info(sock):
    cipher = sock.cipher() or (None, None, None)
    expires = None
    try:
        cert = sock.getpeercert()  # empty dict when verification is off
    except ValueError:
        cert = None
    if cert and cert.get("notAfter"):
        expires = _iso(datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc))
    return {"protocol": sock.version(), "cipher": cipher[0], "cipher_bits": cipher[2], "expires_at": expires}


def _connect(ip, port, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    sock = socket.create_connection((ip, port), timeout=min(limits.CONNECT_TIMEOUT_S, left))
    sock.settimeout(min(limits.READ_TIMEOUT_S, max(0.1, deadline - time.monotonic())))
    return sock


class _PinnedHTTP(http.client.HTTPConnection):
    """HTTPConnection that connects to a fixed, pre-validated IP instead of resolving the host."""

    def __init__(self, host, port, ip, deadline):
        super().__init__(host, port, timeout=limits.READ_TIMEOUT_S)
        self._ip, self._deadline, self.tls_info = ip, deadline, None

    def connect(self):
        self.sock = _connect(self._ip, self.port, self._deadline)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, deadline, context):
        super().__init__(host, port, timeout=limits.READ_TIMEOUT_S, context=context)
        self._ip, self._deadline, self._ctx, self.tls_info = ip, deadline, context, None

    def connect(self):
        raw = _connect(self._ip, self.port, self._deadline)
        try:
            # server_hostname = SNI + the name the certificate must match
            self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        self.tls_info = _tls_info(self.sock)


def _unverified_context():
    # Only used AFTER verification failed, so we can still inspect headers and
    # report the problem. We never trust or follow anything from this connection
    # beyond reading it.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _read_capped(resp, deadline):
    chunks, total = [], 0
    while total < limits.MAX_RESPONSE_BYTES and time.monotonic() < deadline:
        try:
            chunk = resp.read(min(16384, limits.MAX_RESPONSE_BYTES - total))
        except http.client.IncompleteRead as exc:
            chunk = exc.partial
            if not chunk:
                break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _do_http(conn, target, deadline, verify_error):
    parts = urlsplit(target.url)
    path = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
    conn.request("GET", path, headers={
        "User-Agent": limits.USER_AGENT,
        "Accept": "text/html,*/*;q=0.5",
        "Accept-Encoding": "identity",  # no compression -> no decompression bombs
        "Connection": "close",
    })
    resp = conn.getresponse()
    headers = {}
    for key, canonical in KEPT_HEADERS.items():
        value = resp.getheader(key)
        if value is not None:
            headers[canonical] = _CTRL.sub(" ", value)[: limits.MAX_HEADER_VALUE_LEN]
    ctype = (resp.getheader("Content-Type") or "").lower()
    html = None
    if resp.status not in REDIRECT_STATUSES and ctype.startswith("text/html"):
        html = _read_capped(resp, deadline)  # only needed for <meta name="generator">
    tls = None
    if target.scheme == "https":
        tls = {"verified": verify_error is None, "verify_error": verify_error, **(conn.tls_info or {})}
    return {"status": resp.status, "headers": headers, "location": resp.getheader("Location"),
            "html": html, "tls": tls}


def _request_via_ip(target, ip, deadline, ssl_context):
    verify_error = None
    for attempt in (0, 1):
        if target.scheme == "https":
            ctx = (ssl_context or ssl.create_default_context()) if attempt == 0 else _unverified_context()
            conn = _PinnedHTTPS(target.host, target.port, ip, deadline, ctx)
        else:
            conn = _PinnedHTTP(target.host, target.port, ip, deadline)
        try:
            return _do_http(conn, target, deadline, verify_error)
        except ssl.SSLCertVerificationError as exc:  # NB: must come before SSLError/ValueError
            if attempt == 1:
                raise FetchError("tls_error") from exc
            verify_error = exc.verify_message or "certificate verification failed"
        except TimeoutError as exc:
            raise FetchError("timeout") from exc
        except ConnectionRefusedError as exc:
            raise FetchError("connection_refused") from exc
        except ssl.SSLError as exc:
            raise FetchError("tls_error") from exc
        except OSError as exc:
            raise FetchError("connection_failed") from exc
        except (http.client.HTTPException, ValueError) as exc:
            raise FetchError("invalid_response") from exc
        finally:
            conn.close()
    raise FetchError("tls_error")  # pragma: no cover


def _request_once(target, deadline, ssl_context):
    last = None
    for ip in target.ips[:3]:  # try a few of the vetted addresses, never more
        try:
            return _request_via_ip(target, ip, deadline, ssl_context)
        except FetchError as exc:
            if exc.code not in ("connection_refused", "connection_failed", "timeout"):
                raise
            last = exc
    raise last or FetchError("connection_failed")


def _request_with_retries(target, deadline, ssl_context):
    for attempt in range(limits.MAX_FETCH_ATTEMPTS):
        try:
            return _request_once(target, deadline, ssl_context)
        except FetchError as exc:
            more = attempt + 1 < limits.MAX_FETCH_ATTEMPTS
            if exc.code in _TRANSIENT and more and deadline - time.monotonic() > 5:
                time.sleep(limits.RETRY_DELAY_S)
                continue
            raise
    raise FetchError("connection_failed")  # pragma: no cover


def fetch_observation(url, *, validate=None, resolver=None, ssl_context=None):
    """Fetch `url` safely and return an observation. Raises UrlRejected if the URL (or any
    redirect hop) is not allowed. Network problems become `fetch_error` observations."""
    validate = validate or validate_url
    deadline = time.monotonic() + limits.TOTAL_TIMEOUT_S
    target = validate(url, resolver)
    requested, chain, hops = target.url, [], 0
    try:
        while True:
            chain.append(target.url)
            resp = _request_with_retries(target, deadline, ssl_context)
            location = resp["location"]
            if resp["status"] in REDIRECT_STATUSES and location:
                # every hop gets the full URL check, with a fresh DNS lookup + IP pin
                target = next_hop(target.url, location, hops, resolver, validate=validate)
                hops += 1
                continue
            break
    except FetchError as exc:
        return {"url": target.url, "requested_url": requested, "redirect_chain": chain,
                "fetch_error": exc.code, "observed_at": _iso(datetime.now(timezone.utc))}
    obs = {"url": target.url, "requested_url": requested, "redirect_chain": chain,
           "status": resp["status"], "headers": resp["headers"], "tls": resp["tls"],
           "observed_at": _iso(datetime.now(timezone.utc))}
    if resp["html"] is not None:
        obs["html"] = resp["html"]
    return obs

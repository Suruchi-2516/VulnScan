"""The individual security checks. Each takes (obs, ref_time) and returns ONE finding:
    {check_id, status: pass|fail|unknown, evidence, remediation}

Honesty rules baked in:
  * unknown is not pass: if we can't see it, we say so.
  * header PRESENCE isn't enough: we also sanity-check the value.
  * a version banner is an unverified hint, never proof of a vulnerable version.
"""
import re
from datetime import datetime, timezone
from html.parser import HTMLParser

from . import limits
from .remediation import REMEDIATION


_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def finding(check_id, status, evidence, remediation=None):
    # Evidence can contain text copied from a stranger's server (banners, headers).
    # Treat it as hostile: strip control characters and cap the length.
    evidence = _CONTROL_CHARS.sub(" ", str(evidence))
    return {
        "check_id": check_id,
        "status": status,
        "evidence": evidence[:300],
        # a "how to fix" only makes sense for failures
        "remediation": (remediation or REMEDIATION[check_id]) if status == "fail" else None,
    }


def parse_utc(text):
    """ISO-8601 -> aware UTC datetime, or None if it isn't one."""
    if not isinstance(text, str):
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else None


def _headers(obs):
    # HTTP header names are case-insensitive (RFC 9110), so normalise to lowercase.
    return {str(k).lower(): str(v) for k, v in (obs.get("headers") or {}).items()}


def _is_https(obs):
    return obs["url"].lower().startswith("https://")


def _csp_directives(value):
    out = {}
    for chunk in value.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


# ---------------------------------------------------------------- header checks
def check_csp(obs, ref):
    value = _headers(obs).get("content-security-policy")
    if value is None:
        return finding("hdr.csp", "fail", "Content-Security-Policy header is missing.")
    d = _csp_directives(value)
    script_src = d.get("script-src", d.get("default-src"))  # script-src falls back to default-src
    if script_src is None:
        return finding("hdr.csp", "fail", "CSP is present but does not restrict scripts (no default-src/script-src).")
    weak = [t for t in script_src if t in ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:")]
    if weak:
        return finding("hdr.csp", "fail", f"CSP is present but weak: script sources allow {', '.join(weak)}.")
    return finding("hdr.csp", "pass", f"CSP present and restricts scripts: {value}")


def check_hsts(obs, ref):
    value = _headers(obs).get("strict-transport-security")
    if not _is_https(obs):
        # Browsers ignore HSTS received over plain HTTP, so it can't count here.
        return finding("hdr.hsts", "fail", "Site is served over HTTP; HSTS is only honoured over HTTPS.")
    if value is None:
        return finding("hdr.hsts", "fail", "Strict-Transport-Security header is missing.")
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    if not m:
        return finding("hdr.hsts", "fail", f"HSTS has no valid max-age: {value}")
    if int(m.group(1)) < 15552000:  # 180 days
        return finding("hdr.hsts", "fail", f"HSTS max-age {m.group(1)}s is shorter than 180 days.")
    return finding("hdr.hsts", "pass", f"HSTS present with max-age {m.group(1)}s.")


def check_xfo(obs, ref):
    h = _headers(obs)
    xfo = h.get("x-frame-options", "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return finding("hdr.xfo", "pass", f"X-Frame-Options: {xfo}")
    csp = _csp_directives(h.get("content-security-policy", ""))
    if "frame-ancestors" in csp:  # the modern replacement for X-Frame-Options
        return finding("hdr.xfo", "pass", "CSP frame-ancestors restricts framing.")
    if xfo:
        return finding("hdr.xfo", "fail", f"X-Frame-Options value '{xfo}' does not reliably block framing.")
    return finding("hdr.xfo", "fail", "No X-Frame-Options header or CSP frame-ancestors.")


# ------------------------------------------------------------------- TLS checks
def check_https(obs, ref):
    tls = obs.get("tls")
    if not _is_https(obs):
        return finding("tls.https", "fail", "Served over plain HTTP; no TLS.")
    if not isinstance(tls, dict):
        return finding("tls.https", "unknown", "HTTPS URL but no TLS details were observed.")
    if tls.get("verified") is True:
        return finding("tls.https", "pass", "HTTPS with a verified certificate chain.")
    return finding("tls.https", "fail", "Certificate chain did not verify.")


def check_expiry(obs, ref):
    tls = obs.get("tls")
    if not isinstance(tls, dict):
        return finding("tls.expiry", "unknown", "No TLS certificate was observed.")
    exp = parse_utc(tls.get("expires_at"))
    if exp is None:
        if "expired" in str(tls.get("verify_error") or "").lower():
            return finding("tls.expiry", "fail", "Certificate has expired (reported by TLS verification).")
        return finding("tls.expiry", "unknown", "Certificate expiry date missing or unreadable.")
    days = int((exp - ref).total_seconds() // 86400)
    if days < 0:
        return finding("tls.expiry", "fail", f"Certificate expired {-days} day(s) before the reference time.")
    if days < 14:
        return finding("tls.expiry", "fail", f"Certificate expires in {days} day(s).")
    return finding("tls.expiry", "pass", f"Certificate valid for another {days} day(s).")


def check_protocol(obs, ref):
    tls = obs.get("tls")
    proto = tls.get("protocol") if isinstance(tls, dict) else None
    if not proto:
        return finding("tls.protocol", "unknown", "TLS protocol version was not observed.")
    if proto in ("TLSv1.2", "TLSv1.3"):
        bits = tls.get("cipher_bits")
        if isinstance(bits, int) and bits < 128:
            return finding("tls.protocol", "fail", f"{proto} negotiated, but cipher {tls.get('cipher')} is only {bits}-bit.")
        return finding("tls.protocol", "pass", f"Negotiated {proto} ({tls.get('cipher') or 'cipher not recorded'}).")
    return finding("tls.protocol", "fail", f"Negotiated outdated protocol {proto}.")


# ------------------------------------------------------------ banner disclosure
class _GeneratorParser(HTMLParser):
    """Finds <meta name="generator" content="WordPress 6.1"> using only the stdlib."""

    def __init__(self):
        super().__init__()
        self.generator = None

    def handle_starttag(self, tag, attrs):
        if tag == "meta" and self.generator is None:
            a = {k.lower(): (v or "") for k, v in attrs}
            if a.get("name", "").lower() == "generator" and a.get("content"):
                self.generator = a["content"][:200]


_VERSION_RE = re.compile(r"\d+\.\d+|/\d")


def check_banner(obs, ref):
    h = _headers(obs)
    banners = []
    if "server" in h:
        banners.append(f"Server: {h['server']}")
    if "x-powered-by" in h:
        banners.append(f"X-Powered-By: {h['x-powered-by']}")
    html = obs.get("html")
    if isinstance(html, str):
        parser = _GeneratorParser()
        try:
            parser.feed(html[: limits.MAX_RESPONSE_BYTES])
        except Exception:  # broken HTML must never crash a scan
            pass
        if parser.generator:
            banners.append(f"meta generator: {parser.generator}")
    if not banners:
        return finding("disclosure.banner", "pass", "No server/framework banners disclosed.")
    shown = "; ".join(banners)
    if any(_VERSION_RE.search(b) for b in banners):
        return finding(
            "disclosure.banner", "fail",
            f"Version disclosed ({shown}). This is an unverified hint; it does NOT prove the "
            "software is outdated or vulnerable.",
        )
    return finding("disclosure.banner", "pass", f"Banner without version number ({shown}).")


CHECK_FUNCS = {
    "tls.https": check_https,
    "hdr.csp": check_csp,
    "hdr.hsts": check_hsts,
    "hdr.xfo": check_xfo,
    "tls.expiry": check_expiry,
    "tls.protocol": check_protocol,
    "disclosure.banner": check_banner,
}


def run_checks(obs, ref):
    if obs.get("fetch_error"):
        why = f"Target could not be fetched ({obs['fetch_error']}); nothing was assessed."
        return [finding(cid, "unknown", why) for cid in CHECK_FUNCS]
    return [fn(obs, ref) for fn in CHECK_FUNCS.values()]

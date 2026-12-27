"""URL guard: the SSRF shield.

SSRF (Server-Side Request Forgery) = tricking OUR server into requesting
something it should never touch, e.g. http://169.254.169.254 (cloud metadata,
often holds credentials) or http://127.0.0.1:6379 (our own Redis).
A scanner is an SSRF machine by design, so this file is the most security
critical code in the project.

Rules, in plain words:
  1. Only http/https, only ports 80/443, no user:pass@ tricks.
  2. Resolve the hostname ourselves and require EVERY resulting IP to be public.
  3. Reject sneaky IP spellings (2130706433, 0x7f000001, 127.1 ...).
  4. Re-run all of the above on EVERY redirect hop.
  5. Return the IPs we validated. The fetcher must connect to THOSE IPs,
     otherwise DNS rebinding can swap the answer between check and use.
"""
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from . import limits


class UrlRejected(ValueError):
    """Raised when a URL must not be scanned. `.code` is a stable machine-readable reason."""

    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str
    port: int
    ips: tuple  # the vetted addresses: connect to these, never re-resolve


# "http:", "file:", "javascript:" ... but NOT "localhost:8080" (colon + digit = a port)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:(?!\d)")
# control characters, spaces, and backslash (backslash makes parsers disagree about the host)
_BAD_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")
# IPv6 ranges that can smuggle an IPv4 address inside them
_EMBEDDED_V4_NETS = tuple(
    ipaddress.ip_network(n) for n in ("64:ff9b::/96", "2002::/16", "2001::/32")
)


def is_public_ip(value):
    """True only for globally routable unicast addresses."""
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # ::ffff:127.0.0.1 is really 127.0.0.1
    if ip.version == 6 and any(ip in net for net in _EMBEDDED_V4_NETS):
        return False
    # is_global is False for loopback, private, link-local, CGNAT, reserved, unspecified
    return ip.is_global and not ip.is_multicast


def system_resolver(host, port):
    """Default DNS lookup. Tests inject a fake one so they never touch the network."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UrlRejected("unresolvable", f"could not resolve {host}") from exc
    return sorted({info[4][0].split("%")[0] for info in infos})


def _is_obfuscated_ip(host):
    # inet_aton accepts legacy forms (decimal, hex, octal, short). If the strict
    # parser already refused this string but inet_aton accepts it, it's a disguise.
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def validate_url(raw, resolver=None):
    """Return a ValidatedTarget or raise UrlRejected."""
    resolver = resolver or system_resolver
    if not isinstance(raw, str):
        raise UrlRejected("not_a_string", "URL must be text")
    raw = raw.strip()
    if not raw or len(raw) > limits.MAX_URL_LENGTH:
        raise UrlRejected("bad_length", "URL is empty or too long")
    if _BAD_CHARS.search(raw):
        raise UrlRejected("bad_chars", "URL contains spaces, control characters or backslashes")

    # Users type "myblog.com"; assume https. Anything that already has a scheme is kept
    # as-is so file:// and friends are rejected below instead of being "fixed".
    candidate = raw if _SCHEME_RE.match(raw) else "https://" + raw
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise UrlRejected("malformed", "URL could not be parsed") from exc

    scheme = parts.scheme.lower()
    if scheme not in limits.ALLOWED_SCHEMES:
        raise UrlRejected("scheme", f"scheme '{scheme}' is not allowed")
    if "@" in parts.netloc:
        raise UrlRejected("userinfo", "credentials in URLs are not allowed")
    port = port or (443 if scheme == "https" else 80)
    if port not in limits.ALLOWED_PORTS:
        raise UrlRejected("port", f"port {port} is not allowed")

    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise UrlRejected("no_host", "URL has no host")
    try:
        host = host.encode("idna").decode("ascii")  # normalise unicode domains
    except UnicodeError as exc:
        raise UrlRejected("bad_host", "host name is invalid") from exc
    if len(host) > 253:
        raise UrlRejected("bad_host", "host name is too long")

    try:
        ipaddress.ip_address(host)
        ips = [host]  # a literal IP: judged directly, no DNS involved
    except ValueError:
        if _is_obfuscated_ip(host):
            raise UrlRejected("obfuscated_ip", "disguised IP address")
        if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
            raise UrlRejected("internal_name", f"'{host}' is an internal name")
        if "." not in host:
            raise UrlRejected("internal_name", "single-label host names are not allowed")
        ips = list(resolver(host, port))
        if not ips:
            raise UrlRejected("unresolvable", f"no addresses for {host}")

    # EVERY address must be public. One private answer among ten is still a way in.
    for ip in ips:
        if not is_public_ip(ip):
            raise UrlRejected("non_public_ip", f"{host} resolves to non-public address {ip}")

    return ValidatedTarget(parts.geturl(), scheme, host, port, tuple(sorted(set(ips))))


def next_hop(current_url, location, hop_count, resolver=None, validate=None):
    """Validate one redirect step. Call this for EVERY Location header you follow."""
    if hop_count >= limits.MAX_REDIRECTS:
        raise UrlRejected("too_many_redirects", f"more than {limits.MAX_REDIRECTS} redirects")
    return (validate or validate_url)(urljoin(current_url, location), resolver)


# Messages that are safe to show users. UrlRejected's own text can contain resolved IPs,
# which could leak internal network layout (split-horizon DNS), so we never echo it.
PUBLIC_MESSAGES = {
    "not_a_string": "Enter a web address such as example.com.",
    "bad_length": "That address is empty or too long.",
    "bad_chars": "That address contains spaces or unsupported characters.",
    "malformed": "That doesn't look like a valid web address.",
    "scheme": "Only http:// and https:// addresses can be scanned.",
    "userinfo": "Addresses that contain a username or password can't be scanned.",
    "port": "Only the standard web ports (80 and 443) can be scanned.",
    "no_host": "That address has no host name.",
    "bad_host": "That host name isn't valid.",
    "obfuscated_ip": "IP addresses written in unusual formats can't be scanned.",
    "internal_name": "Internal host names can't be scanned.",
    "unresolvable": "That domain couldn't be found. Check the spelling.",
    "non_public_ip": "That address, or a redirect it follows, points to a private or internal network, so it can't be scanned.",
    "too_many_redirects": "The site redirected too many times.",
}


def public_message(exc):
    return PUBLIC_MESSAGES.get(getattr(exc, "code", None), "That address can't be scanned.")


def redact_url(url):
    """scheme://host/path only: drops query string and fragment (they can hold tokens)."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme}://{host}{port}{p.path}"[:300]
    except ValueError:
        return "[invalid url]"

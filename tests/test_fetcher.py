"""Fetcher tests run against REAL local servers (loopback), so we inject a validator that
allows 127.0.0.1 for those URLs only. Hostile URLs still go through the real guard."""
import contextlib
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import urlsplit

from scanner import analyze, fetcher, limits
from scanner.fetcher import FetchError, fetch_observation
from scanner.urlguard import UrlRejected, ValidatedTarget, validate_url


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.hits.append({"path": self.path, "host": self.headers.get("Host"),
                                 "accept_encoding": self.headers.get("Accept-Encoding")})
        route = self.server.routes.get(self.path.split("?")[0])
        if route is None:
            self.send_response(404); self.end_headers(); return
        try:
            route(self)
        except ConnectionError:
            pass  # client gave up (timeout tests)


def send(handler, status=200, headers=None, body=b""):
    handler.send_response_only(status)  # no automatic Server/Date headers
    for k, v in (headers or {}).items():
        handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(body)


@contextlib.contextmanager
def serve(routes, tls_cert=None):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.daemon_threads = True
    httpd.routes, httpd.hits = routes, []
    if tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_cert)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd
    finally:
        httpd.shutdown(); httpd.server_close()


def local_validator(allowed_hosts):
    """Allow the named hosts and pin them to 127.0.0.1; everything else gets the REAL guard."""
    def validate(url, resolver=None):
        p = urlsplit(url)
        if p.hostname in allowed_hosts:
            return ValidatedTarget(url, p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80), ("127.0.0.1",))
        return validate_url(url, resolver)
    return validate


HTML = b'<html><head><meta name="generator" content="WordPress 6.1.1"></head><body>hi</body></html>'


class FetchBasicsTests(unittest.TestCase):
    def test_fetch_filters_headers_and_reads_html(self):
        def ok(h):
            send(h, 200, {"Content-Type": "text/html", "Server": "nginx/1.18.0",
                          "Set-Cookie": "sid=secret", "X-Frame-Options": "DENY"}, HTML)
        with serve({"/": ok}) as s:
            url = f"http://127.0.0.1:{s.server_port}/"
            obs = fetch_observation(url, validate=local_validator({"127.0.0.1"}))
        self.assertEqual(obs["status"], 200)
        self.assertEqual(obs["headers"], {"Server": "nginx/1.18.0", "X-Frame-Options": "DENY"})  # cookie NOT kept
        self.assertIn("WordPress 6.1.1", obs["html"])
        self.assertIsNone(obs["tls"])
        self.assertEqual(s.hits[0]["accept_encoding"], "identity")
        report = analyze(obs)
        self.assertEqual(report["findings"][0]["status"], "fail")  # tls.https: plain HTTP
        self.assertIn("observed_at", obs)

    def test_connects_to_the_pinned_ip_not_to_dns(self):
        with serve({"/": lambda h: send(h, 200, {}, b"x")}) as s:
            url = f"http://pinned.example.test:{s.server_port}/"  # this name does not resolve anywhere
            obs = fetch_observation(url, validate=local_validator({"pinned.example.test"}))
        self.assertEqual(obs["status"], 200)
        self.assertTrue(s.hits[0]["host"].startswith("pinned.example.test"))  # Host header = name, socket = pinned IP

    def test_real_guard_blocks_loopback_end_to_end(self):
        with serve({"/": lambda h: send(h, 200)}) as s:
            with self.assertRaises(UrlRejected):
                fetch_observation(f"http://127.0.0.1:{s.server_port}/")
            self.assertEqual(s.hits, [])  # the request never left the building

    def test_long_headers_truncated_and_body_capped(self):
        big = b"<html>" + b"a" * (limits.MAX_RESPONSE_BYTES * 3)
        with serve({"/": lambda h: send(h, 200, {"Content-Type": "text/html", "Server": "A" * 2000}, big)}) as s:
            obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(len(obs["headers"]["Server"]), limits.MAX_HEADER_VALUE_LEN)
        self.assertLessEqual(len(obs["html"]), limits.MAX_RESPONSE_BYTES)

    def test_non_html_body_is_not_read(self):
        with serve({"/": lambda h: send(h, 200, {"Content-Type": "application/octet-stream"}, b"x" * 1000)}) as s:
            obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        self.assertNotIn("html", obs)


class RedirectTests(unittest.TestCase):
    def test_follows_redirects_and_records_chain(self):
        routes = {"/a": lambda h: send(h, 302, {"Location": "/b"}),
                  "/b": lambda h: send(h, 301, {"Location": "/c?token=secret"}),
                  "/c": lambda h: send(h, 200, {"Server": "x"})}
        with serve(routes) as s:
            obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/a", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(obs["status"], 200)
        self.assertEqual(len(obs["redirect_chain"]), 3)
        report = analyze(obs)
        self.assertTrue(report["final_url"].endswith("/c"))
        self.assertNotIn("token", str(report["redirect_chain"]))  # query strings are redacted

    def test_redirect_loop_is_capped(self):
        with serve({"/loop": lambda h: send(h, 302, {"Location": "/loop"})}) as s:
            with self.assertRaises(UrlRejected) as ctx:
                fetch_observation(f"http://127.0.0.1:{s.server_port}/loop", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(ctx.exception.code, "too_many_redirects")
        self.assertEqual(len(s.hits), limits.MAX_REDIRECTS + 1)

    def test_redirect_to_metadata_service_is_blocked(self):
        routes = {"/": lambda h: send(h, 302, {"Location": "http://169.254.169.254/latest/meta-data"})}
        with serve(routes) as s:
            with self.assertRaises(UrlRejected) as ctx:
                fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(ctx.exception.code, "non_public_ip")

    def test_redirect_to_file_scheme_is_blocked(self):
        with serve({"/": lambda h: send(h, 302, {"Location": "file:///etc/passwd"})}) as s:
            with self.assertRaises(UrlRejected) as ctx:
                fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(ctx.exception.code, "scheme")


class NetworkFailureTests(unittest.TestCase):
    def test_timeout_becomes_fetch_error(self):
        with serve({"/": lambda h: (time.sleep(2), send(h, 200))}) as s, \
                mock.patch.object(limits, "READ_TIMEOUT_S", 0.5), mock.patch.object(limits, "TOTAL_TIMEOUT_S", 3):
            obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(obs["fetch_error"], "timeout")
        self.assertIsNone(analyze(obs)["score"])  # timeout -> unknown, never a pass

    def test_connection_refused(self):
        sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
        obs = fetch_observation(f"http://127.0.0.1:{port}/", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(obs["fetch_error"], "connection_refused")

    def test_garbage_response(self):
        def garbage(h):
            h.wfile.write(b"NOT HTTP AT ALL\r\n\r\n")
        with serve({"/": garbage}) as s:
            obs = fetch_observation(f"http://127.0.0.1:{s.server_port}/", validate=local_validator({"127.0.0.1"}))
        self.assertEqual(obs["fetch_error"], "invalid_response")

    def test_retry_only_for_transient_errors(self):
        good = {"status": 200, "headers": {}, "location": None, "html": None, "tls": None}
        target = ValidatedTarget("http://a.test/", "http", "a.test", 80, ("127.0.0.1",))
        with mock.patch.object(limits, "RETRY_DELAY_S", 0), \
                mock.patch.object(fetcher, "_request_once", side_effect=[FetchError("timeout"), good]) as m:
            self.assertEqual(fetcher._request_with_retries(target, time.monotonic() + 60, None), good)
            self.assertEqual(m.call_count, 2)
        with mock.patch.object(limits, "RETRY_DELAY_S", 0), \
                mock.patch.object(fetcher, "_request_once", side_effect=[FetchError("tls_error"), good]) as m:
            with self.assertRaises(FetchError):
                fetcher._request_with_retries(target, time.monotonic() + 60, None)
            self.assertEqual(m.call_count, 1)  # not retried


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed to make a test certificate")
class TlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.cert, cls.key = f"{cls.dir}/c.pem", f"{cls.dir}/k.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key,
                        "-out", cls.cert, "-days", "30", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def routes(self):
        return {"/": lambda h: send(h, 200, {"Strict-Transport-Security": "max-age=31536000"})}

    def test_trusted_certificate(self):
        ctx = ssl.create_default_context(cafile=self.cert)
        with serve(self.routes(), (self.cert, self.key)) as s:
            obs = fetch_observation(f"https://localhost:{s.server_port}/", validate=local_validator({"localhost"}), ssl_context=ctx)
        tls = obs["tls"]
        self.assertTrue(tls["verified"])
        self.assertIn(tls["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertGreaterEqual(tls["cipher_bits"], 128)
        self.assertRegex(tls["expires_at"], r"^20\d\d-\d\d-\d\dT")
        statuses = {f["check_id"]: f["status"] for f in analyze(obs)["findings"]}
        self.assertEqual((statuses["tls.https"], statuses["tls.expiry"], statuses["tls.protocol"]), ("pass", "pass", "pass"))

    def test_untrusted_certificate_still_reports_headers(self):
        with serve(self.routes(), (self.cert, self.key)) as s:  # default context does not trust our cert
            obs = fetch_observation(f"https://localhost:{s.server_port}/", validate=local_validator({"localhost"}))
        self.assertFalse(obs["tls"]["verified"])
        self.assertIn("self", obs["tls"]["verify_error"].lower())
        self.assertEqual(obs["status"], 200)
        report = analyze(obs)
        by_id = {f["check_id"]: f for f in report["findings"]}
        self.assertEqual(by_id["tls.https"]["status"], "fail")
        self.assertEqual(by_id["hdr.hsts"]["status"], "pass")

    def test_hostname_mismatch(self):
        ctx = ssl.create_default_context(cafile=self.cert)
        with serve(self.routes(), (self.cert, self.key)) as s:
            obs = fetch_observation(f"https://wrong.example.test:{s.server_port}/",
                                    validate=local_validator({"wrong.example.test"}), ssl_context=ctx)
        self.assertFalse(obs["tls"]["verified"])
        self.assertIn("hostname", obs["tls"]["verify_error"].lower())


if __name__ == "__main__":
    unittest.main()

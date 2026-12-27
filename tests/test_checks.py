import unittest
from datetime import datetime, timezone

from scanner.checks import run_checks

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
GOOD_TLS = {"verified": True, "expires_at": "2027-01-01T00:00:00Z"}


def obs(url="https://site.example.test", headers=None, tls=GOOD_TLS, **extra):
    return {"url": url, "headers": headers or {}, "tls": tls, **extra}


def by_id(findings):
    return {f["check_id"]: f for f in findings}


def status(o, check_id):
    return by_id(run_checks(o, NOW))[check_id]["status"]


class HeaderTests(unittest.TestCase):
    def test_header_names_are_case_insensitive(self):
        o = obs(headers={"content-security-policy": "default-src 'self'",
                         "STRICT-TRANSPORT-SECURITY": "max-age=31536000",
                         "x-FRAME-options": "deny"})
        for cid in ("hdr.csp", "hdr.hsts", "hdr.xfo"):
            self.assertEqual(status(o, cid), "pass", cid)

    def test_weak_csp_fails_even_though_present(self):
        for pol in ("default-src *", "script-src 'self' 'unsafe-inline'", "img-src 'self'"):
            with self.subTest(pol=pol):
                self.assertEqual(status(obs(headers={"Content-Security-Policy": pol}), "hdr.csp"), "fail")

    def test_hsts_needs_https_and_long_max_age(self):
        self.assertEqual(status(obs("http://x.example.test", {"Strict-Transport-Security": "max-age=31536000"}, None), "hdr.hsts"), "fail")
        self.assertEqual(status(obs(headers={"Strict-Transport-Security": "max-age=60"}), "hdr.hsts"), "fail")
        self.assertEqual(status(obs(headers={"Strict-Transport-Security": "includeSubDomains"}), "hdr.hsts"), "fail")

    def test_clickjacking_alternatives(self):
        self.assertEqual(status(obs(headers={"Content-Security-Policy": "frame-ancestors 'none'"}), "hdr.xfo"), "pass")
        self.assertEqual(status(obs(headers={"X-Frame-Options": "ALLOW-FROM https://a.test"}), "hdr.xfo"), "fail")


class TlsTests(unittest.TestCase):
    def test_http_never_gets_a_tls_pass(self):
        o = obs("http://site.example.test", tls=None)
        s = {f["check_id"]: f["status"] for f in run_checks(o, NOW)}
        self.assertEqual(s["tls.https"], "fail")
        self.assertNotEqual(s["tls.expiry"], "pass")
        self.assertNotEqual(s["tls.protocol"], "pass")

    def test_http_url_with_tls_data_still_fails_https(self):
        self.assertEqual(status(obs("http://site.example.test"), "tls.https"), "fail")

    def test_unverified_certificate(self):
        self.assertEqual(status(obs(tls={"verified": False, "expires_at": "2027-01-01T00:00:00Z"}), "tls.https"), "fail")

    def test_expiry_boundaries(self):
        def at(date):
            return status(obs(tls={"verified": True, "expires_at": date}), "tls.expiry")
        self.assertEqual(at("2026-05-30T00:00:00Z"), "fail")  # expired
        self.assertEqual(at("2026-06-10T00:00:00Z"), "fail")  # 9 days left
        self.assertEqual(at("2026-07-01T00:00:00Z"), "pass")  # 30 days left
        self.assertEqual(at("not-a-date"), "unknown")

    def test_protocol(self):
        def p(v):
            return status(obs(tls={"verified": True, "protocol": v}), "tls.protocol")
        self.assertEqual((p("TLSv1.3"), p("TLSv1.0"), p(None)), ("pass", "fail", "unknown"))


class BannerAndErrorTests(unittest.TestCase):
    def test_version_banner_fails_and_says_it_is_only_a_hint(self):
        f = by_id(run_checks(obs(headers={"Server": "nginx/1.18.0"}), NOW))["disclosure.banner"]
        self.assertEqual(f["status"], "fail")
        self.assertIn("unverified", f["evidence"])

    def test_banner_without_version_passes(self):
        self.assertEqual(status(obs(headers={"Server": "nginx"}), "disclosure.banner"), "pass")

    def test_generator_meta_detected(self):
        html = '<html><head><meta name="Generator" content="WordPress 6.1.1" /></head></html>'
        self.assertEqual(status(obs(html=html), "disclosure.banner"), "fail")

    def test_broken_html_does_not_crash(self):
        self.assertEqual(status(obs(html="<<<meta name=generator content="), "disclosure.banner"), "pass")

    def test_timeout_means_unknown_everywhere(self):
        findings = run_checks({"url": "https://x.example.test", "fetch_error": "timeout"}, NOW)
        self.assertTrue(findings)
        self.assertTrue(all(f["status"] == "unknown" for f in findings))

    def test_remediation_only_on_failures(self):
        findings = run_checks(obs("http://x.example.test", tls=None), NOW)
        for f in findings:
            self.assertEqual(f["remediation"] is not None, f["status"] == "fail", f["check_id"])


if __name__ == "__main__":
    unittest.main()

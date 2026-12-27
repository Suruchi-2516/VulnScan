import unittest

from scanner import limits
from scanner.core import load_fixture
from scanner.urlguard import UrlRejected, is_public_ip, next_hop, validate_url

PUBLIC_IP = "93.184.216.34"


def resolver_for(mapping):
    def resolve(host, port):
        return mapping.get(host, [])
    return resolve


DNS = resolver_for({"demo.example.test": [PUBLIC_IP], "myblog.com": [PUBLIC_IP],
                    "evil.example.test": ["127.0.0.1"],
                    "mixed.example.test": [PUBLIC_IP, "10.0.0.5"]})


def rejected_code(url, resolver=DNS):
    with_ = None
    try:
        validate_url(url, resolver)
    except UrlRejected as exc:
        with_ = exc.code
    return with_


class UrlGuardTests(unittest.TestCase):
    def test_accepts_bare_domain_and_assumes_https(self):
        t = validate_url("myblog.com", DNS)
        self.assertEqual((t.scheme, t.host, t.port), ("https", "myblog.com", 443))
        self.assertEqual(t.ips, (PUBLIC_IP,))  # fetcher must connect to these

    def test_fixture_url_cases(self):
        for case in load_fixture("fixtures/url_cases.json"):
            with self.subTest(url=case["url"]):
                if case.get("expected") == "reject":
                    self.assertIsNotNone(rejected_code(case["url"]))
                else:
                    validate_url(case["url"], DNS)

    def test_bad_schemes(self):
        for u in ("file:///etc/passwd", "ftp://myblog.com", "gopher://myblog.com",
                  "javascript:alert(1)", "data:text/html,hi"):
            with self.subTest(u=u):
                self.assertEqual(rejected_code(u), "scheme")

    def test_private_loopback_linklocal_literals(self):
        for u in ("http://127.0.0.1", "http://10.0.0.1", "http://172.16.5.5", "http://192.168.1.1",
                  "http://169.254.169.254", "http://100.64.0.1", "http://0.0.0.0",
                  "http://[::1]", "http://[fe80::1]", "http://[fc00::1]",
                  "http://[::ffff:127.0.0.1]", "http://[64:ff9b::7f00:1]", "http://224.0.0.1"):
            with self.subTest(u=u):
                self.assertEqual(rejected_code(u), "non_public_ip")

    def test_obfuscated_ip_spellings(self):
        for u in ("http://2130706433", "http://0x7f000001", "http://0177.0.0.1", "http://127.1"):
            with self.subTest(u=u):
                self.assertEqual(rejected_code(u), "obfuscated_ip")

    def test_internal_names(self):
        for u in ("http://localhost", "http://app.localhost", "http://db.internal", "http://intranet"):
            with self.subTest(u=u):
                self.assertEqual(rejected_code(u), "internal_name")

    def test_dns_pointing_to_private_is_rejected(self):
        self.assertEqual(rejected_code("https://evil.example.test"), "non_public_ip")

    def test_one_private_answer_among_many_is_enough_to_reject(self):
        self.assertEqual(rejected_code("https://mixed.example.test"), "non_public_ip")

    def test_unresolvable(self):
        self.assertEqual(rejected_code("https://nope.example.test"), "unresolvable")

    def test_userinfo_and_backslash_tricks(self):
        self.assertEqual(rejected_code("http://user:pw@myblog.com"), "userinfo")
        self.assertEqual(rejected_code("http://myblog.com\\@127.0.0.1"), "bad_chars")

    def test_ports_and_size(self):
        self.assertEqual(rejected_code("https://myblog.com:22"), "port")
        self.assertEqual(rejected_code("https://myblog.com/" + "a" * limits.MAX_URL_LENGTH), "bad_length")
        self.assertEqual(rejected_code("https://my blog.com"), "bad_chars")
        self.assertEqual(rejected_code(""), "bad_length")
        self.assertEqual(rejected_code(None), "not_a_string")

    def test_is_public_ip(self):
        self.assertTrue(is_public_ip("8.8.8.8"))
        self.assertTrue(is_public_ip("2606:4700:4700::1111"))
        self.assertFalse(is_public_ip("192.0.2.1"))  # documentation range


class RedirectTests(unittest.TestCase):
    def test_relative_redirect_ok(self):
        t = next_hop("https://myblog.com/a", "/login", 0, DNS)
        self.assertEqual(t.url, "https://myblog.com/login")

    def test_every_hop_is_revalidated(self):
        for loc in ("http://169.254.169.254/latest", "file:///etc/passwd", "https://evil.example.test/"):
            with self.subTest(loc=loc), self.assertRaises(UrlRejected):
                next_hop("https://myblog.com/", loc, 0, DNS)

    def test_redirect_cap(self):
        with self.assertRaises(UrlRejected) as ctx:
            next_hop("https://myblog.com/", "/x", limits.MAX_REDIRECTS, DNS)
        self.assertEqual(ctx.exception.code, "too_many_redirects")


if __name__ == "__main__":
    unittest.main()

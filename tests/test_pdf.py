import io
import unittest

from app.pdf import build_pdf
from scanner import analyze
from tests.helpers import fake_fetch

try:
    from pypdf import PdfReader
except ImportError:  # pypdf is optional (used only to read the PDF back in this test)
    PdfReader = None


def text_of(pdf):
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)


class PdfTests(unittest.TestCase):
    def test_builds_for_every_fixture(self):
        for host in ("secure.example.test", "demo.example.test", "unknown.example.test"):
            with self.subTest(host=host):
                pdf = build_pdf(analyze(fake_fetch(f"https://{host}")))
                self.assertTrue(pdf.startswith(b"%PDF"))
                self.assertGreater(len(pdf), 2000)

    @unittest.skipUnless(PdfReader, "pypdf not installed")
    def test_content_is_honest(self):
        failing = text_of(build_pdf(analyze(fake_fetch("http://demo.example.test"))))
        self.assertIn("Security health report", failing)
        self.assertIn("Grade F", failing)
        self.assertIn("How to fix", failing)
        self.assertIn("server_tokens off", failing)
        no_grade = text_of(build_pdf(analyze(fake_fetch("https://unknown.example.test"))))
        self.assertIn("No grade was given", no_grade)
        self.assertIn("UNKNOWN", no_grade)
        self.assertNotIn("How to fix", no_grade)  # nothing failed, nothing to fix

    @unittest.skipUnless(PdfReader, "pypdf not installed")
    def test_markup_in_banners_is_shown_literally(self):
        obs = dict(fake_fetch("http://demo.example.test"))
        obs["headers"] = {"Server": "<b>BOLD</b><font color=red>x</font> &amp; \u4e2d\u6587/1.0"}
        text = text_of(build_pdf(analyze(obs)))
        self.assertIn("<b>BOLD</b>", text)  # escaped, so it appears as text instead of being interpreted


if __name__ == "__main__":
    unittest.main()

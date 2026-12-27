import unittest

from scanner.scoring import CHECKS, score_findings


def findings(default, **overrides):
    return [{"check_id": c, "status": overrides.get(c.replace(".", "_"), default),
             "evidence": "", "remediation": None} for c in CHECKS]


class ScoringTests(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(w for w, _ in CHECKS.values()), 100)

    def test_all_pass_and_all_fail_are_bounded(self):
        self.assertEqual(score_findings(findings("pass"))["score"], 100)
        self.assertEqual(score_findings(findings("fail"))["score"], 0)
        self.assertEqual(score_findings(findings("pass"))["grade"], "A+")
        self.assertEqual(score_findings(findings("fail"))["grade"], "F")

    def test_unknown_is_not_a_pass(self):
        r = score_findings(findings("unknown"))
        self.assertIsNone(r["score"])
        self.assertEqual(r["grade"], "N/A")
        self.assertEqual(r["coverage"]["ratio"], 0.0)

    def test_unknown_lowers_coverage_not_score(self):
        fs = findings("pass")
        fs[-1]["status"] = "unknown"  # disclosure.banner (10)
        r = score_findings(fs)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["coverage"]["ratio"], 0.9)

    def test_low_coverage_refuses_a_grade(self):
        fs = findings("unknown")
        fs[0]["status"] = "pass"  # only tls.https (25%) assessed
        r = score_findings(fs)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["grade"], "N/A")

    def test_bad_input_rejected(self):
        with self.assertRaises(ValueError):
            score_findings([{"check_id": "nope", "status": "pass"}])
        with self.assertRaises(ValueError):
            score_findings([{"check_id": "hdr.csp", "status": "maybe"}])


if __name__ == "__main__":
    unittest.main()

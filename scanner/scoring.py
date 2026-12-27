"""Scoring scheme "teaching-v1". Full explanation: docs/SCORING.md

Key ideas:
  * Each check has a weight; weights add up to 100.
  * score = 100 * (weight of PASSED checks) / (weight of ASSESSED checks)
    where assessed = pass or fail. UNKNOWN is never a pass and never a fail:
    it is left out of the score and shows up as lower COVERAGE instead.
  * If coverage is under 50% we refuse to give a grade (a "100" built from one
    lucky check would be misleading).
"""
SCHEME_VERSION = "teaching-v1"

# check_id: (weight, human title)
CHECKS = {
    "tls.https": (25, "Served over verified HTTPS"),
    "hdr.csp": (20, "Content-Security-Policy header"),
    "hdr.hsts": (15, "Strict-Transport-Security header"),
    "hdr.xfo": (10, "Clickjacking protection (X-Frame-Options / frame-ancestors)"),
    "tls.expiry": (10, "Certificate not expired or about to expire"),
    "tls.protocol": (10, "Modern TLS version (1.2+)"),
    "disclosure.banner": (10, "No software version banners disclosed"),
}
MIN_COVERAGE = 0.5
GRADE_BANDS = ((95, "A+"), (90, "A"), (85, "B+"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))
VALID_STATUSES = ("pass", "fail", "unknown")


def score_findings(findings):
    total_weight = sum(w for w, _ in CHECKS.values())
    assessed_weight = passed_weight = assessed_checks = 0
    for f in findings:
        if f["check_id"] not in CHECKS:
            raise ValueError(f"unknown check_id: {f['check_id']}")
        if f["status"] not in VALID_STATUSES:
            raise ValueError(f"invalid status: {f['status']}")
        weight = CHECKS[f["check_id"]][0]
        if f["status"] in ("pass", "fail"):
            assessed_weight += weight
            assessed_checks += 1
            if f["status"] == "pass":
                passed_weight += weight

    ratio = assessed_weight / total_weight
    score = round(100 * passed_weight / assessed_weight) if assessed_weight else None
    if score is None or ratio < MIN_COVERAGE:
        grade = "N/A"
    else:
        grade = next(g for floor, g in GRADE_BANDS if score >= floor)
    return {
        "score": score,  # always 0..100 or None
        "grade": grade,
        "coverage": {
            "ratio": round(ratio, 2),
            "assessed_weight": assessed_weight,
            "total_weight": total_weight,
            "assessed_checks": assessed_checks,
            "total_checks": len(CHECKS),
        },
    }

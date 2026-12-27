"""analyze(): one observation in, one report out. Pure function: no network, no disk."""
from datetime import datetime, timezone

from .checks import parse_utc, run_checks
from .scoring import CHECKS, SCHEME_VERSION, score_findings
from .urlguard import redact_url


def _validate(obs):
    if not isinstance(obs, dict):
        raise ValueError("observation must be an object")
    if not isinstance(obs.get("url"), str) or not obs["url"]:
        raise ValueError("observation needs a 'url' string")
    if "headers" in obs and not isinstance(obs["headers"], dict):
        raise ValueError("'headers' must be an object")
    if "observed_at" in obs and parse_utc(obs["observed_at"]) is None:
        raise ValueError("'observed_at' must be an ISO-8601 UTC timestamp")
    return obs


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def analyze(observation, now=None):
    obs = _validate(observation)
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("'now' must be timezone-aware (UTC)")

    observed_at = parse_utc(obs.get("observed_at"))
    # Judge certificate expiry as of when we LOOKED, not when we processed.
    findings = run_checks(obs, observed_at or now)
    result = score_findings(findings)
    counts = {s: sum(1 for f in findings if f["status"] == s) for s in ("pass", "fail", "unknown")}
    return {
        "scheme_version": SCHEME_VERSION,
        "observation_id": obs.get("id"),
        "target": redact_url(obs.get("requested_url") or obs["url"]),
        "final_url": redact_url(obs["url"]),
        "redirect_chain": [redact_url(u) for u in obs.get("redirect_chain", [])][:10],
        "observed_at": _iso(observed_at) if observed_at else None,  # when the data was captured
        "processed_at": _iso(now),                                  # when we analysed it
        "findings": findings,
        "titles": {cid: title for cid, (_, title) in CHECKS.items()},
        "summary": counts,
        **result,
    }

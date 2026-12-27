"""Try it:  python3 -m scanner fixtures/http_observations.json [--now 2026-06-01T00:00:00Z]"""
import sys
from datetime import datetime, timezone

from .core import load_fixture, process_record


def main(argv):
    if len(argv) not in (2, 4) or (len(argv) == 4 and argv[2] != "--now"):
        print("usage: python3 -m scanner <fixture.json> [--now ISO-8601]")
        return 2
    now = datetime.fromisoformat(argv[3].replace("Z", "+00:00")).astimezone(timezone.utc) if len(argv) == 4 else None
    for rec in load_fixture(argv[1]):
        r = process_record(rec, now)
        c = r["coverage"]
        score = "n/a" if r["score"] is None else f"{r['score']}/100"
        print(f"\n== {r['target']}  ({r['observation_id']})")
        print(f"   Score {score}   Grade {r['grade']}   "
              f"Coverage {int(c['ratio'] * 100)}% ({c['assessed_checks']}/{c['total_checks']} checks assessed)")
        for f in r["findings"]:
            print(f"   [{f['status'].upper():7}] {f['check_id']:18} {f['evidence']}")
            if f["remediation"]:
                print("             FIX: " + f["remediation"].replace("\n", "\n                  "))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

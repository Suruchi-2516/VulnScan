"""OFFLINE DEMO. Runs the real app, but 'scans' come from built-in sample data instead of the internet.

    python3 tools/demo_server.py          then open http://127.0.0.1:5000

Try these addresses:  secure.example.test (A+) | mixed.example.test (C) | demo.example.test (F) |
                      unknown.example.test (times out, no grade)
Not for production: real scanning uses `python3 -m flask --app wsgi run` (see README)."""
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app  # noqa: E402
from app.config import Config  # noqa: E402
from scanner import load_fixture  # noqa: E402

SAMPLES = {r["url"].split("//")[1]: r for r in load_fixture("fixtures/http_observations.json")}
SAMPLES["mixed.example.test"] = {
    "url": "https://mixed.example.test", "status": 200,
    "headers": {"Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "SAMEORIGIN", "Server": "nginx/1.18.0"},
    "tls": {"verified": True, "expires_at": "2027-09-01T00:00:00Z", "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256},
}


def fake_fetch(url):
    time.sleep(2.5)  # so the progress screen is visible
    host = url.split("//")[1].split("/")[0]
    return dict(SAMPLES[host])


def resolver(host, port):
    return ["93.184.216.34"] if host in SAMPLES else []


if __name__ == "__main__":
    cfg = Config(secret_key="demo-only-not-a-secret-demo-only", db_path=tempfile.mkdtemp() + "/demo.db",
                 host_cooldown_s=0, scan_burst=50, run_maintenance=False)
    app = create_app(cfg, fetch=fake_fetch, resolver=resolver)
    print("Demo running at http://127.0.0.1:5000  (offline sample data)")
    app.run(host="127.0.0.1", port=5000, threaded=True)

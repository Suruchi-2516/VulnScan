"""Shared test helpers."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_IP = "93.184.216.34"
OBS_TIME = "2026-06-01T00:00:00Z"


class FakeClock:
    def __init__(self, start=None):
        self.t = start or datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


def fixture_observations():
    """The three bundled observations keyed by host name."""
    data = json.loads((ROOT / "fixtures/http_observations.json").read_text())
    return {r["url"].split("//")[1]: r for r in data}


def fake_fetch(url):
    """Stands in for the network: returns a bundled observation by host."""
    host = url.split("//")[1].split("/")[0]
    return dict(fixture_observations()[host], observed_at=OBS_TIME)


def dns(mapping=None):
    table = {"secure.example.test": [PUBLIC_IP], "demo.example.test": [PUBLIC_IP],
             "unknown.example.test": [PUBLIC_IP], "other.example.test": [PUBLIC_IP]}
    table.update(mapping or {})
    return lambda host, port: table.get(host, [])

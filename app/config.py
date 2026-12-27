"""All settings in one place, read from environment variables (never hard-code secrets)."""
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

log = logging.getLogger("vulnscan")


@dataclass
class Config:
    secret_key: str
    db_path: str = "vulnscan.db"
    cookie_secure: bool = False        # set to 1 when served over HTTPS (also turns on HSTS)
    retention_days: int = 90           # scans older than this are deleted automatically
    workers: int = 2                   # in-process worker threads
    redis_url: Optional[str] = None    # if set, scans run in separate RQ workers via Redis
    proxy_hops: int = 0                # number of trusted reverse proxies in front of the app
    max_queue: int = 100               # queued+running scans allowed system-wide
    max_active_per_actor: int = 3      # queued+running scans per user/IP
    host_cooldown_s: int = 30          # min seconds between scans of the same host (anyone)
    scan_burst: int = 5                # token bucket: burst size ...
    scan_refill_per_s: float = 1 / 60  # ... and refill rate (1 scan per minute sustained)
    auth_burst: int = 8
    auth_refill_per_s: float = 1 / 30
    poll_burst: int = 120
    poll_refill_per_s: float = 4.0
    run_maintenance: bool = True       # hourly cleanup thread
    static_dir: str = str(Path(__file__).parent / "static")

    @classmethod
    def from_env(cls):
        env = os.environ
        production = env.get("VULNSCAN_ENV", "development") == "production"
        secret = env.get("VULNSCAN_SECRET_KEY")
        if not secret:
            if production:
                raise RuntimeError("VULNSCAN_SECRET_KEY must be set in production")
            secret = secrets.token_hex(32)
            log.warning("No VULNSCAN_SECRET_KEY set: using a random one (logins reset on restart).")
        return cls(
            secret_key=secret,
            db_path=env.get("VULNSCAN_DB", "vulnscan.db"),
            cookie_secure=env.get("VULNSCAN_COOKIE_SECURE", "0") == "1",
            retention_days=int(env.get("VULNSCAN_RETENTION_DAYS", "90")),
            workers=int(env.get("VULNSCAN_WORKERS", "2")),
            redis_url=env.get("VULNSCAN_REDIS_URL") or None,
            proxy_hops=int(env.get("VULNSCAN_PROXY_HOPS", "0")),
        )

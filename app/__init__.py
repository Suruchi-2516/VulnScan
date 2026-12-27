"""Application factory: wires config, database, executor, limiters, routes and security headers."""
import logging
import threading
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from scanner.fetcher import fetch_observation

from .config import Config
from .jobs import build_executor, run_scan, start_maintenance
from .ratelimit import TokenBucketLimiter
from .routes import bp
from .store import Store

STALE_AFTER_S = 90  # a 'running' scan older than this lost its worker (cap is 20s + slack)

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


def create_app(config=None, *, executor_factory=None, fetch=None, resolver=None, clock=None):
    cfg = config or Config.from_env()
    app = Flask(__name__, static_folder=None)
    app.config.update(
        SECRET_KEY=cfg.secret_key,
        SESSION_COOKIE_HTTPONLY=True,   # JavaScript can't read the session cookie
        SESSION_COOKIE_SAMESITE="Lax",  # not sent on cross-site POST/DELETE
        SESSION_COOKIE_SECURE=cfg.cookie_secure,
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        MAX_CONTENT_LENGTH=16 * 1024,   # API bodies are tiny; refuse anything bigger
    )
    if cfg.proxy_hops:  # only trust X-Forwarded-* when we KNOW how many proxies sit in front
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=cfg.proxy_hops, x_proto=cfg.proxy_hops, x_host=cfg.proxy_hops)

    store = Store(cfg.db_path, clock)
    store.init()
    fetch_fn = fetch or (lambda url: fetch_observation(url, resolver=resolver))
    runner = lambda job_id: run_scan(store, job_id, fetch=fetch_fn, logger=app.logger)  # noqa: E731
    executor = (executor_factory or (lambda r: build_executor(cfg, r)))(runner)
    limiters = {
        "scan": TokenBucketLimiter(cfg.scan_burst, cfg.scan_refill_per_s),
        "auth": TokenBucketLimiter(cfg.auth_burst, cfg.auth_refill_per_s),
        "poll": TokenBucketLimiter(cfg.poll_burst, cfg.poll_refill_per_s),
    }
    stop = threading.Event()
    app.extensions["vulnscan"] = SimpleNamespace(cfg=cfg, store=store, executor=executor, limiters=limiters,
                                                 resolver=resolver, stop=stop)
    app.register_blueprint(bp)

    # ---- startup housekeeping: recover from a crash, then resume waiting jobs
    store.recover_stale(STALE_AFTER_S)
    store.purge_older_than(cfg.retention_days)
    if getattr(executor, "resubmit_on_start", False):
        for job_id in store.queued_ids():
            executor.submit(job_id)
    if cfg.run_maintenance:
        start_maintenance(store, cfg, stop)

    # ---- security headers: the scanner's own site should score well on its own checks
    @app.after_request
    def add_headers(resp):
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if cfg.cookie_secure:  # we only know we're on HTTPS if the operator says so
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---- single-page frontend (built into app/static by `npm run build` in frontend/)
    static = Path(cfg.static_dir)

    @app.get("/")
    def index():
        if not (static / "index.html").exists():
            return ("Frontend not built yet. Run: cd frontend && npm install && npm run build", 503,
                    {"Content-Type": "text/plain; charset=utf-8"})
        return send_from_directory(static, "index.html", max_age=0)

    @app.get("/assets/<path:name>")
    def assets(name):  # send_from_directory refuses path traversal (../)
        return send_from_directory(static / "assets", name, max_age=31536000)

    # ---- JSON errors for the API
    def api_error(code, message, status):
        if request.path.startswith("/api/"):
            resp = jsonify(error={"code": code, "message": message})
            resp.status_code = status
            return resp
        return message, status

    @app.errorhandler(404)
    def _404(e):
        return api_error("not_found", "Not found.", 404)

    @app.errorhandler(405)
    def _405(e):
        return api_error("method_not_allowed", "Method not allowed.", 405)

    @app.errorhandler(413)
    def _413(e):
        return api_error("too_large", "Request is too large.", 413)

    @app.errorhandler(500)
    def _500(e):
        return api_error("internal_error", "Something went wrong.", 500)

    return app

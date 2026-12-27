"""HTTP API. Every endpoint is small on purpose: validate -> authorize -> act -> respond.

Security rules applied here (each has a test in tests/test_api.py):
  * State-changing requests must send `X-Requested-With: vulnscan` (CSRF defence: a
    cross-site page can't add that header without a CORS preflight, which we never allow).
  * Scan ids are random 128-bit tokens. A scan owned by a user is invisible (404, not 403)
    to everyone else, so ids can't be probed for existence.
  * Rate limits + per-host cooldown + concurrency caps stop the scanner being used as a weapon.
  * Error messages are generic; internals stay in server logs.
"""
import hashlib
import hmac
import io
import math
import re
import secrets

from flask import Blueprint, current_app, g, jsonify, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

from scanner.scoring import CHECKS, GRADE_BANDS, MIN_COVERAGE, SCHEME_VERSION
from scanner.urlguard import UrlRejected, public_message, redact_url, validate_url

from .pdf import build_pdf
from .store import COMPLETED, FAILED, EmailTaken

bp = Blueprint("api", __name__, url_prefix="/api")

SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
CSRF_HEADER = ("X-Requested-With", "vulnscan")
# Verifying a password for an unknown email still costs the same time (no user-enumeration timing leak)
_DUMMY_HASH = generate_password_hash(secrets.token_hex(8))


def ctx():
    return current_app.extensions["vulnscan"]


def error(code, message, status, retry_after=None):
    resp = jsonify(error={"code": code, "message": message})
    resp.status_code = status
    if retry_after is not None:
        resp.headers["Retry-After"] = str(max(1, math.ceil(retry_after)))
    return resp


def client_ip():
    return request.remote_addr or "unknown"


def current_user():
    if "user" not in g:
        g.user = None
        uid = session.get("uid")
        if uid is not None:
            g.user = ctx().store.get_user(uid)
            if g.user is None:
                session.clear()
    return g.user


def actor_key():
    user = current_user()
    return f"u:{user['id']}" if user else f"ip:{client_ip()}"


def actor_hash(key):
    # keyed hash: lets us count "scans per actor" without storing raw IP addresses
    return hmac.new(ctx().cfg.secret_key.encode(), key.encode(), hashlib.sha256).hexdigest()[:16]


def limited(name, key):
    allowed, retry = ctx().limiters[name].take(key)
    if allowed:
        return None
    return error("rate_limited", "Too many requests. Please slow down and try again shortly.", 429, retry)


def login_user(user_id):
    session.clear()  # fresh session on login
    session["uid"] = user_id
    session.permanent = True


@bp.before_request
def csrf_guard():
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER[0]) != CSRF_HEADER[1]:
        return error("csrf", "Missing required request header.", 403)


# ------------------------------------------------------------------ public info
@bp.get("/health")
def health():
    return jsonify(status="ok")


@bp.get("/scoring")
def scoring():
    return jsonify(
        scheme_version=SCHEME_VERSION, min_coverage=MIN_COVERAGE,
        checks=[{"id": cid, "title": title, "weight": w} for cid, (w, title) in CHECKS.items()],
        grades=[{"min_score": floor, "grade": g_} for floor, g_ in GRADE_BANDS],
    )


# --------------------------------------------------------------------- scans
def public_scan(scan, report=False):
    out = {
        "id": scan["id"], "status": scan["status"], "target": redact_url(scan["url"]),
        "created_at": scan["created_at"], "started_at": scan["started_at"], "finished_at": scan["finished_at"],
        "error": {"code": scan["error_code"], "message": scan["error_message"]} if scan["status"] == FAILED else None,
    }
    if scan["status"] == COMPLETED:
        out.update(score=scan["score"], grade=scan["grade"], coverage=scan["coverage"])
        if report:
            out["report"] = scan["report"]
    return out


def visible_scan(scan_id, with_report=False):
    """The scan if this caller may see it, else None (callers answer 404 either way)."""
    if not SCAN_ID_RE.match(scan_id):
        return None
    scan = ctx().store.get_scan(scan_id, with_report=with_report)
    if scan is None:
        return None
    if scan["user_id"] is not None:
        user = current_user()
        if user is None or user["id"] != scan["user_id"]:
            return None
    return scan


def not_found():
    return error("not_found", "Scan not found.", 404)


@bp.post("/scan")
def create_scan():
    c = ctx()
    if not request.is_json:
        return error("json_required", "Send the request as JSON.", 415)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error("bad_request", "Request body must be a JSON object.", 400)
    if body.get("authorized") is not True:
        return error("authorization_required", "Confirm that you own this site or have permission to scan it.", 400)

    key = actor_key()
    blocked = limited("scan", key)  # before DNS work, so abuse is cheap to reject
    if blocked:
        return blocked
    try:
        target = validate_url(body.get("url"), c.resolver)
    except UrlRejected as exc:
        return error(exc.code, public_message(exc), 400)

    wait = c.store.seconds_until_host_ok(target.host, c.cfg.host_cooldown_s)
    if wait > 0:
        return error("host_cooldown", "This site was scanned a moment ago. Try again shortly.", 429, wait)
    ah = actor_hash(key)
    if c.store.count_active(ah) >= c.cfg.max_active_per_actor:
        return error("too_many_active", "You already have scans in progress. Wait for them to finish.", 429, 10)
    if c.store.count_active() >= c.cfg.max_queue:
        return error("queue_full", "The scanner is busy. Please try again in a minute.", 503, 30)

    user = current_user()
    scan_id = c.store.create_scan(user["id"] if user else None, ah, target.url, target.host)
    try:
        c.executor.submit(scan_id)
    except Exception:
        current_app.logger.exception("could not enqueue scan %s", scan_id)
        c.store.fail(scan_id, "queue_unavailable", "The scan queue is unavailable. Please try again later.")
        return error("queue_unavailable", "The scan queue is unavailable. Please try again later.", 503)
    resp = jsonify(id=scan_id, status="queued")
    resp.status_code = 202
    resp.headers["Location"] = f"/api/scan/{scan_id}/status"
    return resp


@bp.get("/scan/<scan_id>/status")
def scan_status(scan_id):
    blocked = limited("poll", client_ip())
    if blocked:
        return blocked
    scan = visible_scan(scan_id)
    return jsonify(public_scan(scan)) if scan else not_found()


@bp.get("/scan/<scan_id>")
def scan_detail(scan_id):
    blocked = limited("poll", client_ip())
    if blocked:
        return blocked
    scan = visible_scan(scan_id, with_report=True)
    return jsonify(public_scan(scan, report=True)) if scan else not_found()


@bp.get("/scan/<scan_id>/report.pdf")
def scan_pdf(scan_id):
    scan = visible_scan(scan_id, with_report=True)
    if scan is None:
        return not_found()
    if scan["status"] != COMPLETED or not scan["report"]:
        return error("not_ready", "The report is only available once the scan has completed.", 409)
    return send_file(io.BytesIO(build_pdf(scan["report"])), mimetype="application/pdf", as_attachment=True,
                     download_name=f"vulnscan-report-{scan_id[:8]}.pdf")


@bp.delete("/scan/<scan_id>")
def delete_scan(scan_id):
    scan = visible_scan(scan_id)
    if scan is None:
        return not_found()
    ctx().store.delete_scan(scan_id)
    return "", 204


# ------------------------------------------------------------------- history
@bp.get("/history")
def history():
    user = current_user()
    if user is None:
        return error("auth_required", "Log in to see your scan history.", 401)
    host = request.args.get("host", "")[:253] or None
    store = ctx().store
    rows = store.history(user["id"], host)
    for r in rows:
        r["target"] = redact_url(r.pop("url"))
    return jsonify(scans=rows, hosts=store.history_hosts(user["id"]))


# ---------------------------------------------------------------------- auth
def read_credentials():
    if not request.is_json:
        return None, None, error("json_required", "Send the request as JSON.", 415)
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("email"), str) or not isinstance(body.get("password"), str):
        return None, None, error("bad_request", "Email and password are required.", 400)
    return body["email"].strip().lower(), body["password"], None


@bp.post("/auth/register")
def register():
    email, password, bad = read_credentials()
    if bad:
        return bad
    blocked = limited("auth", f"ip:{client_ip()}")
    if blocked:
        return blocked
    if len(email) > 254 or not EMAIL_RE.match(email):
        return error("invalid_email", "Enter a valid email address.", 400)
    if not 10 <= len(password) <= 128:
        return error("weak_password", "Use a password between 10 and 128 characters.", 400)
    try:
        uid = ctx().store.create_user(email, generate_password_hash(password))
    except EmailTaken:
        return error("email_taken", "An account with this email already exists.", 409)
    login_user(uid)
    resp = jsonify(user={"email": email})
    resp.status_code = 201
    return resp


@bp.post("/auth/login")
def login():
    email, password, bad = read_credentials()
    if bad:
        return bad
    blocked = limited("auth", f"ip:{client_ip()}") or limited("auth", f"email:{email}")
    if blocked:
        return blocked
    user = ctx().store.get_user_by_email(email) if len(password) <= 128 else None
    ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
    if not (user and ok):
        return error("invalid_credentials", "Email or password is incorrect.", 401)
    login_user(user["id"])
    return jsonify(user={"email": user["email"]})


@bp.post("/auth/logout")
def logout():
    session.clear()
    return "", 204


@bp.get("/auth/me")
def me():
    user = current_user()
    return jsonify(user={"email": user["email"]} if user else None)


@bp.delete("/auth/account")
def delete_account():
    user = current_user()
    if user is None:
        return error("auth_required", "Log in first.", 401)
    body = request.get_json(silent=True) if request.is_json else None
    password = body.get("password") if isinstance(body, dict) else None
    if not isinstance(password, str) or not check_password_hash(user["password_hash"], password):
        return error("invalid_credentials", "Password is incorrect.", 401)
    ctx().store.delete_user(user["id"])  # cascades to all of the user's scans
    session.clear()
    return "", 204

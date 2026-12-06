"""
CyberTrap HTTP honeypot (laboratory only): a fictional company web portal.

What an attacker sees
    "Corvane Logistics - Operations Portal": an employee sign-in page, a
    forgot-password page, an administration console and, after an
    accepted-looking demo login, a document management portal with three
    synthetic decoy files. Nothing on these pages mentions CyberTrap.

What is recorded (one JSON line per event, read by CyberTrap)
    http.session.connect, http.portal.visited, http.login.failed,
    http.login.accepted, http.admin.login_attempt, http.portal.page,
    http.probe.suspicious, http.request.unknown, http.robots.requested,
    http.password_reset.viewed, http.deception.changed,
    decoy.accessed, decoy.downloaded,
    honeytoken.triggered, http.token.invalid, http.token.missing

Safety
    * Submitted passwords are NEVER written to the log, never stored and never
      compared with real accounts. Only a SHA-256 of the submitted password is
      compared in memory with the configured demo hash, then discarded.
    * Submitted token values are never logged; only the token ID (HT-001).
    * Decoy files are fabricated demonstration data served from decoy_files/.
      No host path is ever built from user input.
    * The honeytoken counts as triggered only when the token is PRESENTED to
      the monitored endpoint, never when the file containing it is opened.

Environment
    HTTP_LOG_FILE                 event log (default /tmp/http_events.json)
    PORT                          listening port (default 8080)
    PORTAL_AUTH_MODE              demo (default): only the demo account is accepted
                                  deny: every login fails
    PORTAL_DEMO_USER              accepted-looking demo user (default j.harper@corvane.lab)
    PORTAL_DEMO_PASSWORD_SHA256   SHA-256 hex of the demo password
                                  (default = SHA-256 of "Harbor#2026")
    HONEYTOKEN_HT001              synthetic API key planted in database_backup.sql
"""

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
)

app = Flask(__name__)

app.secret_key = os.urandom(32)

app.config.update(
    SESSION_COOKIE_NAME="cvn_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=4096,
)

BASE = Path(__file__).resolve().parent
DECOY_DIR = BASE / "decoy_files"
LOG_FILE = Path(os.environ.get("HTTP_LOG_FILE", "/tmp/http_events.json"))
LOG_LOCK = threading.Lock()

ORG = {
    "name": "Corvane Logistics",
    "portal": "Operations Portal",
    "domain": "corvane.lab",
    "support": "it-operations@corvane.lab",
}

AUTH_MODE = os.environ.get("PORTAL_AUTH_MODE", "demo").strip().lower()
DEMO_USER = os.environ.get("PORTAL_DEMO_USER", "j.harper@corvane.lab").strip().lower()
DEMO_PASSWORD_SHA256 = os.environ.get(
    "PORTAL_DEMO_PASSWORD_SHA256",
    hashlib.sha256(b"Harbor#2026").hexdigest(),
).strip().lower()

# Synthetic honeytoken (fake API key). Planted in decoy_files/database_backup.sql.
HONEYTOKENS = {
    "HT-001": {
        "value": os.environ.get("HONEYTOKEN_HT001", "CYBERTRAP-FAKE-KEY-001"),
        "type": "API credential",
    },
}
TOKEN_ENDPOINT = "/api/v1/integrations/status"

# The three synthetic decoy documents (fabricated demonstration data).
DECOYS = {
    "database_backup.sql": {
        "decoy_id": "DEC-HTTP-001", "format": "SQL dump", "owner": "db-admin",
        "loaded": "2026-10-14 09:12", "mimetype": "application/sql",
        "description": "Nightly backup - operations database",
    },
    "customer_records.csv": {
        "decoy_id": "DEC-HTTP-002", "format": "CSV", "owner": "crm-export",
        "loaded": "2026-10-09 16:47", "mimetype": "text/csv",
        "description": "Customer master data export",
    },
    "confidential_report.pdf": {
        "decoy_id": "DEC-HTTP-003", "format": "PDF", "owner": "finance",
        "loaded": "2026-09-30 11:05", "mimetype": "application/pdf",
        "description": "Board report - restricted",
    },
}

# Paths commonly probed by scanners.
SUSPICIOUS_PATHS = (
    "/admin", "/administrator", "/wp-admin", "/wp-login.php", "/phpmyadmin",
    "/.env", "/.git", "/backup", "/config.php", "/server-status", "/shell",
    "/cgi-bin", "/api/v1/users", "/actuator", "/console",
)

MAX_PATH = 200
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def current_time():
    return datetime.now(timezone.utc).isoformat()


def clean_path():
    return request.path[:MAX_PATH]


def clean_text(value, limit=64):
    return CONTROL.sub("", str(value or "")).strip()[:limit]


def source_port():
    try:
        return int(request.environ.get("REMOTE_PORT"))
    except (TypeError, ValueError):
        return None


def initialize_session():
    if "session_id" not in session:
        session["session_id"] = "HTTP_" + uuid.uuid4().hex
        session["interactions"] = 0
        session["suspicion"] = 0
        session["deception_level"] = 1
        record_event("http.session.connect")


def record_event(event_type, **details):
    event = {
        "event_key": uuid.uuid4().hex,
        "session_id": session["session_id"],
        "source_ip": request.remote_addr,
        "service": "HTTP",
        "event_type": event_type,
        "user_agent": request.headers.get("User-Agent", "")[:512],
        "timestamp": current_time(),
        # src_port maps traffic from the LAN ingress gateway back to the real
        # client address (backend/collectors/ingress.py).
        "details": {"method": request.method, "path": clean_path(), "src_port": source_port(), **details},
    }
    with LOG_LOCK:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event) + "\n")


def level_for(interactions, suspicion):
    """Adaptive level: each suspicious action counts as three interactions."""
    effective = interactions + 3 * suspicion
    if effective >= 6:
        return 3
    if effective >= 3:
        return 2
    return 1


def update_deception(suspicious=False):
    session["interactions"] = session.get("interactions", 0) + 1
    if suspicious:
        session["suspicion"] = session.get("suspicion", 0) + 1
    old_level = session.get("deception_level", 1)
    new_level = max(old_level, level_for(session["interactions"], session.get("suspicion", 0)))
    session["deception_level"] = new_level
    if new_level != old_level:
        record_event(
            "http.deception.changed",
            previous_level=old_level, new_level=new_level,
            interactions=session["interactions"], suspicion=session.get("suspicion", 0),
            trigger="suspicious activity" if suspicious else "repeated browsing",
        )


def is_suspicious(path):
    lowered = path.lower()
    return ".." in lowered or any(lowered.startswith(prefix) for prefix in SUSPICIOUS_PATHS)


def demo_login_accepted(username, password):
    """Compare in memory only; the password is never stored or logged."""
    if AUTH_MODE != "demo" or not username or not password:
        return False
    supplied = hashlib.sha256(password.encode("utf-8", "replace")).hexdigest()
    return hmac.compare_digest(username.lower(), DEMO_USER) and hmac.compare_digest(supplied, DEMO_PASSWORD_SHA256)


def file_size(name):
    try:
        size = (DECOY_DIR / name).stat().st_size
    except OSError:
        return "-"
    return f"{size / 1024:.0f} kB" if size >= 1024 else f"{size} B"


def portal_login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        initialize_session()
        if not session.get("portal_user"):
            update_deception(suspicious=True)
            record_event("http.probe.suspicious", reason="portal page requested without signing in")
            return redirect("/")
        return view(*args, **kwargs)
    return wrapper


def render_portal(template, active, **context):
    return render_template(template, org=ORG, active=active, user=session.get("portal_user"), **context)


# ------------------------------------------------------------------ routes


@app.route("/healthz")
def healthz():
    # Unlogged readiness check for scripts.
    return {"status": "ok"}


@app.route("/", methods=["GET"])
def login_page():
    initialize_session()
    if session.get("portal_user"):
        return redirect("/portal/documents")
    update_deception()
    record_event("http.portal.visited")
    return render_template("login.html", org=ORG, error=None, username="")


@app.route("/login", methods=["POST"])
def login():
    initialize_session()
    username = clean_text(request.form.get("username"))
    password = request.form.get("password") or ""
    accepted = demo_login_accepted(username, password)
    supplied = bool(password)
    password = None  # drop the reference immediately; never logged or stored

    if accepted:
        update_deception()
        session["portal_user"] = username.lower()
        record_event("http.login.accepted", username=username, result="accepted", password_supplied=supplied)
        return redirect("/portal/documents")

    update_deception(suspicious=True)
    record_event("http.login.failed", username=username or None, result="failed", password_supplied=supplied)
    return render_template(
        "login.html", org=ORG, username=username,
        error="The email address or password is incorrect.",
    ), 401


@app.route("/forgot-password")
def forgot_password():
    initialize_session()
    record_event("http.password_reset.viewed")
    return render_template("forgot.html", org=ORG)


@app.route("/logout")
def logout():
    initialize_session()
    session.pop("portal_user", None)
    record_event("http.portal.page", page="logout")
    return redirect("/")


@app.route("/portal")
@app.route("/portal/")
@portal_login_required
def portal_home():
    return redirect("/portal/documents")


@app.route("/portal/documents")
@portal_login_required
def documents():
    update_deception()
    record_event("http.portal.page", page="documents")
    files = [
        {"name": name, "size": file_size(name), **meta}
        for name, meta in DECOYS.items()
    ]
    return render_portal("portal.html", "documents", files=files)


@app.route("/portal/documents/<filename>/view")
@portal_login_required
def view_document(filename):
    meta = DECOYS.get(filename)
    if not meta:
        update_deception(suspicious=True)
        record_event("http.probe.suspicious", reason="unknown document requested", filename=clean_text(filename, 100))
        abort(404)
    update_deception()
    record_event("decoy.accessed", decoy_id=meta["decoy_id"], filename=filename, protocol="HTTP", action="view")
    preview = None
    if not filename.endswith(".pdf"):
        with (DECOY_DIR / filename).open(encoding="utf-8") as handle:
            preview = "".join(handle.readline() for _ in range(18))
    return render_portal("document_view.html", "documents", file={"name": filename, "size": file_size(filename), **meta},
                         preview=preview)


@app.route("/portal/documents/<filename>/download")
@portal_login_required
def download_document(filename):
    meta = DECOYS.get(filename)
    if not meta:
        update_deception(suspicious=True)
        record_event("http.probe.suspicious", reason="unknown document requested", filename=clean_text(filename, 100))
        abort(404)
    update_deception()
    record_event("decoy.downloaded", decoy_id=meta["decoy_id"], filename=filename, protocol="HTTP", action="download")
    return send_from_directory(DECOY_DIR, filename, as_attachment=True, mimetype=meta["mimetype"])


@app.route("/portal/<module>")
@portal_login_required
def restricted_module(module):
    names = {"dashboard": "Dashboard", "shipments": "Shipments", "exceptions": "Exceptions",
             "reports": "Reports", "partners": "Partners", "settings": "Settings"}
    if module not in names:
        abort(404)
    record_event("http.portal.page", page=module)
    return render_portal("portal_page.html", module, title=names[module])


@app.route(TOKEN_ENDPOINT, methods=["GET", "POST"])
def integration_status():
    """Monitored endpoint: recognises the synthetic API key (honeytoken)."""
    initialize_session()
    supplied, method = None, None
    auth = request.headers.get("Authorization", "")
    if request.headers.get("X-API-Key"):
        supplied, method = request.headers.get("X-API-Key"), "X-API-Key header"
    elif auth.lower().startswith("bearer "):
        supplied, method = auth[7:], "Authorization header"
    elif request.values.get("api_key"):
        supplied, method = request.values.get("api_key"), "api_key parameter"

    if not supplied:
        record_event("http.token.missing", endpoint=TOKEN_ENDPOINT)
        return jsonify(error="missing_api_key", message="Provide an API key."), 401

    supplied = supplied.strip()[:256]
    for token_id, token in HONEYTOKENS.items():
        if hmac.compare_digest(supplied, token["value"]):
            update_deception(suspicious=True)
            # The token value is never logged, only its ID.
            record_event("honeytoken.triggered", token_id=token_id, token_type=token["type"],
                         endpoint=TOKEN_ENDPOINT, presented_via=method)
            return jsonify(status="active", integration="warehouse-sync", scopes=["shipments:read"],
                           account="svc-integration")
    update_deception(suspicious=True)
    record_event("http.token.invalid", endpoint=TOKEN_ENDPOINT, presented_via=method)
    return jsonify(error="invalid_api_key"), 401


@app.route("/robots.txt")
def robots():
    initialize_session()
    record_event("http.robots.requested")
    body = "User-agent: *\nDisallow: /admin\nDisallow: /portal/\nDisallow: /api/\n"
    return Response(body, mimetype="text/plain")


@app.route("/admin", methods=["GET"])
def admin():
    initialize_session()
    update_deception(suspicious=True)
    record_event("http.probe.suspicious", reason="administrative page requested")
    return render_template("admin.html", org=ORG, error=None)


@app.route("/admin/login", methods=["POST"])
def admin_login():
    initialize_session()
    update_deception(suspicious=True)
    username = clean_text(request.form.get("username"))
    # The password is deliberately never read into the log.
    record_event(
        "http.admin.login_attempt",
        username=username or None, result="failed",
        password_supplied=bool(request.form.get("password")),
    )
    return render_template("admin.html", org=ORG, error="Invalid credentials."), 401


@app.errorhandler(404)
def not_found(error):
    # Record every unknown request so scans and probes are captured.
    initialize_session()
    path = clean_path()
    if is_suspicious(path):
        update_deception(suspicious=True)
        record_event("http.probe.suspicious", reason="known scanner path")
    elif not path.startswith("/portal/documents/"):
        record_event("http.request.unknown")
    return render_template("error.html", org=ORG, code=404, message="The page you requested was not found."), 404


@app.errorhandler(405)
def method_not_allowed(error):
    initialize_session()
    record_event("http.request.unknown", note="method not allowed")
    return render_template("error.html", org=ORG, code=405, message="This request method is not allowed."), 405


@app.errorhandler(413)
def too_large(error):
    initialize_session()
    record_event("http.request.unknown", note="request body too large")
    return render_template("error.html", org=ORG, code=413, message="The request is too large."), 413


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8080")),
        debug=False,
        use_reloader=False,
        threaded=False,
    )

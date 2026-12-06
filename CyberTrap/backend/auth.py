"""
Administrator authentication and audit log for the CyberTrap dashboard.

* Accounts live in admin_users with salted password hashes (werkzeug
  scrypt/pbkdf2). There are NO default credentials: create the first account
  on the administrator machine with

      python3 -m backend.auth create-admin --username admin

* Login uses a Flask session cookie (HttpOnly, SameSite=Strict; Secure when
  CYBERTRAP_COOKIE_SECURE=1). The signing key comes from CYBERTRAP_SECRET_KEY
  or is generated once into database/.flask_secret (mode 600, never served).
* Every important administrator action is written to admin_audit_log
  (separate from honeypot attack events). Passwords and secrets are never
  written to the audit log.
* This is completely separate from the attacker-facing honeypot login.

CLI:
    python3 -m backend.auth create-admin --username NAME
    python3 -m backend.auth reset-password --username NAME
    python3 -m backend.auth list
"""

import argparse
import getpass
import json
import os
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from backend.database import DB_PATH, get_connection, table_exists

USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD = 10
SECRET_FILE = Path(os.environ.get("CYBERTRAP_SECRET_FILE", DB_PATH.parent / ".flask_secret"))
# Used to keep login timing similar for unknown users.
_DUMMY_HASH = generate_password_hash("cybertrap-timing-equaliser")


def now():
    return datetime.now(timezone.utc).isoformat()


def secret_key():
    value = os.environ.get("CYBERTRAP_SECRET_KEY")
    if value:
        return value
    try:
        return SECRET_FILE.read_text().strip()
    except OSError:
        pass
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_hex(32)
    fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(value)
    return value


def auth_required():
    """Authentication is on unless CYBERTRAP_AUTH_DISABLED=1 (automated tests only)."""
    return os.environ.get("CYBERTRAP_AUTH_DISABLED") != "1"


def _ensure(conn):
    if not table_exists(conn, "admin_users"):
        from backend.migrations import migrate

        migrate(verbose=False)


def admin_count(conn):
    return conn.execute("SELECT COUNT(*) FROM admin_users WHERE disabled = 0").fetchone()[0] \
        if table_exists(conn, "admin_users") else 0


def verify(conn, username, password):
    """Return the user row when the credentials are valid, else None."""
    if not isinstance(username, str) or not isinstance(password, str) or not table_exists(conn, "admin_users"):
        check_password_hash(_DUMMY_HASH, "x")
        return None
    row = conn.execute("SELECT * FROM admin_users WHERE username = ? AND disabled = 0", (username,)).fetchone()
    if row is None:
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    conn.execute("UPDATE admin_users SET last_login_at = ? WHERE id = ?", (now(), row["id"]))
    return row


def audit(conn, action, outcome="success", username=None, client_ip=None, details=None):
    """Append one administrator audit record. Never pass passwords or secrets in details."""
    if not table_exists(conn, "admin_audit_log"):
        return
    safe = {k: v for k, v in (details or {}).items() if "password" not in k.lower() and "secret" not in k.lower()}
    conn.execute(
        "INSERT INTO admin_audit_log (occurred_at, username, action, outcome, client_ip, details) VALUES (?, ?, ?, ?, ?, ?)",
        (now(), username, action[:64], outcome[:16], client_ip, json.dumps(safe, sort_keys=True, default=str)[:2000]),
    )


def audit_listing(conn, limit=100, offset=0):
    if not table_exists(conn, "admin_audit_log"):
        return {"items": [], "total": 0, "limit": limit, "offset": offset}
    total = conn.execute("SELECT COUNT(*) FROM admin_audit_log").fetchone()[0]
    items = []
    for row in conn.execute("SELECT * FROM admin_audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)):
        item = dict(row)
        try:
            item["details"] = json.loads(item["details"] or "{}")
        except ValueError:
            item["details"] = {}
        items.append(item)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def validate_password(password, username):
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if password.lower() == username.lower() or password.lower() in {"password123", "cybertrap123", "admin12345"}:
        return "Choose a less predictable password."
    return None


def set_password(conn, username, password, create):
    problem = validate_password(password, username)
    if problem:
        raise ValueError(problem)
    hashed = generate_password_hash(password)
    if create:
        conn.execute("INSERT INTO admin_users (username, password_hash, created_at) VALUES (?, ?, ?)",
                     (username, hashed, now()))
    else:
        changed = conn.execute("UPDATE admin_users SET password_hash = ? WHERE username = ?", (hashed, username)).rowcount
        if not changed:
            raise ValueError(f"No administrator named {username}.")


def _prompt_password(username):
    first = getpass.getpass(f"New password for {username}: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise ValueError("Passwords do not match.")
    return first


def main(argv=None):
    parser = argparse.ArgumentParser(description="CyberTrap administrator accounts")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("create-admin", "reset-password"):
        p = sub.add_parser(name)
        p.add_argument("--username", required=True)
    sub.add_parser("list")
    args = parser.parse_args(argv)

    conn = get_connection()
    try:
        _ensure(conn)
        if args.command == "list":
            for row in conn.execute("SELECT username, created_at, last_login_at, disabled FROM admin_users ORDER BY id"):
                print(f"{row['username']:20} created {row['created_at']}  last login {row['last_login_at'] or '-'}"
                      + ("  (disabled)" if row["disabled"] else ""))
            return 0
        if not USERNAME.match(args.username):
            print("[ERROR] Username: 3-32 letters, digits, '.', '_' or '-'.", file=sys.stderr)
            return 2
        create = args.command == "create-admin"
        if create and conn.execute("SELECT 1 FROM admin_users WHERE username = ?", (args.username,)).fetchone():
            print(f"[ERROR] {args.username} already exists. Use reset-password.", file=sys.stderr)
            return 2
        password = _prompt_password(args.username)
        with conn:
            set_password(conn, args.username, password, create)
            audit(conn, "admin.created" if create else "admin.password_reset", username=args.username,
                  client_ip="cli", details={"via": "command line"})
        print(f"[OK] Administrator {args.username} {'created' if create else 'password updated'}.")
        return 0
    except ValueError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())

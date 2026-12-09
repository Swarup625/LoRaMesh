"""SQLite-backed user authentication and role-based access control (RBAC).

Provides:
- SQLite user persistence with Werkzeug password hashing (never plaintext)
- Persistent Flask session secret helper
- Session login/logout helpers with session-fixation protection
- Server-side @login_required and @role_required decorators
"""

from contextlib import closing
from datetime import datetime, timezone
from functools import wraps
import html
import os
import secrets
import sqlite3

from flask import current_app, jsonify, redirect, request, session, url_for
from flask_wtf.csrf import generate_csrf
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
USERS_DB_PATH = os.path.join(BASE_DIR, "users.db")
SECRET_FILE_PATH = os.path.join(BASE_DIR, ".flask_secret")

VALID_ROLES = ("admin", "source", "receiver")
MANAGED_ROLES = ("source", "receiver")
ROLE_HOME = {
    "admin": "/admin",
    "source": "/source",
    "receiver": "/receiver",
}

# Hash of a random throw-away value, used only to equalise login timing.
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def get_or_create_secret_key(secret_path=SECRET_FILE_PATH):
    """Return LORA_SECRET_KEY env var or a persisted 256-bit random hex key."""
    env_key = os.environ.get("LORA_SECRET_KEY")
    if env_key:
        return env_key
    if os.path.exists(secret_path):
        with open(secret_path, "r", encoding="utf-8") as f:
            existing = f.read().strip()
        if existing:
            return existing
    new_key = secrets.token_hex(32)
    with open(secret_path, "w", encoding="utf-8") as f:
        f.write(new_key)
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return new_key


def _connect(db_path=USERS_DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=USERS_DB_PATH):
    """Create the users table if it does not already exist."""
    with closing(_connect(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'source', 'receiver')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


class DuplicateUserError(ValueError):
    """Raised when attempting to create or rename to an existing username."""


class AccountConstraintError(ValueError):
    """Raised when an operation violates self-protection or last-admin rules."""


def _validate_username(username):
    clean_user = (username or "").strip()
    if len(clean_user) < 3:
        raise ValueError("Username must be at least 3 characters.")
    if len(clean_user) > 64:
        raise ValueError("Username must be at most 64 characters.")
    if any(ch in clean_user for ch in ("\x00", "\r", "\n")):
        raise ValueError("Username contains invalid control characters.")
    return clean_user


def _validate_password(password, password_confirm=None):
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if password_confirm is not None and password != password_confirm:
        raise ValueError("Password confirmation does not match.")


def _public_user_dict(row):
    """Serialize a user row without ever exposing password_hash."""
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at": row["created_at"],
    }


def create_user(username, password, role, db_path=USERS_DB_PATH):
    """Create a new user with a Werkzeug-hashed password."""
    clean_user = _validate_username(username)
    _validate_password(password)
    if role not in VALID_ROLES:
        raise ValueError(f"Role must be one of {VALID_ROLES}.")

    init_db(db_path)
    pw_hash = generate_password_hash(password)
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with closing(_connect(db_path)) as conn:
            cur = conn.execute(
                """
                INSERT INTO users (username, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (clean_user, pw_hash, role, now_iso),
            )
            conn.commit()
            return {
                "id": cur.lastrowid,
                "username": clean_user,
                "role": role,
                "is_active": True,
                "created_at": now_iso,
            }
    except sqlite3.IntegrityError as exc:
        raise DuplicateUserError(f"Username '{clean_user}' already exists.") from exc


def create_managed_user(username, password, role, password_confirm=None, db_path=USERS_DB_PATH):
    """Create a Source or Receiver user from the Admin API (blocks Admin creation)."""
    if role not in MANAGED_ROLES:
        raise ValueError("Only 'source' and 'receiver' accounts can be created here.")
    _validate_password(password, password_confirm=password_confirm)
    return create_user(username, password, role, db_path=db_path)


def list_users(db_path=USERS_DB_PATH):
    """Return all user records ordered by ID, excluding password hashes."""
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT id, username, role, is_active, created_at FROM users ORDER BY id ASC"
        ).fetchall()
    return [_public_user_dict(r) for r in rows]


def get_user_record(user_id, db_path=USERS_DB_PATH):
    """Fetch a single user record (active or disabled) without password_hash."""
    if user_id is None:
        return None
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT id, username, role, is_active, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return _public_user_dict(row) if row else None


def update_managed_user(
    target_id,
    *,
    actor_id=None,
    username=None,
    role=None,
    is_active=None,
    password=None,
    password_confirm=None,
    db_path=USERS_DB_PATH,
):
    """Atomically update an existing user while enforcing self and last-admin protections."""
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT id, username, role, is_active, created_at FROM users WHERE id = ?",
                (target_id,),
            ).fetchone()
            if not row:
                raise LookupError("User not found.")

            new_username = row["username"]
            if username is not None:
                new_username = _validate_username(username)

            new_role = row["role"]
            if role is not None:
                if role not in VALID_ROLES:
                    raise ValueError(f"Invalid role '{role}'.")
                if role != row["role"]:
                    if actor_id is not None and target_id == actor_id:
                        raise AccountConstraintError("You cannot change your own role.")
                    if role == "admin":
                        raise AccountConstraintError("Cannot promote accounts to admin via user management.")
                    if row["role"] == "admin":
                        active_admins = conn.execute(
                            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
                        ).fetchone()[0]
                        if row["is_active"] and active_admins <= 1:
                            raise AccountConstraintError("Cannot demote the last active admin account.")
                    new_role = role

            new_active = bool(row["is_active"])
            if is_active is not None:
                if not isinstance(is_active, bool):
                    raise ValueError("is_active must be a boolean.")
                if not is_active and row["is_active"]:
                    if actor_id is not None and target_id == actor_id:
                        raise AccountConstraintError("You cannot disable your own admin account.")
                    if row["role"] == "admin":
                        active_admins = conn.execute(
                            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
                        ).fetchone()[0]
                        if active_admins <= 1:
                            raise AccountConstraintError("Cannot disable the last active admin account.")
                new_active = is_active

            new_pw_hash = None
            if password is not None:
                _validate_password(password, password_confirm=password_confirm)
                new_pw_hash = generate_password_hash(password)

            try:
                if new_pw_hash is not None:
                    conn.execute(
                        """
                        UPDATE users
                        SET username = ?, role = ?, is_active = ?, password_hash = ?
                        WHERE id = ?
                        """,
                        (new_username, new_role, 1 if new_active else 0, new_pw_hash, target_id),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE users
                        SET username = ?, role = ?, is_active = ?
                        WHERE id = ?
                        """,
                        (new_username, new_role, 1 if new_active else 0, target_id),
                    )
            except sqlite3.IntegrityError as exc:
                raise DuplicateUserError(f"Username '{new_username}' already exists.") from exc

            updated = conn.execute(
                "SELECT id, username, role, is_active, created_at FROM users WHERE id = ?",
                (target_id,),
            ).fetchone()
            conn.execute("COMMIT")
            return _public_user_dict(updated)
        except Exception:
            conn.execute("ROLLBACK")
            raise


def authenticate_user(username, password, db_path=USERS_DB_PATH):
    """Verify username and password against SQLite hash. Returns user dict or None."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return None
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role, is_active FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
    if not row:
        # Spend the same hashing time as a real check so response timing
        # does not reveal whether a username exists.
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    if not row["is_active"]:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
    }


def get_user_by_id(user_id, db_path=USERS_DB_PATH):
    """Fetch an active user by ID."""
    if user_id is None:
        return None
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT id, username, role, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if not row or not row["is_active"]:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
    }


def has_admin(db_path=USERS_DB_PATH):
    """Return True if at least one active admin user exists."""
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT 1 FROM users WHERE role = 'admin' AND is_active = 1 LIMIT 1"
        ).fetchone()
    return row is not None


def _active_db_path():
    return current_app.config.get("AUTH_DB_PATH", USERS_DB_PATH)


def login_user_session(user):
    """Establish an authenticated Flask session cleanly."""
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]


def login_demo_session(role):
    """Establish an isolated, ephemeral demo session (never backed by SQLite)."""
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid demo role '{role}'.")
    session.clear()
    session.permanent = True
    session["is_demo"] = True
    session["demo_role"] = role
    session["demo_sid"] = secrets.token_hex(8)
    return {
        "id": 0,
        "username": f"demo_{role}",
        "role": role,
        "is_demo": True,
        "demo_sid": session["demo_sid"],
    }


def logout_user_session():
    """Clear the current Flask session."""
    session.clear()


def is_demo_user(user=None):
    """Return True if the given (or current) user is an ephemeral demo session."""
    u = user if user is not None else current_user()
    return bool(u and u.get("is_demo", False))


def current_user():
    """Return the authenticated active user (SQLite or demo session), or None."""
    if session.get("is_demo"):
        role = session.get("demo_role")
        if role not in VALID_ROLES:
            session.clear()
            return None
        return {
            "id": 0,
            "username": f"demo_{role}",
            "role": role,
            "is_demo": True,
            "demo_sid": session.get("demo_sid", "default"),
        }

    uid = session.get("user_id")
    if uid is None:
        return None
    user = get_user_by_id(uid, db_path=_active_db_path())
    if user is None:
        session.clear()
        return None
    return user


def _is_api_request():
    return request.path.startswith("/api/") or (
        request.accept_mimetypes.best == "application/json"
        and not request.accept_mimetypes.accept_html
    )


def login_required(view):
    """Require an authenticated session for page or API views."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            if _is_api_request():
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles, allow_demo=False):
    """Require an authenticated user whose server-verified role is in allowed_roles.

    By default, ``allow_demo=False`` blocks demo sessions from real operational
    APIs with HTTP 403. Portal pages opt in via ``allow_demo=True``.
    """

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                if _is_api_request():
                    return jsonify({"error": "Authentication required"}), 401
                return redirect(url_for("login", next=request.path))
            if user.get("is_demo") and not allow_demo:
                if _is_api_request():
                    return jsonify({
                        "error": "Forbidden: demo sessions cannot access real operational endpoints",
                        "demo_mode": True,
                    }), 403
                return redirect(ROLE_HOME.get(user["role"], "/"))
            if user["role"] not in allowed_roles:
                if _is_api_request():
                    return jsonify({
                        "error": "Forbidden: insufficient permissions for this resource",
                        "required_roles": list(allowed_roles),
                        "current_role": user["role"],
                    }), 403
                home = ROLE_HOME.get(user["role"], "/login")
                return (
                    f"<!DOCTYPE html><html><head><title>403 Forbidden</title>"
                    f"<style>body{{font-family:system-ui,sans-serif;background:#0b111e;color:#e6edf7;"
                    f"display:grid;place-items:center;min-height:100vh;margin:0;}}"
                    f".box{{background:#121b2e;border:1px solid #253659;border-radius:12px;padding:24px;max-width:440px;}}"
                    f"a{{color:#38bdf8;}}</style></head><body><div class='box'>"
                    f"<h2>403 &mdash; Access Denied</h2>"
                    f"<p>Signed in as <strong>{html.escape(user['username'])}</strong> ({html.escape(user['role'])}). "
                    f"You do not have permission to access this page.</p>"
                    f"<p><a href='{home}'>Go to your portal</a> &bull; <form method='POST' action='/logout' style='display:inline'>"
                    f"<input type='hidden' name='csrf_token' value='{generate_csrf()}' />"
                    f"<button type='submit' style='background:none;border:none;color:#38bdf8;cursor:pointer;font:inherit;padding:0'>Log out</button></form></p>"
                    f"</div></body></html>",
                    403,
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


def demo_role_required(*allowed_roles):
    """Require an active demo session whose role is in allowed_roles."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                return jsonify({"error": "Authentication required"}), 401
            if not user.get("is_demo"):
                return jsonify({"error": "Forbidden: demo API is only available in demo sessions"}), 403
            if user["role"] not in allowed_roles:
                return jsonify({
                    "error": "Forbidden: insufficient permissions for this demo resource",
                    "required_roles": list(allowed_roles),
                    "current_role": user["role"],
                }), 403
            return view(*args, **kwargs)

        return wrapped

    return decorator

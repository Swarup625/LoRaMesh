"""SQLAlchemy-backed user authentication and role-based access control (RBAC).

Provides:
- SQLAlchemy user persistence (PostgreSQL primary, SQLite-compatible for tests)
- Werkzeug password hashing (never plaintext)
- Persistent Flask session secret helper
- Session login/logout helpers with session-fixation protection
- Concurrent-safe last-active-admin protection (PostgreSQL FOR UPDATE row locking)
- Server-side @login_required, @role_required, and @demo_role_required decorators
"""

from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
import html
import os
import secrets

from flask import current_app, has_app_context, jsonify, redirect, request, session, url_for
from flask_wtf.csrf import generate_csrf
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
from werkzeug.security import check_password_hash, generate_password_hash

from database.db import db, normalize_database_uri
from database.models import User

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


def _resolve_auth_target(db_path=None):
    """Determine whether to use Flask-SQLAlchemy's db.session or a standalone SQLAlchemy URI.

    Returns ``(use_flask_db, uri)``:
    - If a custom ``db_path`` (different from default ``USERS_DB_PATH``) is explicitly
      supplied (e.g. temporary SQLite DB in tests or an explicit SQLAlchemy URI),
      returns ``(False, uri)``.
    - If inside a Flask app context whose ``AUTH_DB_PATH`` was overridden by a test
      (different from ``USERS_DB_PATH``), returns ``(False, sqlite_uri)``.
    - If inside a Flask app context configured with PostgreSQL (or ``DATABASE_URL``),
      uses Flask-SQLAlchemy's pooled ``db.session`` (``(True, None)``).
    - Otherwise falls back to a SQLAlchemy URI for ``DATABASE_URL`` (if set) or the
      local SQLite ``users.db`` path.
    """
    explicit_custom = db_path is not None and db_path != USERS_DB_PATH
    if explicit_custom:
        raw = str(db_path).strip()
        if "://" in raw:
            return False, normalize_database_uri(raw)
        return False, f"sqlite:///{os.path.abspath(raw)}"

    if has_app_context():
        app_auth_path = current_app.config.get("AUTH_DB_PATH", USERS_DB_PATH)
        if app_auth_path != USERS_DB_PATH:
            raw = str(app_auth_path).strip()
            if "://" in raw:
                return False, normalize_database_uri(raw)
            return False, f"sqlite:///{os.path.abspath(raw)}"
        app_sa_uri = (current_app.config.get("SQLALCHEMY_DATABASE_URI") or "").strip()
        if "sqlalchemy" in current_app.extensions and app_sa_uri.startswith("postgresql"):
            return True, None

    env_url = os.environ.get("DATABASE_URL", "").strip()
    if env_url and not explicit_custom:
        return False, normalize_database_uri(env_url)

    target_file = os.path.abspath(db_path or USERS_DB_PATH)
    return False, f"sqlite:///{target_file}"


@contextmanager
def _auth_session(db_path=None, *, ensure_table=True):
    """Yield a SQLAlchemy Session bound to PostgreSQL or SQLite, with clean teardown."""
    use_flask_db, uri = _resolve_auth_target(db_path)
    if use_flask_db:
        # PostgreSQL schema is managed by Flask-Migrate/Alembic (no per-request DDL).
        yield db.session
        return

    engine_kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        # NullPool closes SQLite file handles immediately so Windows temp dirs clean up cleanly.
        engine_kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **engine_kwargs)
    try:
        if ensure_table and uri.startswith("sqlite"):
            User.__table__.create(bind=engine, checkfirst=True)
        with Session(engine) as sess:
            yield sess
    finally:
        engine.dispose()


def init_db(db_path=USERS_DB_PATH):
    """Create the users table if it does not already exist."""
    with _auth_session(db_path, ensure_table=True):
        pass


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


def _format_created_at(val):
    if isinstance(val, datetime):
        return val.isoformat()
    return val


def _public_user_dict(user_obj):
    """Serialize a User ORM instance or row without ever exposing password_hash."""
    if isinstance(user_obj, User):
        return {
            "id": user_obj.id,
            "username": user_obj.username,
            "role": user_obj.role,
            "is_active": bool(user_obj.is_active),
            "created_at": _format_created_at(user_obj.created_at),
        }
    return {
        "id": user_obj.id,
        "username": user_obj.username,
        "role": user_obj.role,
        "is_active": bool(user_obj.is_active),
        "created_at": _format_created_at(user_obj.created_at),
    }


def create_user(username, password, role, db_path=USERS_DB_PATH):
    """Create a new user with a Werkzeug-hashed password."""
    clean_user = _validate_username(username)
    _validate_password(password)
    if role not in VALID_ROLES:
        raise ValueError(f"Role must be one of {VALID_ROLES}.")

    pw_hash = generate_password_hash(password)
    now_dt = datetime.now(timezone.utc)
    with _auth_session(db_path) as sess:
        user = User(
            username=clean_user,
            password_hash=pw_hash,
            role=role,
            is_active=True,
            created_at=now_dt,
            updated_at=now_dt,
        )
        sess.add(user)
        try:
            sess.commit()
        except IntegrityError as exc:
            sess.rollback()
            raise DuplicateUserError(f"Username '{clean_user}' already exists.") from exc
        sess.refresh(user)
        return _public_user_dict(user)


def create_managed_user(username, password, role, password_confirm=None, db_path=USERS_DB_PATH):
    """Create a Source or Receiver user from the Admin API (blocks Admin creation)."""
    if role not in MANAGED_ROLES:
        raise ValueError("Only 'source' and 'receiver' accounts can be created here.")
    _validate_password(password, password_confirm=password_confirm)
    return create_user(username, password, role, db_path=db_path)


def list_users(db_path=USERS_DB_PATH):
    """Return all user records ordered by ID, excluding password hashes."""
    with _auth_session(db_path) as sess:
        rows = sess.execute(
            select(User.id, User.username, User.role, User.is_active, User.created_at)
            .order_by(User.id.asc())
        ).all()
    return [_public_user_dict(r) for r in rows]


def get_user_record(user_id, db_path=USERS_DB_PATH):
    """Fetch a single user record (active or disabled) without password_hash."""
    if user_id is None:
        return None
    with _auth_session(db_path) as sess:
        row = sess.execute(
            select(User.id, User.username, User.role, User.is_active, User.created_at)
            .where(User.id == user_id)
        ).first()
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
    """Atomically update an existing user while enforcing self and last-admin protections.

    Uses ``SELECT ... FOR UPDATE`` row locking on PostgreSQL (and atomic transactions on
    SQLite) so concurrent admin requests cannot disable or demote the last active admin.
    """
    with _auth_session(db_path) as sess:
        is_pg = sess.bind is not None and sess.bind.dialect.name == "postgresql"
        try:
            target_stmt = select(User).where(User.id == target_id)
            if is_pg:
                target_stmt = target_stmt.with_for_update()
            user = sess.execute(target_stmt).scalar_one_or_none()
            if user is None:
                raise LookupError("User not found.")

            def _locked_active_admin_count():
                admin_stmt = select(User.id).where(
                    User.role == "admin",
                    User.is_active.is_(True),
                )
                if is_pg:
                    admin_stmt = admin_stmt.with_for_update()
                return len(sess.execute(admin_stmt).all())

            new_username = user.username
            if username is not None:
                new_username = _validate_username(username)

            new_role = user.role
            if role is not None:
                if role not in VALID_ROLES:
                    raise ValueError(f"Invalid role '{role}'.")
                if role != user.role:
                    if actor_id is not None and target_id == actor_id:
                        raise AccountConstraintError("You cannot change your own role.")
                    if role == "admin":
                        raise AccountConstraintError("Cannot promote accounts to admin via user management.")
                    if user.role == "admin":
                        if user.is_active and _locked_active_admin_count() <= 1:
                            raise AccountConstraintError("Cannot demote the last active admin account.")
                    new_role = role

            new_active = bool(user.is_active)
            if is_active is not None:
                if not isinstance(is_active, bool):
                    raise ValueError("is_active must be a boolean.")
                if not is_active and user.is_active:
                    if actor_id is not None and target_id == actor_id:
                        raise AccountConstraintError("You cannot disable your own admin account.")
                    if user.role == "admin":
                        if _locked_active_admin_count() <= 1:
                            raise AccountConstraintError("Cannot disable the last active admin account.")
                new_active = is_active

            if password is not None:
                _validate_password(password, password_confirm=password_confirm)
                user.password_hash = generate_password_hash(password)

            user.username = new_username
            user.role = new_role
            user.is_active = new_active
            user.updated_at = datetime.now(timezone.utc)

            try:
                sess.commit()
            except IntegrityError as exc:
                sess.rollback()
                raise DuplicateUserError(f"Username '{new_username}' already exists.") from exc

            sess.refresh(user)
            return _public_user_dict(user)
        except Exception:
            sess.rollback()
            raise


def authenticate_user(username, password, db_path=USERS_DB_PATH):
    """Verify username and password against stored hash. Returns user dict or None."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return None
    with _auth_session(db_path) as sess:
        row = sess.execute(
            select(User.id, User.username, User.password_hash, User.role, User.is_active)
            .where(User.username == clean_user)
        ).first()
    if not row:
        # Spend the same hashing time as a real check so response timing
        # does not reveal whether a username exists.
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(row.password_hash, password):
        return None
    if not row.is_active:
        return None
    return {
        "id": row.id,
        "username": row.username,
        "role": row.role,
    }


def get_user_by_id(user_id, db_path=USERS_DB_PATH):
    """Fetch an active user by ID."""
    if user_id is None:
        return None
    with _auth_session(db_path) as sess:
        row = sess.execute(
            select(User.id, User.username, User.role, User.is_active)
            .where(User.id == user_id)
        ).first()
    if not row or not row.is_active:
        return None
    return {
        "id": row.id,
        "username": row.username,
        "role": row.role,
    }


def has_admin(db_path=USERS_DB_PATH):
    """Return True if at least one active admin user exists."""
    with _auth_session(db_path) as sess:
        row = sess.execute(
            select(User.id)
            .where(User.role == "admin", User.is_active.is_(True))
            .limit(1)
        ).first()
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
    """Establish an isolated, ephemeral demo session (never backed by the database)."""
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
    """Return the authenticated active user (database or demo session), or None."""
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

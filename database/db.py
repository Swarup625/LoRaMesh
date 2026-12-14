"""Flask-SQLAlchemy and Flask-Migrate initialization with PostgreSQL pooling and safe error handling."""

import os
from flask import jsonify, request
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import InterfaceError, OperationalError

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SQLITE_ORM_PATH = os.path.join(BASE_DIR, "loramesh_orm.db")

db = SQLAlchemy()
migrate = Migrate()


def normalize_database_uri(uri):
    """Normalize PostgreSQL URLs to use psycopg v3 while leaving SQLite URIs unchanged."""
    clean = (uri or "").strip()
    if clean.startswith("postgres://"):
        return "postgresql+psycopg://" + clean[len("postgres://"):]
    if clean.startswith("postgresql://"):
        return "postgresql+psycopg://" + clean[len("postgresql://"):]
    return clean


def resolve_database_uri(app_config=None):
    """Resolve SQLALCHEMY_DATABASE_URI from environment or safe local fallback.

    Never hardcodes database credentials. When DATABASE_URL is unset, falls back
    to an isolated local SQLite file (never touching legacy users.db) or in-memory
    SQLite when TESTING is enabled.
    """
    env_url = os.environ.get("DATABASE_URL", "").strip()
    if env_url:
        return normalize_database_uri(env_url)
    if app_config and app_config.get("TESTING"):
        return "sqlite:///:memory:"
    return f"sqlite:///{DEFAULT_SQLITE_ORM_PATH}"


def build_engine_options(database_uri):
    """Return dialect-appropriate SQLAlchemy engine options with pool_pre_ping enabled."""
    uri = (database_uri or "").strip().lower()
    if uri.startswith("postgresql"):
        return {
            "pool_pre_ping": True,
            "pool_recycle": 300,
            "pool_size": 5,
            "max_overflow": 10,
            "connect_args": {"connect_timeout": 5},
        }
    return {
        "pool_pre_ping": True,
    }


def _handle_database_unavailable(_exc):
    """Return a clean HTTP 503 response without ever exposing connection strings or credentials."""
    try:
        db.session.rollback()
    except Exception:
        pass
    msg = "Database temporarily unavailable. Please check the database service and try again."
    if request.path.startswith("/api/") or request.is_json:
        return jsonify({"error": msg}), 503
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Service Unavailable</title></head>"
        "<body style='font-family:system-ui,sans-serif;background:#0b111e;color:#e6edf7;padding:40px;'>"
        "<h2>503 — Service Temporarily Unavailable</h2>"
        f"<p>{msg}</p></body></html>",
        503,
        {"Content-Type": "text/html; charset=utf-8"},
    )


def init_database(app, database_uri=None):
    """Attach Flask-SQLAlchemy, Flask-Migrate, pooling options, and 503 error handlers to app."""
    uri = (
        normalize_database_uri(database_uri)
        if database_uri
        else normalize_database_uri(app.config.get("SQLALCHEMY_DATABASE_URI"))
        or resolve_database_uri(app.config)
    )
    app.config["SQLALCHEMY_DATABASE_URI"] = uri
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = build_engine_options(uri)

    # Import models so Alembic / SQLAlchemy metadata sees all tables
    from . import models  # noqa: F401

    db.init_app(app)
    migrate.init_app(app, db)

    app.register_error_handler(OperationalError, _handle_database_unavailable)
    app.register_error_handler(InterfaceError, _handle_database_unavailable)
    return db

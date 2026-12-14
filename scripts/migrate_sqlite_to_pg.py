#!/usr/bin/env python3
"""Idempotent SQLite (users.db) to PostgreSQL user migration tool.

Reads users from the legacy SQLite database in read-only mode (leaving users.db
untouched as a backup), inserts missing users into the target SQLAlchemy/PostgreSQL
database while preserving exact user IDs, usernames, Werkzeug password hashes,
roles, active status, and creation timestamps, synchronizes the PostgreSQL ID
sequence, and verifies row counts, IDs, usernames, and password hashes.

Usage:
    set DATABASE_URL=postgresql+psycopg://<user>:<password>@127.0.0.1:5432/loramesh
    python scripts/migrate_sqlite_to_pg.py [--sqlite-path users.db] [--database-url ...]
"""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
import re
import sqlite3
import sys

from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from database.config_store import KEY_ACTIVE_DRIVER, KEY_RADIO_PROFILE  # noqa: E402
from database.db import normalize_database_uri  # noqa: E402
from database.models import Node, SystemSetting, User  # noqa: E402

DEFAULT_SQLITE_PATH = os.path.join(BASE_DIR, "users.db")
DEFAULT_NODES_JSON = os.path.join(BASE_DIR, "nodes.json")
DEFAULT_RUNTIME_CONFIG_JSON = os.path.join(BASE_DIR, "runtime_config.json")


class MigrationConflictError(RuntimeError):
    """Raised when target database has a conflicting user record."""


_RE_URL_CREDS = re.compile(r"(://)([^:/@\s]+):([^@\s]+)@")
_RE_KV_PASS = re.compile(r"(?i)(password\s*=\s*)([^\s;'\"]+)")


def redact_credentials(text_val):
    """Redact database usernames/passwords from error messages before printing."""
    s = str(text_val or "")
    s = _RE_URL_CREDS.sub(r"\1***:***@", s)
    s = _RE_KV_PASS.sub(r"\1***", s)
    return s


def _parse_timestamp(raw):
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, str) and raw.strip():
        dt = datetime.fromisoformat(raw.strip())
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _read_sqlite_users(sqlite_path):
    """Read all user rows from SQLite using a strict read-only URI connection."""
    abs_path = os.path.abspath(sqlite_path)
    if not os.path.exists(abs_path):
        raise FileNotFoundError(f"Source SQLite database not found: {abs_path}")
    uri = f"file:{abs_path}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, username, password_hash, role, is_active, created_at "
            "FROM users ORDER BY id ASC"
        ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "username": str(r["username"]),
            "password_hash": str(r["password_hash"]),
            "role": str(r["role"]),
            "is_active": bool(r["is_active"]),
            "created_at": _parse_timestamp(r["created_at"]),
        }
        for r in rows
    ]


def verify_user_migration(sqlite_path, target_uri):
    """Verify target database contains every source user with matching ID, username, role, active, and hash."""
    source_rows = _read_sqlite_users(sqlite_path)
    uri = normalize_database_uri(target_uri)
    kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **kwargs)
    try:
        with Session(engine) as sess:
            target_rows = sess.execute(
                select(User.id, User.username, User.password_hash, User.role, User.is_active)
                .order_by(User.id.asc())
            ).all()
    finally:
        engine.dispose()

    target_by_id = {int(r.id): r for r in target_rows}
    mismatches = []
    for src in source_rows:
        tgt = target_by_id.get(src["id"])
        if tgt is None:
            mismatches.append(f"Missing user id={src['id']} ({src['username']})")
            continue
        if tgt.username != src["username"]:
            mismatches.append(f"Username mismatch for id={src['id']}: {tgt.username!r} != {src['username']!r}")
        if tgt.password_hash != src["password_hash"]:
            mismatches.append(f"Password hash mismatch for id={src['id']} ({src['username']})")
        if tgt.role != src["role"]:
            mismatches.append(f"Role mismatch for id={src['id']}: {tgt.role!r} != {src['role']!r}")
        if bool(tgt.is_active) != src["is_active"]:
            mismatches.append(f"Active status mismatch for id={src['id']} ({src['username']})")

    return {
        "source_count": len(source_rows),
        "target_count": len(target_rows),
        "verified": len(mismatches) == 0 and len(target_rows) >= len(source_rows),
        "mismatches": mismatches,
    }


def migrate_users(sqlite_path, target_uri):
    """Idempotently migrate users from SQLite into the target SQLAlchemy database."""
    source_rows = _read_sqlite_users(sqlite_path)
    uri = normalize_database_uri(target_uri)
    if not uri:
        raise ValueError("Target database URL is required (set DATABASE_URL or pass --database-url).")

    kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **kwargs)
    created = 0
    skipped = 0

    try:
        User.__table__.create(bind=engine, checkfirst=True)
        with Session(engine) as sess:
            try:
                for src in source_rows:
                    existing_by_id = sess.get(User, src["id"])
                    existing_by_name = sess.execute(
                        select(User).where(User.username == src["username"])
                    ).scalar_one_or_none()

                    if existing_by_id is not None:
                        if (
                            existing_by_id.username == src["username"]
                            and existing_by_id.password_hash == src["password_hash"]
                            and existing_by_id.role == src["role"]
                            and bool(existing_by_id.is_active) == src["is_active"]
                        ):
                            skipped += 1
                            continue
                        raise MigrationConflictError(
                            f"Target already has conflicting user for id={src['id']} "
                            f"(target={existing_by_id.username!r}, source={src['username']!r})."
                        )

                    if existing_by_name is not None:
                        raise MigrationConflictError(
                            f"Target already has username={src['username']!r} with different id={existing_by_name.id} "
                            f"(source id={src['id']})."
                        )

                    sess.add(
                        User(
                            id=src["id"],
                            username=src["username"],
                            password_hash=src["password_hash"],
                            role=src["role"],
                            is_active=src["is_active"],
                            created_at=src["created_at"],
                            updated_at=src["created_at"],
                        )
                    )
                    created += 1

                sess.flush()
                if engine.dialect.name == "postgresql":
                    sess.execute(
                        text(
                            "SELECT setval("
                            "pg_get_serial_sequence('users', 'id'), "
                            "COALESCE((SELECT MAX(id) FROM users), 1), "
                            "true)"
                        )
                    )
                sess.commit()
            except Exception:
                sess.rollback()
                raise
    finally:
        engine.dispose()

    verification = verify_user_migration(sqlite_path, uri)
    return {
        "created": created,
        "skipped": skipped,
        **verification,
    }


def _read_nodes_json(nodes_json_path):
    abs_path = os.path.abspath(nodes_json_path)
    if not os.path.exists(abs_path):
        raise FileNotFoundError(f"Source nodes.json not found: {abs_path}")
    with open(abs_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
        raise ValueError("Invalid nodes.json structure.")
    driver = data.get("driver", "sim")
    if driver not in ("sim", "e22"):
        raise ValueError(f"Invalid driver '{driver}' in nodes.json.")
    return driver, data["nodes"]


def verify_nodes_migration(nodes_json_path, target_uri):
    """Verify target Node and SystemSetting tables match source nodes.json."""
    driver, source_nodes = _read_nodes_json(nodes_json_path)
    uri = normalize_database_uri(target_uri)
    kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **kwargs)
    try:
        with Session(engine) as sess:
            drv_row = sess.get(SystemSetting, KEY_ACTIVE_DRIVER)
            target_nodes = sess.execute(select(Node).order_by(Node.id.asc())).scalars().all()
    finally:
        engine.dispose()

    mismatches = []
    if drv_row is None or (drv_row.value_json or {}).get("driver") != driver:
        mismatches.append(f"Driver mismatch: target={drv_row.value_json if drv_row else None!r} != {driver!r}")

    target_by_id = {int(n.id): n for n in target_nodes}
    for src in source_nodes:
        nid = int(src["id"])
        tgt = target_by_id.get(nid)
        if tgt is None:
            mismatches.append(f"Missing node id={nid}")
            continue
        if (
            tgt.role != src["role"]
            or tgt.label != str(src.get("label") or f"{src['role'].title()} {nid}")
            or tgt.host != str(src["host"])
            or int(tgt.port) != int(src["port"])
            or bool(tgt.enabled) != bool(src.get("enabled", True))
            or round(float(tgt.drop_dl), 4) != round(float(src.get("drop_dl", 0.0) or 0.0), 4)
            or round(float(tgt.drop_d2d), 4) != round(float(src.get("drop_d2d", 0.0) or 0.0), 4)
        ):
            mismatches.append(f"Node field mismatch for id={nid}")

    return {
        "source_count": len(source_nodes),
        "target_count": len(target_nodes),
        "driver": driver,
        "verified": len(mismatches) == 0 and len(target_nodes) >= len(source_nodes),
        "mismatches": mismatches,
    }


def migrate_nodes_json(nodes_json_path, target_uri):
    """Idempotently migrate nodes.json into Node and SystemSetting tables (leaving nodes.json untouched)."""
    driver, source_nodes = _read_nodes_json(nodes_json_path)
    uri = normalize_database_uri(target_uri)
    kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **kwargs)
    created = 0
    skipped = 0
    now_dt = datetime.now(timezone.utc)

    try:
        Node.__table__.create(bind=engine, checkfirst=True)
        SystemSetting.__table__.create(bind=engine, checkfirst=True)
        with Session(engine) as sess:
            try:
                drv_row = sess.get(SystemSetting, KEY_ACTIVE_DRIVER)
                if drv_row is None:
                    sess.add(SystemSetting(key=KEY_ACTIVE_DRIVER, value_json={"driver": driver}, updated_at=now_dt))
                elif (drv_row.value_json or {}).get("driver") != driver:
                    raise MigrationConflictError(
                        f"Conflicting active_driver in target DB: {drv_row.value_json!r} vs {driver!r}"
                    )

                for src in source_nodes:
                    nid = int(src["id"])
                    role = str(src["role"])
                    label = str(src.get("label") or f"{role.title()} {nid}")
                    host = str(src["host"])
                    port = int(src["port"])
                    enabled = bool(src.get("enabled", True))
                    drop_dl = round(float(src.get("drop_dl", 0.0) or 0.0), 4)
                    drop_d2d = round(float(src.get("drop_d2d", 0.0) or 0.0), 4)

                    existing = sess.get(Node, nid)
                    if existing is not None:
                        if (
                            existing.role == role
                            and existing.label == label
                            and existing.host == host
                            and int(existing.port) == port
                            and bool(existing.enabled) == enabled
                            and round(float(existing.drop_dl), 4) == drop_dl
                            and round(float(existing.drop_d2d), 4) == drop_d2d
                        ):
                            skipped += 1
                            continue
                        raise MigrationConflictError(f"Target already has conflicting node id={nid}.")

                    sess.add(
                        Node(
                            id=nid,
                            role=role,
                            label=label,
                            host=host,
                            port=port,
                            enabled=enabled,
                            drop_dl=drop_dl,
                            drop_d2d=drop_d2d,
                            created_at=now_dt,
                            updated_at=now_dt,
                        )
                    )
                    created += 1

                sess.commit()
            except Exception:
                sess.rollback()
                raise
    finally:
        engine.dispose()

    verification = verify_nodes_migration(nodes_json_path, uri)
    return {"created": created, "skipped": skipped, **verification}


def verify_runtime_config_migration(runtime_cfg_path, target_uri):
    """Verify target SystemSetting['radio_profile'] matches runtime_config.json (if present)."""
    abs_path = os.path.abspath(runtime_cfg_path)
    if not os.path.exists(abs_path):
        return {"status": "missing_source", "verified": True, "mismatches": []}
    with open(abs_path, "r", encoding="utf-8") as fh:
        source_cfg = json.load(fh)
    if not isinstance(source_cfg, dict):
        raise ValueError("Invalid runtime_config.json structure.")

    uri = normalize_database_uri(target_uri)
    kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **kwargs)
    try:
        with Session(engine) as sess:
            row = sess.get(SystemSetting, KEY_RADIO_PROFILE)
    finally:
        engine.dispose()

    mismatches = []
    if row is None:
        mismatches.append("Missing radio_profile in system_settings.")
    elif row.value_json != source_cfg:
        mismatches.append("radio_profile in system_settings does not match runtime_config.json.")
    return {
        "status": "ok",
        "verified": len(mismatches) == 0,
        "mismatches": mismatches,
    }


def migrate_runtime_config_json(runtime_cfg_path, target_uri):
    """Idempotently migrate runtime_config.json into SystemSetting['radio_profile']."""
    abs_path = os.path.abspath(runtime_cfg_path)
    if not os.path.exists(abs_path):
        return {"status": "missing_source", "created": 0, "skipped": 0, "verified": True}
    with open(abs_path, "r", encoding="utf-8") as fh:
        source_cfg = json.load(fh)
    if not isinstance(source_cfg, dict):
        raise ValueError("Invalid runtime_config.json structure.")

    uri = normalize_database_uri(target_uri)
    kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **kwargs)
    created = 0
    skipped = 0
    now_dt = datetime.now(timezone.utc)
    try:
        SystemSetting.__table__.create(bind=engine, checkfirst=True)
        with Session(engine) as sess:
            try:
                existing = sess.get(SystemSetting, KEY_RADIO_PROFILE)
                if existing is not None:
                    if existing.value_json == source_cfg:
                        skipped = 1
                    else:
                        raise MigrationConflictError("Target already has a different radio_profile in system_settings.")
                else:
                    sess.add(SystemSetting(key=KEY_RADIO_PROFILE, value_json=source_cfg, updated_at=now_dt))
                    created = 1
                sess.commit()
            except Exception:
                sess.rollback()
                raise

        with Session(engine) as sess:
            row = sess.get(SystemSetting, KEY_RADIO_PROFILE)
            verified = row is not None and row.value_json == source_cfg
    finally:
        engine.dispose()

    return {"status": "ok", "created": created, "skipped": skipped, "verified": verified}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Migrate LoRaMesh users, nodes, and radio config to PostgreSQL.")
    ap.add_argument("--sqlite-path", default=DEFAULT_SQLITE_PATH, help="Path to source SQLite users.db")
    ap.add_argument("--nodes-json", default=DEFAULT_NODES_JSON, help="Path to source nodes.json")
    ap.add_argument("--runtime-config", default=DEFAULT_RUNTIME_CONFIG_JSON, help="Path to source runtime_config.json")
    ap.add_argument("--include-config", action="store_true", help="Also migrate nodes.json and runtime_config.json")
    ap.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""), help="Target SQLAlchemy DATABASE_URL")
    ap.add_argument("--verify-only", action="store_true", help="Only verify target database against sources")
    args = ap.parse_args(argv)

    if not args.database_url:
        print("Error: set DATABASE_URL environment variable or pass --database-url.", file=sys.stderr)
        return 2

    try:
        if args.verify_only:
            res = verify_user_migration(args.sqlite_path, args.database_url)
            print(f"Users verification: source={res['source_count']} target={res['target_count']} verified={res['verified']}")
            ok = res["verified"]
            if args.include_config:
                nres = verify_nodes_migration(args.nodes_json, args.database_url)
                print(f"Nodes verification: source={nres['source_count']} target={nres['target_count']} verified={nres['verified']}")
                cres = verify_runtime_config_migration(args.runtime_config, args.database_url)
                print(f"Radio config verification: status={cres['status']} verified={cres['verified']}")
                ok = ok and nres["verified"] and cres["verified"]
            return 0 if ok else 1

        res = migrate_users(args.sqlite_path, args.database_url)
        print(
            f"Users migration: created={res['created']}, skipped={res['skipped']}, "
            f"source={res['source_count']}, target={res['target_count']}, verified={res['verified']}"
        )
        ok = res["verified"]
        if args.include_config:
            nres = migrate_nodes_json(args.nodes_json, args.database_url)
            print(
                f"Nodes migration: created={nres['created']}, skipped={nres['skipped']}, "
                f"source={nres['source_count']}, target={nres['target_count']}, verified={nres['verified']}"
            )
            cres = migrate_runtime_config_json(args.runtime_config, args.database_url)
            print(f"Radio config migration: created={cres['created']}, skipped={cres['skipped']}, verified={cres['verified']}")
            ok = ok and nres["verified"] and cres["verified"]
        return 0 if ok else 1
    except Exception as exc:
        print(f"Migration failed: {redact_credentials(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    from dotenv import load_dotenv

    _dotenv_path = os.environ.get("LORA_DOTENV_PATH") or os.path.join(BASE_DIR, ".env")
    load_dotenv(_dotenv_path, override=False)
    sys.exit(main())

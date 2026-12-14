"""SQLAlchemy persistence for the node registry (Node) and system/radio settings (SystemSetting).

Supports PostgreSQL via Flask-SQLAlchemy's pooled ``db.session`` and automatically
routes to isolated temporary SQLite databases during unit tests when ``AUTH_DB_PATH``
is overridden or an explicit ``db_uri`` is passed.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import os

from flask import current_app, has_app_context
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from .db import BASE_DIR, db, normalize_database_uri, resolve_database_uri
from .models import Node, SystemSetting

_DEFAULT_USERS_DB = os.path.join(BASE_DIR, "users.db")

KEY_ACTIVE_DRIVER = "active_driver"
KEY_RADIO_PROFILE = "radio_profile"


def _resolve_config_target(db_uri=None):
    """Return ``(use_flask_db, uri)`` for Node / SystemSetting persistence."""
    if db_uri is not None:
        raw = str(db_uri).strip()
        if "://" in raw:
            return False, normalize_database_uri(raw)
        return False, f"sqlite:///{os.path.abspath(raw)}"

    if has_app_context():
        app_auth_path = current_app.config.get("AUTH_DB_PATH")
        if app_auth_path and os.path.abspath(str(app_auth_path)) != os.path.abspath(_DEFAULT_USERS_DB):
            raw = str(app_auth_path).strip()
            if "://" in raw:
                return False, normalize_database_uri(raw)
            return False, f"sqlite:///{os.path.abspath(raw)}"
        app_sa_uri = (current_app.config.get("SQLALCHEMY_DATABASE_URI") or "").strip()
        if "sqlalchemy" in current_app.extensions and app_sa_uri.startswith("postgresql"):
            return True, None
        if app_sa_uri:
            return False, normalize_database_uri(app_sa_uri)

    return False, resolve_database_uri()


@contextmanager
def _config_session(db_uri=None, *, ensure_tables=True):
    """Yield a SQLAlchemy Session with Node and SystemSetting tables ready."""
    use_flask_db, uri = _resolve_config_target(db_uri)
    if use_flask_db:
        # PostgreSQL schema is managed by Flask-Migrate/Alembic (no per-request DDL).
        yield db.session
        return

    engine_kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        engine_kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **engine_kwargs)
    try:
        if ensure_tables and uri.startswith("sqlite"):
            Node.__table__.create(bind=engine, checkfirst=True)
            SystemSetting.__table__.create(bind=engine, checkfirst=True)
        with Session(engine) as sess:
            yield sess
    finally:
        engine.dispose()


def _node_to_dict(row):
    item = {
        "id": int(row.id),
        "role": row.role,
        "label": row.label,
        "host": row.host,
        "port": int(row.port),
        "enabled": bool(row.enabled),
    }
    if row.drop_dl:
        item["drop_dl"] = round(float(row.drop_dl), 4)
    if row.drop_d2d:
        item["drop_d2d"] = round(float(row.drop_d2d), 4)
    return item


def load_nodes_from_db(db_uri=None):
    """Load ``{"driver": ..., "nodes": [...]}`` from PostgreSQL/SQLAlchemy, or None if unseeded."""
    with _config_session(db_uri) as sess:
        node_rows = sess.execute(select(Node).order_by(Node.id.asc())).scalars().all()
        drv_row = sess.get(SystemSetting, KEY_ACTIVE_DRIVER)
        if not node_rows and drv_row is None:
            return None
        driver = "sim"
        if drv_row and isinstance(drv_row.value_json, dict):
            drv_val = drv_row.value_json.get("driver")
            if drv_val in ("sim", "e22"):
                driver = drv_val
        return {
            "driver": driver,
            "nodes": [_node_to_dict(r) for r in node_rows],
        }


def save_nodes_to_db(cfg, *, updated_by_user_id=None, db_uri=None):
    """Atomically persist driver and full validated nodes list to SystemSetting + Node tables.

    Preserves original ``created_at`` timestamps for existing node IDs and handles
    port swaps cleanly within a single transaction (rolling back completely on error).
    """
    driver = cfg.get("driver", "sim")
    if driver not in ("sim", "e22"):
        raise ValueError("Invalid driver. Must be 'sim' or 'e22'.")
    incoming_nodes = cfg.get("nodes", [])
    now_dt = datetime.now(timezone.utc)

    with _config_session(db_uri) as sess:
        try:
            existing_rows = {
                int(r.id): r for r in sess.execute(select(Node)).scalars().all()
            }
            created_map = {nid: r.created_at for nid, r in existing_rows.items()}

            # Upsert active_driver setting
            drv_setting = sess.get(SystemSetting, KEY_ACTIVE_DRIVER)
            if drv_setting is None:
                sess.add(
                    SystemSetting(
                        key=KEY_ACTIVE_DRIVER,
                        value_json={"driver": driver},
                        updated_by_user_id=updated_by_user_id,
                        updated_at=now_dt,
                    )
                )
            else:
                drv_setting.value_json = {"driver": driver}
                drv_setting.updated_by_user_id = updated_by_user_id
                drv_setting.updated_at = now_dt

            # Replace node rows inside the single atomic transaction so port swaps
            # between existing nodes never hit transient (lower(host), port) collisions.
            for row in existing_rows.values():
                sess.delete(row)
            sess.flush()

            for item in incoming_nodes:
                nid = int(item["id"])
                sess.add(
                    Node(
                        id=nid,
                        role=str(item["role"]),
                        label=str(item.get("label") or f"{str(item['role']).title()} {nid}"),
                        host=str(item["host"]),
                        port=int(item["port"]),
                        enabled=bool(item.get("enabled", True)),
                        drop_dl=float(item.get("drop_dl", 0.0) or 0.0),
                        drop_d2d=float(item.get("drop_d2d", 0.0) or 0.0),
                        created_at=created_map.get(nid, now_dt),
                        updated_at=now_dt,
                    )
                )

            sess.commit()
        except Exception:
            sess.rollback()
            raise


def load_radio_config_from_db(db_uri=None):
    """Load the persisted nested LoRa/D2D runtime config dict from SystemSetting, or None."""
    with _config_session(db_uri) as sess:
        row = sess.get(SystemSetting, KEY_RADIO_PROFILE)
        if row and isinstance(row.value_json, dict):
            return dict(row.value_json)
        return None


def save_radio_config_to_db(nested_cfg, *, updated_by_user_id=None, db_uri=None):
    """Atomically upsert the nested LoRa/D2D runtime config into SystemSetting."""
    if not isinstance(nested_cfg, dict):
        raise ValueError("nested_cfg must be a dictionary.")
    now_dt = datetime.now(timezone.utc)
    with _config_session(db_uri) as sess:
        try:
            row = sess.get(SystemSetting, KEY_RADIO_PROFILE)
            if row is None:
                sess.add(
                    SystemSetting(
                        key=KEY_RADIO_PROFILE,
                        value_json=nested_cfg,
                        updated_by_user_id=updated_by_user_id,
                        updated_at=now_dt,
                    )
                )
            else:
                row.value_json = nested_cfg
                row.updated_by_user_id = updated_by_user_id
                row.updated_at = now_dt
            sess.commit()
        except Exception:
            sess.rollback()
            raise

"""SQLAlchemy persistence for BroadcastSession history and finalized BroadcastParticipant telemetry.

Writes occur only at meaningful lifecycle transitions:
1. Broadcast start (create session + initial participant records)
2. Broadcast finalization (complete / error / stopped — one atomic transaction)
3. Application startup recovery (mark stale 'running' sessions as interrupted/error)

Live 500ms log polling stays strictly in memory, file binaries stay on the local
filesystem, and Demo Mode remains completely isolated in memory.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import math
import os
import uuid

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from .config_store import _resolve_config_target
from .db import db
from .models import BroadcastParticipant, BroadcastSession, Node, User


@contextmanager
def _history_session(db_uri=None, *, ensure_tables=True):
    """Yield a SQLAlchemy Session bound to PostgreSQL or isolated SQLite test DB."""
    use_flask_db, uri = _resolve_config_target(db_uri)
    if use_flask_db:
        # PostgreSQL schema is managed by Flask-Migrate/Alembic (no per-request DDL).
        try:
            yield db.session
        finally:
            db.session.remove()
        return

    engine_kwargs = {"pool_pre_ping": True}
    if uri.startswith("sqlite"):
        engine_kwargs["poolclass"] = NullPool
    engine = create_engine(uri, **engine_kwargs)
    try:
        if ensure_tables and uri.startswith("sqlite"):
            User.__table__.create(bind=engine, checkfirst=True)
            Node.__table__.create(bind=engine, checkfirst=True)
            BroadcastSession.__table__.create(bind=engine, checkfirst=True)
            BroadcastParticipant.__table__.create(bind=engine, checkfirst=True)
        with Session(engine) as sess:
            yield sess
    finally:
        engine.dispose()


def compute_file_sha256(file_path):
    """Return full 64-char hex SHA-256 digest of a local file, or None if unavailable."""
    if not file_path or not os.path.exists(file_path):
        return None
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def create_broadcast_session(
    *,
    protocol_session_id,
    driver,
    original_filename,
    stored_file_path,
    file_bytes,
    file_sha256,
    radio_config_json,
    participants,
    rx_node,
    initiated_by=None,
    db_uri=None,
):
    """Persist a new BroadcastSession and its source/relay/receiver BroadcastParticipant rows."""
    now_dt = datetime.now(timezone.utc)
    sess_uuid = str(uuid.uuid4())

    with _history_session(db_uri) as sess:
        try:
            user_id = None
            username = None
            if initiated_by and initiated_by.get("id") is not None:
                uid = int(initiated_by["id"])
                if sess.get(User, uid) is not None:
                    user_id = uid
                username = initiated_by.get("username")

            rx_node_id = None
            rx_label = None
            if rx_node:
                rid = int(rx_node["id"])
                if sess.get(Node, rid) is not None:
                    rx_node_id = rid
                rx_label = rx_node.get("label", f"Receiver {rid}")

            record = BroadcastSession(
                session_uuid=sess_uuid,
                protocol_session_id=int(protocol_session_id),
                driver=str(driver),
                initiated_by_user_id=user_id,
                initiated_by_username=username,
                target_receiver_node_id=rx_node_id,
                target_receiver_label=rx_label,
                original_filename=str(original_filename),
                stored_file_path=stored_file_path,
                file_bytes=int(file_bytes or 0),
                file_sha256=file_sha256,
                radio_config_json=radio_config_json or {},
                status="running",
                phase="STARTING",
                progress=2,
                acks=0,
                total_acks=len(participants or []),
                started_at=now_dt,
            )
            sess.add(record)
            sess.flush()

            # Source participant (ed_index = -1)
            sess.add(
                BroadcastParticipant(
                    broadcast_session_id=record.id,
                    node_id=None,
                    ed_index=-1,
                    role="source",
                    label="TX Gateway (Source)",
                    drop_dl=0.0,
                    drop_d2d=0.0,
                    final_status="running",
                    created_at=now_dt,
                    updated_at=now_dt,
                )
            )

            # Participating relay and receiver EDs (ed_index = 0..N-1)
            for ed_idx, node in enumerate(participants or []):
                nid = int(node["id"])
                db_nid = nid if sess.get(Node, nid) is not None else None
                sess.add(
                    BroadcastParticipant(
                        broadcast_session_id=record.id,
                        node_id=db_nid,
                        ed_index=ed_idx,
                        role=str(node["role"]),
                        label=str(node.get("label", f"{str(node['role']).title()} {nid}")),
                        drop_dl=float(node.get("drop_dl", 0.0) or 0.0),
                        drop_d2d=float(node.get("drop_d2d", 0.0) or 0.0),
                        final_status="running",
                        created_at=now_dt,
                        updated_at=now_dt,
                    )
                )

            sess.commit()
            return int(record.id), sess_uuid
        except Exception:
            sess.rollback()
            raise


def finalize_broadcast_session(
    session_db_id,
    *,
    status,
    phase,
    progress,
    acks,
    total_acks,
    error_message=None,
    participant_snapshots=None,
    db_uri=None,
):
    """Finalize a BroadcastSession and update each BroadcastParticipant with final telemetry."""
    if session_db_id is None:
        return False
    now_dt = datetime.now(timezone.utc)
    snapshots_provided = isinstance(participant_snapshots, dict)
    snapshots = participant_snapshots or {}

    with _history_session(db_uri) as sess:
        try:
            record = sess.get(BroadcastSession, int(session_db_id))
            if record is None:
                return False

            safe_total_acks = max(0, int(total_acks or 0))
            safe_acks = max(0, min(int(acks or 0), safe_total_acks))

            record.status = str(status)
            record.phase = str(phase)
            record.progress = max(0, min(100, int(progress or 0)))
            record.acks = safe_acks
            record.total_acks = safe_total_acks
            record.error_message = error_message
            record.completed_at = now_dt

            parts = sess.execute(
                select(BroadcastParticipant)
                .where(BroadcastParticipant.broadcast_session_id == record.id)
                .order_by(BroadcastParticipant.ed_index.asc())
            ).scalars().all()

            for part in parts:
                if part.role == "source":
                    part.final_status = str(status)
                    part.updated_at = now_dt
                    continue
                snap = snapshots.get(part.ed_index)
                if snap and snap.get("reachable", True):
                    part.final_status = snap.get("status") or str(status)
                    tel = snap.get("telemetry") or {}
                    part.d2d_sent = int(tel.get("d2d_sent", 0) or 0)
                    part.d2d_heard = int(tel.get("d2d_heard", 0) or 0)
                    part.acks_sent = int(tel.get("acks_sent", 0) or 0)
                    part.decoded_batches = int(tel.get("decoded_batches", 0) or 0)
                    part.total_batches = int(tel.get("total_batches", 0) or 0)
                    part.sha_prefix_ok = tel.get("sha_prefix_ok")
                    errs = tel.get("errors") or []
                    if errs:
                        part.error_summary = "; ".join(str(e) for e in errs[:5])
                elif (snap and not snap.get("reachable", True)) or (snapshots_provided and part.ed_index not in snapshots):
                    part.final_status = "unreachable"
                    part.error_summary = (
                        (snap.get("error") if snap else None)
                        or "Participant agent unreachable during final telemetry collection."
                    )
                else:
                    part.final_status = "stopped" if status == "stopped" else str(status)
                part.updated_at = now_dt

            sess.commit()
            return True
        except Exception:
            sess.rollback()
            raise


def recover_stale_running_sessions(db_uri=None):
    """Mark any orphaned 'running' sessions left from a prior restart as interrupted/error."""
    now_dt = datetime.now(timezone.utc)
    with _history_session(db_uri) as sess:
        try:
            stale = sess.execute(
                select(BroadcastSession).where(BroadcastSession.status == "running")
            ).scalars().all()
            if not stale:
                return 0
            for record in stale:
                record.status = "error"
                record.phase = "INTERRUPTED"
                record.error_message = "Server restarted while broadcast was in progress."
                record.completed_at = now_dt
                parts = sess.execute(
                    select(BroadcastParticipant).where(
                        BroadcastParticipant.broadcast_session_id == record.id,
                        BroadcastParticipant.final_status == "running",
                    )
                ).scalars().all()
                for part in parts:
                    part.final_status = "error"
                    part.error_summary = "Interrupted by server restart."
                    part.updated_at = now_dt
            sess.commit()
            return len(stale)
        except Exception:
            sess.rollback()
            raise


VALID_HISTORY_STATUSES = ("running", "complete", "error", "stopped")


def _parse_filter_date(raw, *, end_of_day=False):
    """Parse YYYY-MM-DD or ISO-8601 date/datetime string into UTC datetime."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        dt = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if end_of_day:
            dt = dt + timedelta(days=1) - timedelta(microseconds=1)
        return dt
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _compute_duration_s(started_at, completed_at):
    if not started_at or not completed_at:
        return None
    s = started_at if started_at.tzinfo else started_at.replace(tzinfo=timezone.utc)
    c = completed_at if completed_at.tzinfo else completed_at.replace(tzinfo=timezone.utc)
    return round(max(0.0, (c - s).total_seconds()), 2)


def _serialize_participant(part, *, include_admin_fields=False):
    """Serialize a BroadcastParticipant without exposing filesystem paths."""
    item = {
        "ed_index": int(part.ed_index),
        "role": part.role,
        "label": part.label,
        "final_status": part.final_status,
        "d2d_sent": int(part.d2d_sent or 0),
        "d2d_heard": int(part.d2d_heard or 0),
        "acks_sent": int(part.acks_sent or 0),
        "decoded_batches": int(part.decoded_batches or 0),
        "total_batches": int(part.total_batches or 0),
        "sha_prefix_ok": part.sha_prefix_ok,  # 8-byte SHA-256 prefix check
        "error_summary": part.error_summary,
    }
    if include_admin_fields:
        item["node_id"] = part.node_id
        item["drop_dl"] = round(float(part.drop_dl or 0.0), 4)
        item["drop_d2d"] = round(float(part.drop_d2d or 0.0), 4)
    return item


def _serialize_session(record, parts, *, role_scope, include_detail=False):
    """Serialize a BroadcastSession safely according to caller role (never exposing paths)."""
    rx_part = next((p for p in parts if p.role == "receiver"), None)
    sha_prefix_ok = rx_part.sha_prefix_ok if rx_part is not None else None
    include_admin = role_scope == "admin"

    data = {
        "session_uuid": record.session_uuid,
        "protocol_session_id": int(record.protocol_session_id),
        "driver": record.driver,
        "original_filename": record.original_filename,
        "file_bytes": int(record.file_bytes or 0),
        "target_receiver_label": record.target_receiver_label,
        "status": record.status,
        "phase": record.phase,
        "progress": int(record.progress or 0),
        "acks": int(record.acks or 0),
        "total_acks": int(record.total_acks or 0),
        "sha_prefix_ok": sha_prefix_ok,
        "sha_verification_method": "8-byte SHA-256 prefix check",
        "error_message": record.error_message,
        "started_at": record.started_at.isoformat() if record.started_at else None,
        "completed_at": record.completed_at.isoformat() if record.completed_at else None,
        "duration_s": _compute_duration_s(record.started_at, record.completed_at),
        "participant_count": len(parts),
    }

    if role_scope in ("admin", "source"):
        data["initiated_by_username"] = record.initiated_by_username
        data["file_sha256"] = record.file_sha256

    if include_detail or include_admin:
        data["participants"] = [
            _serialize_participant(p, include_admin_fields=include_admin) for p in parts
        ]
    elif role_scope == "receiver":
        data["participants"] = [
            _serialize_participant(p, include_admin_fields=False)
            for p in parts
            if p.role == "receiver"
        ]
    else:
        data["participants"] = [
            _serialize_participant(p, include_admin_fields=False) for p in parts
        ]

    if include_detail and include_admin:
        data["radio_config"] = record.radio_config_json

    return data


def list_broadcast_history(
    *,
    role_scope,
    user_id=None,
    receiver_node_id=None,
    status=None,
    date_from=None,
    date_to=None,
    page=1,
    per_page=10,
    db_uri=None,
):
    """Query paginated, filtered, role-scoped broadcast history from SQLAlchemy."""
    if role_scope not in ("admin", "source", "receiver"):
        raise ValueError("Invalid role_scope.")
    if status is not None and str(status).strip() != "":
        status = str(status).strip().lower()
        if status not in VALID_HISTORY_STATUSES:
            raise ValueError(f"Invalid status filter. Allowed: {', '.join(VALID_HISTORY_STATUSES)}.")
    else:
        status = None

    dt_from = _parse_filter_date(date_from, end_of_day=False)
    dt_to = _parse_filter_date(date_to, end_of_day=True)
    page_num = max(1, int(page or 1))
    limit = max(1, min(50, int(per_page or 10)))

    with _history_session(db_uri) as sess:
        stmt = select(BroadcastSession)
        count_stmt = select(func.count(BroadcastSession.id))

        if role_scope == "source":
            if user_id is None:
                return {"items": [], "total": 0, "page": page_num, "per_page": limit, "pages": 0}
            stmt = stmt.where(BroadcastSession.initiated_by_user_id == int(user_id))
            count_stmt = count_stmt.where(BroadcastSession.initiated_by_user_id == int(user_id))
        elif role_scope == "receiver":
            if receiver_node_id is None:
                return {"items": [], "total": 0, "page": page_num, "per_page": limit, "pages": 0}
            stmt = stmt.where(BroadcastSession.target_receiver_node_id == int(receiver_node_id))
            count_stmt = count_stmt.where(BroadcastSession.target_receiver_node_id == int(receiver_node_id))

        if status:
            stmt = stmt.where(BroadcastSession.status == status)
            count_stmt = count_stmt.where(BroadcastSession.status == status)
        if dt_from is not None:
            stmt = stmt.where(BroadcastSession.started_at >= dt_from)
            count_stmt = count_stmt.where(BroadcastSession.started_at >= dt_from)
        if dt_to is not None:
            stmt = stmt.where(BroadcastSession.started_at <= dt_to)
            count_stmt = count_stmt.where(BroadcastSession.started_at <= dt_to)

        total = int(sess.execute(count_stmt).scalar() or 0)
        pages = math.ceil(total / limit) if total > 0 else 0
        rows = (
            sess.execute(
                stmt.order_by(BroadcastSession.started_at.desc(), BroadcastSession.id.desc())
                .offset((page_num - 1) * limit)
                .limit(limit)
            )
            .scalars()
            .all()
        )

        items = []
        for rec in rows:
            parts = (
                sess.execute(
                    select(BroadcastParticipant)
                    .where(BroadcastParticipant.broadcast_session_id == rec.id)
                    .order_by(BroadcastParticipant.ed_index.asc())
                )
                .scalars()
                .all()
            )
            items.append(_serialize_session(rec, parts, role_scope=role_scope, include_detail=False))

    return {
        "items": items,
        "total": total,
        "page": page_num,
        "per_page": limit,
        "pages": pages,
    }


def get_broadcast_history_detail(
    session_uuid,
    *,
    role_scope,
    user_id=None,
    receiver_node_id=None,
    db_uri=None,
):
    """Fetch a single role-scoped broadcast session detail by session_uuid, or None."""
    if not session_uuid or role_scope not in ("admin", "source", "receiver"):
        return None
    with _history_session(db_uri) as sess:
        stmt = select(BroadcastSession).where(BroadcastSession.session_uuid == str(session_uuid).strip())
        if role_scope == "source":
            if user_id is None:
                return None
            stmt = stmt.where(BroadcastSession.initiated_by_user_id == int(user_id))
        elif role_scope == "receiver":
            if receiver_node_id is None:
                return None
            stmt = stmt.where(BroadcastSession.target_receiver_node_id == int(receiver_node_id))

        rec = sess.execute(stmt).scalar_one_or_none()
        if rec is None:
            return None
        parts = (
            sess.execute(
                select(BroadcastParticipant)
                .where(BroadcastParticipant.broadcast_session_id == rec.id)
                .order_by(BroadcastParticipant.ed_index.asc())
            )
            .scalars()
            .all()
        )
        return _serialize_session(rec, parts, role_scope=role_scope, include_detail=True)

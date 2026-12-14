"""SQLAlchemy ORM models for LoRaMesh (PostgreSQL primary, SQLite-compatible for tests)."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import CheckConstraint, Index, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB

from .db import db

JSON_TYPE = db.JSON().with_variant(JSONB, "postgresql")
BIGINT_PK = db.BigInteger().with_variant(db.Integer, "sqlite")


def _utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'source', 'receiver')", name="ck_users_valid_role"),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(64), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.Text, nullable=False)
    role = db.Column(db.String(16), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=text("true"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=True, default=_utcnow, onupdate=_utcnow)

    broadcast_sessions = db.relationship(
        "BroadcastSession",
        back_populates="initiated_by",
        passive_deletes=True,
    )
    updated_settings = db.relationship(
        "SystemSetting",
        back_populates="updated_by",
        passive_deletes=True,
    )

    def to_public_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "is_active": bool(self.is_active),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class SystemSetting(db.Model):
    __tablename__ = "system_settings"

    key = db.Column(db.String(64), primary_key=True)
    value_json = db.Column(JSON_TYPE, nullable=False)
    updated_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    updated_by = db.relationship("User", back_populates="updated_settings")


class Node(db.Model):
    __tablename__ = "nodes"
    __table_args__ = (
        CheckConstraint("role IN ('relay', 'receiver')", name="ck_nodes_valid_role"),
        CheckConstraint("port >= 1024 AND port <= 65535", name="ck_nodes_valid_port"),
        CheckConstraint("drop_dl >= 0.0 AND drop_dl <= 1.0", name="ck_nodes_valid_drop_dl"),
        CheckConstraint("drop_d2d >= 0.0 AND drop_d2d <= 1.0", name="ck_nodes_valid_drop_d2d"),
        Index("ix_nodes_host_port_unique", func.lower(db.column("host")), "port", unique=True),
        Index("ix_nodes_role_enabled", "role", "enabled"),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=False)
    role = db.Column(db.String(16), nullable=False)
    label = db.Column(db.String(128), nullable=False)
    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.Integer, nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    drop_dl = db.Column(db.Float, nullable=False, default=0.0)
    drop_d2d = db.Column(db.Float, nullable=False, default=0.0)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    targeted_sessions = db.relationship(
        "BroadcastSession",
        back_populates="target_receiver",
        passive_deletes=True,
    )
    participations = db.relationship(
        "BroadcastParticipant",
        back_populates="node",
        passive_deletes=True,
    )


class BroadcastSession(db.Model):
    __tablename__ = "broadcast_sessions"
    __table_args__ = (
        CheckConstraint(
            "protocol_session_id >= 0 AND protocol_session_id <= 255",
            name="ck_sessions_valid_protocol_sid",
        ),
        CheckConstraint("driver IN ('sim', 'e22')", name="ck_sessions_valid_driver"),
        CheckConstraint(
            "status IN ('running', 'complete', 'error', 'stopped')",
            name="ck_sessions_valid_status",
        ),
        CheckConstraint("progress >= 0 AND progress <= 100", name="ck_sessions_valid_progress"),
        Index("ix_broadcast_sessions_started_at", "started_at"),
        Index("ix_broadcast_sessions_user_started", "initiated_by_user_id", "started_at"),
        Index("ix_broadcast_sessions_status", "status"),
    )

    id = db.Column(BIGINT_PK, primary_key=True, autoincrement=True)
    session_uuid = db.Column(
        db.String(36),
        nullable=False,
        unique=True,
        index=True,
        default=lambda: str(uuid.uuid4()),
    )
    protocol_session_id = db.Column(db.SmallInteger, nullable=False)
    driver = db.Column(db.String(16), nullable=False)
    initiated_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    initiated_by_username = db.Column(db.String(64), nullable=True)
    target_receiver_node_id = db.Column(
        db.Integer,
        db.ForeignKey("nodes.id", ondelete="SET NULL"),
        nullable=True,
    )
    target_receiver_label = db.Column(db.String(128), nullable=True)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_file_path = db.Column(db.Text, nullable=True)
    file_bytes = db.Column(db.BigInteger, nullable=False, default=0)
    file_sha256 = db.Column(db.String(64), nullable=True)
    radio_config_json = db.Column(JSON_TYPE, nullable=False)
    status = db.Column(db.String(16), nullable=False, default="running")
    phase = db.Column(db.String(32), nullable=False, default="STARTING")
    progress = db.Column(db.SmallInteger, nullable=False, default=0)
    acks = db.Column(db.Integer, nullable=False, default=0)
    total_acks = db.Column(db.Integer, nullable=False, default=0)
    error_message = db.Column(db.Text, nullable=True)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    initiated_by = db.relationship("User", back_populates="broadcast_sessions")
    target_receiver = db.relationship("Node", back_populates="targeted_sessions")
    participants = db.relationship(
        "BroadcastParticipant",
        back_populates="session",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class BroadcastParticipant(db.Model):
    __tablename__ = "broadcast_participants"
    __table_args__ = (
        CheckConstraint("ed_index >= -1 AND ed_index <= 255", name="ck_participants_valid_ed_index"),
        CheckConstraint("role IN ('source', 'relay', 'receiver')", name="ck_participants_valid_role"),
        CheckConstraint("drop_dl >= 0.0 AND drop_dl <= 1.0", name="ck_participants_valid_drop_dl"),
        CheckConstraint("drop_d2d >= 0.0 AND drop_d2d <= 1.0", name="ck_participants_valid_drop_d2d"),
        UniqueConstraint("broadcast_session_id", "ed_index", name="uq_participant_session_ed_index"),
    )

    id = db.Column(BIGINT_PK, primary_key=True, autoincrement=True)
    broadcast_session_id = db.Column(
        BIGINT_PK,
        db.ForeignKey("broadcast_sessions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    node_id = db.Column(
        db.Integer,
        db.ForeignKey("nodes.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    ed_index = db.Column(db.SmallInteger, nullable=False)
    role = db.Column(db.String(16), nullable=False)
    label = db.Column(db.String(128), nullable=False)
    drop_dl = db.Column(db.Float, nullable=False, default=0.0)
    drop_d2d = db.Column(db.Float, nullable=False, default=0.0)
    final_status = db.Column(db.String(16), nullable=True)
    d2d_sent = db.Column(db.Integer, nullable=False, default=0)
    d2d_heard = db.Column(db.Integer, nullable=False, default=0)
    acks_sent = db.Column(db.Integer, nullable=False, default=0)
    decoded_batches = db.Column(db.Integer, nullable=False, default=0)
    total_batches = db.Column(db.Integer, nullable=False, default=0)
    sha_prefix_ok = db.Column(db.Boolean, nullable=True)  # 8-byte SHA-256 prefix check result
    received_file_path = db.Column(db.Text, nullable=True)
    error_summary = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    session = db.relationship("BroadcastSession", back_populates="participants")
    node = db.relationship("Node", back_populates="participations")

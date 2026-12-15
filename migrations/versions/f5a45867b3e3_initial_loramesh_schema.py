"""initial loramesh schema

Revision ID: f5a45867b3e3
Revises:
Create Date: 2026-12-11 15:55:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "f5a45867b3e3"
down_revision = None
branch_labels = None
depends_on = None

JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")
BIGINT_PK = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_tables = set(insp.get_table_names())

    def _has_index(table_name, index_name):
        if table_name not in existing_tables:
            return False
        if bind.dialect.name == "sqlite":
            return (
                bind.execute(
                    sa.text(
                        "SELECT 1 FROM sqlite_master WHERE type = 'index' AND tbl_name = :tbl AND name = :idx"
                    ),
                    {"tbl": table_name, "idx": index_name},
                ).fetchone()
                is not None
            )
        if bind.dialect.name == "postgresql":
            return (
                bind.execute(
                    sa.text(
                        "SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND tablename = :tbl AND indexname = :idx"
                    ),
                    {"tbl": table_name, "idx": index_name},
                ).fetchone()
                is not None
            )
        return any(idx.get("name") == index_name for idx in insp.get_indexes(table_name))

    # 1. users
    if "users" not in existing_tables:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("username", sa.String(length=64), nullable=False),
            sa.Column("password_hash", sa.Text(), nullable=False),
            sa.Column("role", sa.String(length=16), nullable=False),
            sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
            sa.CheckConstraint("role IN ('admin', 'source', 'receiver')", name="ck_users_valid_role"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("username"),
        )
    if not _has_index("users", "ix_users_username"):
        op.create_index("ix_users_username", "users", ["username"], unique=True)

    # 2. system_settings
    if "system_settings" not in existing_tables:
        op.create_table(
            "system_settings",
            sa.Column("key", sa.String(length=64), nullable=False),
            sa.Column("value_json", JSON_TYPE, nullable=False),
            sa.Column("updated_by_user_id", sa.Integer(), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["updated_by_user_id"], ["users.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("key"),
        )
    if not _has_index("system_settings", "ix_system_settings_updated_by_user_id"):
        op.create_index("ix_system_settings_updated_by_user_id", "system_settings", ["updated_by_user_id"], unique=False)

    # 3. nodes
    if "nodes" not in existing_tables:
        op.create_table(
            "nodes",
            sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
            sa.Column("role", sa.String(length=16), nullable=False),
            sa.Column("label", sa.String(length=128), nullable=False),
            sa.Column("host", sa.String(length=255), nullable=False),
            sa.Column("port", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("drop_dl", sa.Float(), nullable=False),
            sa.Column("drop_d2d", sa.Float(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("role IN ('relay', 'receiver')", name="ck_nodes_valid_role"),
            sa.CheckConstraint("port >= 1024 AND port <= 65535", name="ck_nodes_valid_port"),
            sa.CheckConstraint("drop_dl >= 0.0 AND drop_dl <= 1.0", name="ck_nodes_valid_drop_dl"),
            sa.CheckConstraint("drop_d2d >= 0.0 AND drop_d2d <= 1.0", name="ck_nodes_valid_drop_d2d"),
            sa.PrimaryKeyConstraint("id"),
        )
    if not _has_index("nodes", "ix_nodes_host_port_unique"):
        op.create_index("ix_nodes_host_port_unique", "nodes", [sa.text("lower(host)"), "port"], unique=True)
    if not _has_index("nodes", "ix_nodes_role_enabled"):
        op.create_index("ix_nodes_role_enabled", "nodes", ["role", "enabled"], unique=False)

    # 4. broadcast_sessions
    if "broadcast_sessions" not in existing_tables:
        op.create_table(
            "broadcast_sessions",
            sa.Column("id", BIGINT_PK, autoincrement=True, nullable=False),
            sa.Column("session_uuid", sa.String(length=36), nullable=False),
            sa.Column("protocol_session_id", sa.SmallInteger(), nullable=False),
            sa.Column("driver", sa.String(length=16), nullable=False),
            sa.Column("initiated_by_user_id", sa.Integer(), nullable=True),
            sa.Column("initiated_by_username", sa.String(length=64), nullable=True),
            sa.Column("target_receiver_node_id", sa.Integer(), nullable=True),
            sa.Column("target_receiver_label", sa.String(length=128), nullable=True),
            sa.Column("original_filename", sa.String(length=255), nullable=False),
            sa.Column("stored_file_path", sa.Text(), nullable=True),
            sa.Column("file_bytes", sa.BigInteger(), nullable=False),
            sa.Column("file_sha256", sa.String(length=64), nullable=True),
            sa.Column("radio_config_json", JSON_TYPE, nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False),
            sa.Column("phase", sa.String(length=32), nullable=False),
            sa.Column("progress", sa.SmallInteger(), nullable=False),
            sa.Column("acks", sa.Integer(), nullable=False),
            sa.Column("total_acks", sa.Integer(), nullable=False),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
            sa.CheckConstraint("protocol_session_id >= 0 AND protocol_session_id <= 255", name="ck_sessions_valid_protocol_sid"),
            sa.CheckConstraint("driver IN ('sim', 'e22')", name="ck_sessions_valid_driver"),
            sa.CheckConstraint("status IN ('running', 'complete', 'error', 'stopped')", name="ck_sessions_valid_status"),
            sa.CheckConstraint("progress >= 0 AND progress <= 100", name="ck_sessions_valid_progress"),
            sa.ForeignKeyConstraint(["initiated_by_user_id"], ["users.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["target_receiver_node_id"], ["nodes.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("session_uuid"),
        )
    if not _has_index("broadcast_sessions", "ix_broadcast_sessions_session_uuid"):
        op.create_index("ix_broadcast_sessions_session_uuid", "broadcast_sessions", ["session_uuid"], unique=True)
    if not _has_index("broadcast_sessions", "ix_broadcast_sessions_started_at"):
        op.create_index("ix_broadcast_sessions_started_at", "broadcast_sessions", ["started_at"], unique=False)
    if not _has_index("broadcast_sessions", "ix_broadcast_sessions_user_started"):
        op.create_index("ix_broadcast_sessions_user_started", "broadcast_sessions", ["initiated_by_user_id", "started_at"], unique=False)
    if not _has_index("broadcast_sessions", "ix_broadcast_sessions_status"):
        op.create_index("ix_broadcast_sessions_status", "broadcast_sessions", ["status"], unique=False)

    # 5. broadcast_participants
    if "broadcast_participants" not in existing_tables:
        op.create_table(
            "broadcast_participants",
            sa.Column("id", BIGINT_PK, autoincrement=True, nullable=False),
            sa.Column("broadcast_session_id", BIGINT_PK, nullable=False),
            sa.Column("node_id", sa.Integer(), nullable=True),
            sa.Column("ed_index", sa.SmallInteger(), nullable=False),
            sa.Column("role", sa.String(length=16), nullable=False),
            sa.Column("label", sa.String(length=128), nullable=False),
            sa.Column("drop_dl", sa.Float(), nullable=False),
            sa.Column("drop_d2d", sa.Float(), nullable=False),
            sa.Column("final_status", sa.String(length=16), nullable=True),
            sa.Column("d2d_sent", sa.Integer(), nullable=False),
            sa.Column("d2d_heard", sa.Integer(), nullable=False),
            sa.Column("acks_sent", sa.Integer(), nullable=False),
            sa.Column("decoded_batches", sa.Integer(), nullable=False),
            sa.Column("total_batches", sa.Integer(), nullable=False),
            sa.Column("sha_prefix_ok", sa.Boolean(), nullable=True),
            sa.Column("received_file_path", sa.Text(), nullable=True),
            sa.Column("error_summary", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("ed_index >= -1 AND ed_index <= 255", name="ck_participants_valid_ed_index"),
            sa.CheckConstraint("role IN ('source', 'relay', 'receiver')", name="ck_participants_valid_role"),
            sa.CheckConstraint("drop_dl >= 0.0 AND drop_dl <= 1.0", name="ck_participants_valid_drop_dl"),
            sa.CheckConstraint("drop_d2d >= 0.0 AND drop_d2d <= 1.0", name="ck_participants_valid_drop_d2d"),
            sa.ForeignKeyConstraint(["broadcast_session_id"], ["broadcast_sessions.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["node_id"], ["nodes.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("broadcast_session_id", "ed_index", name="uq_participant_session_ed_index"),
        )
    if not _has_index("broadcast_participants", "ix_broadcast_participants_broadcast_session_id"):
        op.create_index("ix_broadcast_participants_broadcast_session_id", "broadcast_participants", ["broadcast_session_id"], unique=False)
    if not _has_index("broadcast_participants", "ix_broadcast_participants_node_id"):
        op.create_index("ix_broadcast_participants_node_id", "broadcast_participants", ["node_id"], unique=False)


def downgrade():
    op.drop_index("ix_broadcast_participants_node_id", table_name="broadcast_participants")
    op.drop_index("ix_broadcast_participants_broadcast_session_id", table_name="broadcast_participants")
    op.drop_table("broadcast_participants")

    op.drop_index("ix_broadcast_sessions_status", table_name="broadcast_sessions")
    op.drop_index("ix_broadcast_sessions_user_started", table_name="broadcast_sessions")
    op.drop_index("ix_broadcast_sessions_started_at", table_name="broadcast_sessions")
    op.drop_index("ix_broadcast_sessions_session_uuid", table_name="broadcast_sessions")
    op.drop_table("broadcast_sessions")

    op.drop_index("ix_nodes_role_enabled", table_name="nodes")
    op.drop_index("ix_nodes_host_port_unique", table_name="nodes")
    op.drop_table("nodes")

    op.drop_index("ix_system_settings_updated_by_user_id", table_name="system_settings")
    op.drop_table("system_settings")

    op.drop_index("ix_users_username", table_name="users")
    op.drop_table("users")

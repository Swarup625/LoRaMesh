"""Database extension, configuration, and SQLAlchemy models for LoRaMesh."""

from .config_store import (
    KEY_ACTIVE_DRIVER,
    KEY_RADIO_PROFILE,
    load_nodes_from_db,
    load_radio_config_from_db,
    save_nodes_to_db,
    save_radio_config_to_db,
)
from .db import (
    build_engine_options,
    db,
    init_database,
    migrate,
    normalize_database_uri,
    resolve_database_uri,
)
from .models import (
    BroadcastParticipant,
    BroadcastSession,
    Node,
    SystemSetting,
    User,
)
from .session_store import (
    compute_file_sha256,
    create_broadcast_session,
    finalize_broadcast_session,
    get_broadcast_history_detail,
    list_broadcast_history,
    recover_stale_running_sessions,
)

__all__ = [
    "db",
    "migrate",
    "init_database",
    "normalize_database_uri",
    "resolve_database_uri",
    "build_engine_options",
    "KEY_ACTIVE_DRIVER",
    "KEY_RADIO_PROFILE",
    "load_nodes_from_db",
    "save_nodes_to_db",
    "load_radio_config_from_db",
    "save_radio_config_to_db",
    "compute_file_sha256",
    "create_broadcast_session",
    "finalize_broadcast_session",
    "get_broadcast_history_detail",
    "list_broadcast_history",
    "recover_stale_running_sessions",
    "User",
    "SystemSetting",
    "Node",
    "BroadcastSession",
    "BroadcastParticipant",
]

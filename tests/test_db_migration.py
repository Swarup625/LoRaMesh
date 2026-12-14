"""DB-2 tests: SQLAlchemy auth operations and idempotent SQLite-to-PostgreSQL user migration."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sqlalchemy.exc import IntegrityError, OperationalError
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import app as app_module  # noqa: E402
import auth  # noqa: E402
from database import (  # noqa: E402
    load_nodes_from_db,
    load_radio_config_from_db,
    save_nodes_to_db,
    save_radio_config_to_db,
)
from lora_config import build_runtime_config  # noqa: E402
from scripts.migrate_sqlite_to_pg import (  # noqa: E402
    MigrationConflictError,
    main as migrate_cli_main,
    migrate_nodes_json,
    migrate_runtime_config_json,
    migrate_users,
    redact_credentials,
    verify_nodes_migration,
    verify_runtime_config_migration,
    verify_user_migration,
)


def _create_legacy_sqlite_users_db(path):
    """Build a legacy 6-column users.db (exact pre-DB-2 schema, without updated_at)."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'source', 'receiver')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        rows = [
            (1, "legacy_admin", generate_password_hash("AdminPass123"), "admin", 1, "2026-01-10T10:00:00+00:00"),
            (5, "legacy_source", generate_password_hash("SourcePass123"), "source", 1, "2026-01-11T11:00:00+00:00"),
            (9, "legacy_rx_off", generate_password_hash("ReceiverPass123"), "receiver", 0, "2026-01-12T12:00:00+00:00"),
        ]
        conn.executemany(
            "INSERT INTO users (id, username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()


class DB2AuthAndMigrationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.legacy_db = os.path.join(self.tmpdir.name, "legacy_users.db")
        self.target_db = os.path.join(self.tmpdir.name, "target_orm.db")
        self.target_uri = f"sqlite:///{self.target_db}"
        _create_legacy_sqlite_users_db(self.legacy_db)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_idempotent_user_migration_preserves_ids_hashes_roles_and_authenticates(self):
        with open(self.legacy_db, "rb") as fh:
            before_bytes = fh.read()

        # First migration run
        res1 = migrate_users(self.legacy_db, self.target_uri)
        self.assertEqual(res1["created"], 3)
        self.assertEqual(res1["skipped"], 0)
        self.assertEqual(res1["source_count"], 3)
        self.assertEqual(res1["target_count"], 3)
        self.assertTrue(res1["verified"])
        self.assertEqual(res1["mismatches"], [])

        # Source SQLite file was never modified (strictly read-only)
        with open(self.legacy_db, "rb") as fh:
            self.assertEqual(fh.read(), before_bytes)

        # Second migration run is idempotent (0 created, 3 skipped)
        res2 = migrate_users(self.legacy_db, self.target_uri)
        self.assertEqual(res2["created"], 0)
        self.assertEqual(res2["skipped"], 3)
        self.assertTrue(res2["verified"])

        # Migrated users authenticate with original passwords via SQLAlchemy auth.py
        adm = auth.authenticate_user("legacy_admin", "AdminPass123", db_path=self.target_uri)
        self.assertEqual(adm, {"id": 1, "username": "legacy_admin", "role": "admin"})

        src = auth.authenticate_user("legacy_source", "SourcePass123", db_path=self.target_uri)
        self.assertEqual(src, {"id": 5, "username": "legacy_source", "role": "source"})

        # Disabled user remains disabled after migration
        self.assertIsNone(auth.authenticate_user("legacy_rx_off", "ReceiverPass123", db_path=self.target_uri))
        rx_rec = auth.get_user_record(9, db_path=self.target_uri)
        self.assertEqual(rx_rec["username"], "legacy_rx_off")
        self.assertIs(rx_rec["is_active"], False)
        self.assertEqual(rx_rec["created_at"], "2026-01-12T12:00:00")

    def test_migration_detects_conflicting_existing_target_record(self):
        # Create a conflicting user with id=1 in target DB before migration
        auth.create_user("different_admin", "DifferentPass123", "admin", db_path=self.target_uri)
        with self.assertRaises(MigrationConflictError):
            migrate_users(self.legacy_db, self.target_uri)

        ver = verify_user_migration(self.legacy_db, self.target_uri)
        self.assertFalse(ver["verified"])
        self.assertTrue(len(ver["mismatches"]) >= 1)

    def test_auth_sqlalchemy_reads_legacy_6_column_sqlite_without_modifying_schema(self):
        # Existing legacy 6-column users.db must remain readable via SQLAlchemy auth.py
        adm = auth.authenticate_user("legacy_admin", "AdminPass123", db_path=self.legacy_db)
        self.assertEqual(adm, {"id": 1, "username": "legacy_admin", "role": "admin"})
        self.assertTrue(auth.has_admin(db_path=self.legacy_db))
        users = auth.list_users(db_path=self.legacy_db)
        self.assertEqual([u["id"] for u in users], [1, 5, 9])

    def test_sqlalchemy_auth_enforces_last_admin_and_self_protection(self):
        adm = auth.create_user("sole_admin", "AdminSecret123", "admin", db_path=self.target_uri)
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(adm["id"], actor_id=adm["id"], is_active=False, db_path=self.target_uri)
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(adm["id"], actor_id=999, is_active=False, db_path=self.target_uri)
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(adm["id"], actor_id=999, role="source", db_path=self.target_uri)

    def test_idempotent_nodes_and_runtime_config_json_migration(self):
        nodes_json = os.path.join(self.tmpdir.name, "nodes.json")
        sample_nodes = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Relay 0", "host": "127.0.0.1", "port": 5001, "enabled": True, "drop_dl": 0.15, "drop_d2d": 0.05},
                {"id": 2, "role": "receiver", "label": "RX 2", "host": "127.0.0.1", "port": 5003, "enabled": True, "drop_dl": 0.3},
            ],
        }
        with open(nodes_json, "w", encoding="utf-8") as fh:
            json.dump(sample_nodes, fh, indent=2)
        with open(nodes_json, "rb") as fh:
            nodes_bytes_before = fh.read()

        # First migration run
        r1 = migrate_nodes_json(nodes_json, self.target_uri)
        self.assertEqual(r1["created"], 2)
        self.assertEqual(r1["skipped"], 0)
        self.assertTrue(r1["verified"])
        self.assertEqual(r1["mismatches"], [])

        # Source nodes.json untouched
        with open(nodes_json, "rb") as fh:
            self.assertEqual(fh.read(), nodes_bytes_before)

        # Second migration run is idempotent
        r2 = migrate_nodes_json(nodes_json, self.target_uri)
        self.assertEqual(r2["created"], 0)
        self.assertEqual(r2["skipped"], 2)
        self.assertTrue(r2["verified"])

        # Loaded config matches exactly
        loaded = load_nodes_from_db(db_uri=self.target_uri)
        self.assertEqual(loaded["driver"], "sim")
        self.assertEqual(len(loaded["nodes"]), 2)
        self.assertEqual(loaded["nodes"][0]["drop_dl"], 0.15)
        self.assertEqual(loaded["nodes"][0]["drop_d2d"], 0.05)
        self.assertEqual(loaded["nodes"][1]["drop_dl"], 0.3)

        # Runtime config migration is idempotent and verified
        rt_path = os.path.join(self.tmpdir.name, "runtime_config.json")
        rt_cfg = build_runtime_config({"freq_band": "EU868", "duty_cycle": 5.0, "driver": "sim"})
        with open(rt_path, "w", encoding="utf-8") as fh:
            json.dump(rt_cfg, fh, indent=2)

        c1 = migrate_runtime_config_json(rt_path, self.target_uri)
        self.assertEqual(c1["created"], 1)
        self.assertTrue(c1["verified"])
        c2 = migrate_runtime_config_json(rt_path, self.target_uri)
        self.assertEqual(c2["created"], 0)
        self.assertEqual(c2["skipped"], 1)
        self.assertTrue(c2["verified"])
        self.assertEqual(load_radio_config_from_db(db_uri=self.target_uri), rt_cfg)

    def test_node_persistence_port_swap_and_atomic_rollback(self):
        initial = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "R0", "host": "127.0.0.1", "port": 5001, "enabled": True},
                {"id": 2, "role": "receiver", "label": "RX", "host": "127.0.0.1", "port": 5003, "enabled": True},
            ],
        }
        save_nodes_to_db(initial, db_uri=self.target_uri)

        # Port swap between Node 0 and Node 2 + add Node 3 succeeds atomically
        swapped = {
            "driver": "e22",
            "nodes": [
                {"id": 0, "role": "relay", "label": "R0-Swapped", "host": "127.0.0.1", "port": 5003, "enabled": True, "drop_dl": 0.2},
                {"id": 2, "role": "receiver", "label": "RX-Swapped", "host": "127.0.0.1", "port": 5001, "enabled": True},
                {"id": 3, "role": "relay", "label": "R3", "host": "127.0.0.1", "port": 5004, "enabled": False},
            ],
        }
        save_nodes_to_db(swapped, db_uri=self.target_uri)
        reloaded = load_nodes_from_db(db_uri=self.target_uri)
        self.assertEqual(reloaded["driver"], "e22")
        self.assertEqual([n["id"] for n in reloaded["nodes"]], [0, 2, 3])
        self.assertEqual(reloaded["nodes"][0]["port"], 5003)
        self.assertEqual(reloaded["nodes"][1]["port"], 5001)

        # Invalid duplicate endpoint rolls back completely, preserving previous state
        broken = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Bad1", "host": "127.0.0.1", "port": 5001, "enabled": True},
                {"id": 2, "role": "receiver", "label": "Bad2", "host": "127.0.0.1", "port": 5001, "enabled": True},
            ],
        }
        with self.assertRaises(IntegrityError):
            save_nodes_to_db(broken, db_uri=self.target_uri)
        after_fail = load_nodes_from_db(db_uri=self.target_uri)
        self.assertEqual(after_fail["driver"], "e22")
        self.assertEqual([n["id"] for n in after_fail["nodes"]], [0, 2, 3])

        # Radio config save + reload persists cleanly
        cfg = build_runtime_config({"freq_band": "US915", "tx_power": 17, "duty_cycle": 8.0, "driver": "sim"})
        save_radio_config_to_db(cfg, db_uri=self.target_uri)
        self.assertEqual(load_radio_config_from_db(db_uri=self.target_uri), cfg)

    def test_update_nodes_db_failure_returns_503_without_mutating_orch(self):
        old_db = app_module.app.config["AUTH_DB_PATH"]
        old_nodes = dict(app_module.ORCH.nodes_cfg)
        try:
            app_module.app.config["AUTH_DB_PATH"] = self.target_db
            app_module.app.config["TESTING"] = True
            auth.create_user("db3_admin", "AdminSecret123", "admin", db_path=self.target_db)

            c = app_module.app.test_client()
            import re
            login_html = c.get("/login").get_data(as_text=True)
            tok = re.search(r"name=.csrf_token. value=.([^'\"]+)", login_html).group(1)
            self.assertEqual(
                c.post("/login", data={"username": "db3_admin", "password": "AdminSecret123", "csrf_token": tok}).status_code,
                302,
            )
            adm_html = c.get("/admin").get_data(as_text=True)
            adm_tok = re.search(r"name=.csrf-token. content=.([^'\"]+)", adm_html).group(1)

            with patch("app.save_nodes_to_db", side_effect=OperationalError("UPDATE", {}, Exception("pg down"))):
                r = c.put(
                    "/api/nodes",
                    json={
                        "driver": "sim",
                        "nodes": [{"id": 9, "role": "receiver", "host": "127.0.0.1", "port": 5009, "enabled": True}],
                    },
                    headers={"X-CSRFToken": adm_tok},
                )
            self.assertEqual(r.status_code, 503)
            self.assertNotIn("pg down", r.get_data(as_text=True))
            self.assertEqual(app_module.ORCH.nodes_cfg, old_nodes)
        finally:
            app_module.ORCH.nodes_cfg = old_nodes
            app_module.app.config["AUTH_DB_PATH"] = old_db

    def test_verify_runtime_config_and_credential_redaction(self):
        # 1. Credential redaction removes URL and key=value passwords
        raw = "connection failed for postgresql+psycopg://loramesh:MyUltraSecret99@127.0.0.1:5432/loramesh password=OtherSecret"
        redacted = redact_credentials(raw)
        self.assertNotIn("MyUltraSecret99", redacted)
        self.assertNotIn("OtherSecret", redacted)
        self.assertIn("://***:***@", redacted)

        # 2. verify_runtime_config_migration checks missing, matching, and mismatched states
        rt_path = os.path.join(self.tmpdir.name, "rt_check.json")
        self.assertEqual(verify_runtime_config_migration(rt_path, self.target_uri)["status"], "missing_source")

        rt_cfg = build_runtime_config({"freq_band": "IN865", "duty_cycle": 5.0, "driver": "sim"})
        with open(rt_path, "w", encoding="utf-8") as fh:
            json.dump(rt_cfg, fh)

        migrate_runtime_config_json(rt_path, self.target_uri)
        v_ok = verify_runtime_config_migration(rt_path, self.target_uri)
        self.assertTrue(v_ok["verified"])
        self.assertEqual(v_ok["mismatches"], [])

        # Tamper source file -> verification catches mismatch
        rt_cfg_other = build_runtime_config({"freq_band": "EU868", "duty_cycle": 5.0, "driver": "sim"})
        with open(rt_path, "w", encoding="utf-8") as fh:
            json.dump(rt_cfg_other, fh)
        v_bad = verify_runtime_config_migration(rt_path, self.target_uri)
        self.assertFalse(v_bad["verified"])
        self.assertTrue(len(v_bad["mismatches"]) >= 1)

        # 3. CLI --verify-only --include-config returns 0 when all 3 match
        with open(rt_path, "w", encoding="utf-8") as fh:
            json.dump(rt_cfg, fh)
        nodes_json = os.path.join(self.tmpdir.name, "nodes_cli.json")
        with open(nodes_json, "w", encoding="utf-8") as fh:
            json.dump(
                {"driver": "sim", "nodes": [{"id": 2, "role": "receiver", "label": "RX", "host": "127.0.0.1", "port": 5003, "enabled": True}]},
                fh,
            )
        migrate_users(self.legacy_db, self.target_uri)
        migrate_nodes_json(nodes_json, self.target_uri)
        rc = migrate_cli_main([
            "--sqlite-path", self.legacy_db,
            "--nodes-json", nodes_json,
            "--runtime-config", rt_path,
            "--include-config",
            "--verify-only",
            "--database-url", self.target_uri,
        ])
        self.assertEqual(rc, 0)

    def test_migration_script_direct_execution_loads_dotenv_with_env_precedence(self):
        migrate_users(self.legacy_db, self.target_uri)
        dotenv_file = os.path.join(self.tmpdir.name, ".env.migrate")
        with open(dotenv_file, "w", encoding="utf-8") as fh:
            fh.write(f"DATABASE_URL={self.target_uri}\n")

        script_path = os.path.join(BASE_DIR, "scripts", "migrate_sqlite_to_pg.py")

        # 1. Direct execution without --database-url or env DATABASE_URL picks up .env
        env1 = dict(os.environ)
        env1.pop("DATABASE_URL", None)
        env1["LORA_DOTENV_PATH"] = dotenv_file
        p1 = subprocess.run(
            [sys.executable, script_path, "--sqlite-path", self.legacy_db, "--verify-only"],
            cwd=BASE_DIR,
            env=env1,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(p1.returncode, 0, f"Script .env execution failed:\n{p1.stdout}\n{p1.stderr}")
        self.assertIn("verified=True", p1.stdout)

        # 2. Existing DATABASE_URL env var takes precedence over .env (using an empty target DB -> verified=False)
        empty_target_uri = f"sqlite:///{os.path.join(self.tmpdir.name, 'empty_target.db')}"
        # Initialize empty schema on empty_target_uri without users
        from database.models import User as _UserModel
        from sqlalchemy import create_engine as _ce
        _eng = _ce(empty_target_uri)
        _UserModel.__table__.create(bind=_eng, checkfirst=True)
        _eng.dispose()

        env2 = dict(os.environ)
        env2["DATABASE_URL"] = empty_target_uri
        env2["LORA_DOTENV_PATH"] = dotenv_file
        p2 = subprocess.run(
            [sys.executable, script_path, "--sqlite-path", self.legacy_db, "--verify-only"],
            cwd=BASE_DIR,
            env=env2,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(p2.returncode, 1, f"Expected env precedence mismatch, got:\n{p2.stdout}\n{p2.stderr}")
        self.assertIn("target=0 verified=False", p2.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

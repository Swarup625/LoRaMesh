"""DB-1 tests: SQLAlchemy/Migrate foundation, PostgreSQL config, models, constraints, indexes, and 503 handling."""

import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from flask import Flask
from flask_migrate import downgrade as fm_downgrade, upgrade as fm_upgrade
from sqlalchemy import inspect as sa_inspect, text
from sqlalchemy.exc import IntegrityError, OperationalError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
from database import (  # noqa: E402
    BroadcastParticipant,
    BroadcastSession,
    Node,
    SystemSetting,
    User,
    build_engine_options,
    db,
    init_database,
    normalize_database_uri,
    resolve_database_uri,
)


class DatabaseFoundationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.tmpdir.name, "test_orm.db")
        self.test_app = Flask(__name__)
        self.test_app.config["TESTING"] = True
        init_database(self.test_app, database_uri=f"sqlite:///{self.db_file}")
        with self.test_app.app_context():
            db.create_all()

    def tearDown(self):
        with self.test_app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()
        self.tmpdir.cleanup()

    def test_database_url_normalization_and_pooling_options(self):
        self.assertEqual(
            normalize_database_uri("postgres://user:pass@localhost:5432/loramesh"),
            "postgresql+psycopg://user:pass@localhost:5432/loramesh",
        )
        self.assertEqual(
            normalize_database_uri("postgresql://user:pass@127.0.0.1:5432/loramesh"),
            "postgresql+psycopg://user:pass@127.0.0.1:5432/loramesh",
        )
        self.assertEqual(
            normalize_database_uri("sqlite:///test.db"),
            "sqlite:///test.db",
        )

        with patch.dict(os.environ, {"DATABASE_URL": "postgresql://u:p@127.0.0.1:5432/loramesh"}):
            resolved = resolve_database_uri({"TESTING": False})
            self.assertEqual(resolved, "postgresql+psycopg://u:p@127.0.0.1:5432/loramesh")

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DATABASE_URL", None)
            self.assertEqual(resolve_database_uri({"TESTING": True}), "sqlite:///:memory:")

        pg_opts = build_engine_options("postgresql+psycopg://u:p@127.0.0.1:5432/loramesh")
        self.assertTrue(pg_opts["pool_pre_ping"])
        self.assertEqual(pg_opts["pool_recycle"], 300)
        self.assertEqual(pg_opts["pool_size"], 5)
        self.assertEqual(pg_opts["max_overflow"], 10)
        self.assertEqual(pg_opts["connect_args"]["connect_timeout"], 5)

        sq_opts = build_engine_options("sqlite:///:memory:")
        self.assertTrue(sq_opts["pool_pre_ping"])
        self.assertNotIn("pool_size", sq_opts)

    def test_models_relationships_and_indexes(self):
        with self.test_app.app_context():
            insp = sa_inspect(db.engine)
            tables = set(insp.get_table_names())
            self.assertEqual(
                tables,
                {"users", "system_settings", "nodes", "broadcast_sessions", "broadcast_participants"},
            )

            # Verify key indexes exist (including expression-based unique index on lower(host), port)
            model_node_idx = {ix.name for ix in Node.__table__.indexes}
            self.assertIn("ix_nodes_host_port_unique", model_node_idx)
            self.assertIn("ix_nodes_role_enabled", model_node_idx)
            db_node_idx = {
                row[0]
                for row in db.session.execute(
                    text("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='nodes'")
                )
            }
            self.assertIn("ix_nodes_host_port_unique", db_node_idx)
            self.assertIn("ix_nodes_role_enabled", db_node_idx)

            sess_idx = {ix["name"] for ix in insp.get_indexes("broadcast_sessions")}
            self.assertIn("ix_broadcast_sessions_started_at", sess_idx)
            self.assertIn("ix_broadcast_sessions_user_started", sess_idx)
            self.assertIn("ix_broadcast_sessions_status", sess_idx)

            # Create User, SystemSetting, Nodes, BroadcastSession, and BroadcastParticipants
            u = User(username="admin_db1", password_hash="scrypt:32768:8:1$fake$hash", role="admin")
            db.session.add(u)
            db.session.flush()

            setting = SystemSetting(key="active_driver", value_json={"driver": "sim"}, updated_by=u)
            n_rel = Node(id=0, role="relay", label="Relay 0", host="127.0.0.1", port=5001, enabled=True, drop_dl=0.1, drop_d2d=0.05)
            n_rx = Node(id=2, role="receiver", label="RX 2", host="127.0.0.1", port=5003, enabled=True, drop_dl=0.3)
            db.session.add_all([setting, n_rel, n_rx])
            db.session.flush()

            sess = BroadcastSession(
                protocol_session_id=42,
                driver="sim",
                initiated_by=u,
                initiated_by_username=u.username,
                target_receiver=n_rx,
                target_receiver_label=n_rx.label,
                original_filename="firmware.bin",
                stored_file_path="/tmp/firmware.bin",
                file_bytes=1024,
                file_sha256="a" * 64,
                radio_config_json={"protocol": {"N_ED": 2}},
                status="complete",
                phase="COMPLETE",
                progress=100,
                acks=2,
                total_acks=2,
            )
            db.session.add(sess)
            db.session.flush()

            p0 = BroadcastParticipant(
                session=sess,
                node=n_rel,
                ed_index=0,
                role="relay",
                label=n_rel.label,
                drop_dl=0.1,
                drop_d2d=0.05,
                final_status="complete",
                d2d_sent=2,
                d2d_heard=1,
            )
            p1 = BroadcastParticipant(
                session=sess,
                node=n_rx,
                ed_index=1,
                role="receiver",
                label=n_rx.label,
                drop_dl=0.3,
                final_status="complete",
                acks_sent=1,
                decoded_batches=1,
                total_batches=1,
                sha_prefix_ok=True,
            )
            db.session.add_all([p0, p1])
            db.session.commit()

            # Verify relationships and public serialization
            fetched_user = db.session.get(User, u.id)
            self.assertEqual(len(fetched_user.broadcast_sessions), 1)
            self.assertEqual(len(fetched_user.updated_settings), 1)
            pub = fetched_user.to_public_dict()
            self.assertNotIn("password_hash", pub)
            self.assertEqual(pub["username"], "admin_db1")
            self.assertIsNotNone(fetched_user.created_at)
            self.assertIsNotNone(fetched_user.updated_at)

            fetched_sess = db.session.get(BroadcastSession, sess.id)
            self.assertEqual(len(fetched_sess.participants), 2)
            self.assertEqual(fetched_sess.target_receiver.id, 2)
            self.assertIs(fetched_sess.participants[1].sha_prefix_ok, True)

    def test_constraints_reject_invalid_values(self):
        with self.test_app.app_context():
            # Invalid user role
            db.session.add(User(username="bad_role", password_hash="hash", role="superuser"))
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

            # Duplicate username
            db.session.add(User(username="dup_user", password_hash="hash", role="source"))
            db.session.commit()
            db.session.add(User(username="dup_user", password_hash="hash2", role="receiver"))
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

            # Invalid node port (<1024)
            db.session.add(Node(id=10, role="relay", label="Bad Port", host="127.0.0.1", port=80))
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

            # Invalid node drop_dl (>1.0)
            db.session.add(Node(id=11, role="relay", label="Bad Loss", host="127.0.0.1", port=5011, drop_dl=1.5))
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

            # Duplicate case-insensitive (host, port)
            db.session.add(Node(id=12, role="relay", label="N1", host="Pi-Node.Local", port=5020))
            db.session.commit()
            db.session.add(Node(id=13, role="receiver", label="N2", host="pi-node.local", port=5020))
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

            # Duplicate (broadcast_session_id, ed_index)
            sess = BroadcastSession(
                protocol_session_id=1,
                driver="sim",
                original_filename="a.bin",
                radio_config_json={},
            )
            db.session.add(sess)
            db.session.flush()
            db.session.add(BroadcastParticipant(session=sess, ed_index=0, role="relay", label="R0"))
            db.session.commit()
            db.session.add(BroadcastParticipant(session=sess, ed_index=0, role="receiver", label="RX"))
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

    def test_database_unavailable_handler_returns_clean_503_without_leaking_credentials(self):
        @self.test_app.get("/api/test-db-fail")
        def _api_fail():
            raise OperationalError(
                "SELECT 1",
                {},
                Exception("FATAL: password authentication failed for user 'secret_user' at postgresql://secret_user:SuperSecretPass@127.0.0.1:5432/loramesh"),
            )

        @self.test_app.get("/page-db-fail")
        def _page_fail():
            raise OperationalError("SELECT 1", {}, Exception("SuperSecretPass"))

        client = self.test_app.test_client()
        r_api = client.get("/api/test-db-fail")
        self.assertEqual(r_api.status_code, 503)
        self.assertIn("Database temporarily unavailable", r_api.json["error"])
        self.assertNotIn("SuperSecretPass", r_api.get_data(as_text=True))
        self.assertNotIn("secret_user", r_api.get_data(as_text=True))

        r_page = client.get("/page-db-fail")
        self.assertEqual(r_page.status_code, 503)
        self.assertIn("503", r_page.get_data(as_text=True))
        self.assertNotIn("SuperSecretPass", r_page.get_data(as_text=True))

    def test_main_app_has_sqlalchemy_and_migrate_initialized(self):
        self.assertIn("sqlalchemy", app_module.app.extensions)
        self.assertIn("migrate", app_module.app.extensions)
        self.assertIs(app_module.app.config["SQLALCHEMY_TRACK_MODIFICATIONS"], False)

    def test_alembic_initial_migration_upgrade_and_downgrade(self):
        mig_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")
        self.assertTrue(os.path.isdir(mig_dir))
        fresh_db = os.path.join(self.tmpdir.name, "alembic_check.db")
        mig_app = Flask(__name__)
        mig_app.config["TESTING"] = True
        init_database(mig_app, database_uri=f"sqlite:///{fresh_db}")
        try:
            with mig_app.app_context():
                fm_upgrade(directory=mig_dir)
                insp = sa_inspect(db.engine)
                tables = set(insp.get_table_names())
                self.assertTrue(
                    {"users", "system_settings", "nodes", "broadcast_sessions", "broadcast_participants", "alembic_version"}
                    <= tables
                )
                idx_names = {
                    row[0]
                    for row in db.session.execute(
                        text("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='nodes'")
                    )
                }
                self.assertIn("ix_nodes_host_port_unique", idx_names)

                fm_downgrade(directory=mig_dir, revision="base")
                tables_after = set(sa_inspect(db.engine).get_table_names())
                self.assertNotIn("users", tables_after)
                self.assertNotIn("nodes", tables_after)
                self.assertNotIn("broadcast_sessions", tables_after)
        finally:
            with mig_app.app_context():
                db.session.remove()
                db.engine.dispose()

    def test_app_import_succeeds_safely_when_postgresql_is_unavailable(self):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["DATABASE_URL"] = "postgresql+psycopg://baduser:TopSecretPass@127.0.0.1:1/loramesh"
        proc = subprocess.run(
            [sys.executable, "-c", "import app; print('IMPORT_OK', app.app.config['SQLALCHEMY_DATABASE_URI'].startswith('postgresql+psycopg://'))"],
            cwd=base_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"Import crashed when PG unavailable:\n{proc.stderr}")
        self.assertIn("IMPORT_OK True", proc.stdout)
        self.assertNotIn("TopSecretPass", proc.stdout)
        self.assertNotIn("TopSecretPass", proc.stderr)

    def test_postgresql_never_triggers_table_create_on_import_or_outside_app_context(self):
        # 1. Importing app.py with a PostgreSQL DATABASE_URL must never call Table.create()
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["DATABASE_URL"] = "postgresql+psycopg://baduser:TopSecretPass@127.0.0.1:1/loramesh"
        probe_code = (
            "import sqlalchemy\n"
            "def _forbid(*a, **kw):\n"
            "    raise AssertionError('Table.create must never run on PostgreSQL')\n"
            "sqlalchemy.Table.create = _forbid\n"
            "import app\n"
            "app.ORCH.reload_nodes_cfg()\n"
            "print('NO_PG_DDL_OK')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=base_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"PostgreSQL DDL triggered during import:\n{proc.stderr}")
        self.assertIn("NO_PG_DDL_OK", proc.stdout)

        # 2. Direct calls outside app context with a PostgreSQL URI never invoke Table.create()
        import auth as auth_mod
        from database import load_nodes_from_db, recover_stale_running_sessions

        pg_uri = "postgresql+psycopg://user:pass@127.0.0.1:1/loramesh"
        with patch("sqlalchemy.Table.create", side_effect=AssertionError("PG DDL forbidden")):
            for fn, kw in (
                (load_nodes_from_db, {"db_uri": pg_uri}),
                (auth_mod.has_admin, {"db_path": pg_uri}),
                (recover_stale_running_sessions, {"db_uri": pg_uri}),
            ):
                with self.assertRaises(OperationalError):
                    fn(**kw)

    def test_dotenv_loaded_before_sqlalchemy_init_and_env_takes_precedence(self):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        dotenv_file = os.path.join(self.tmpdir.name, ".env.test")
        with open(dotenv_file, "w", encoding="utf-8") as fh:
            fh.write("DATABASE_URL=postgresql://dotenv_user:DotenvSecret@127.0.0.1:1/loramesh_dotenv\n")

        # 1. With DATABASE_URL unset in environment, app.py loads .env before init_database() / SQLAlchemy init
        env1 = dict(os.environ)
        env1.pop("DATABASE_URL", None)
        env1["LORA_DOTENV_PATH"] = dotenv_file
        probe1 = (
            "import app\n"
            "from database import db\n"
            "with app.app.app_context():\n"
            "    eng_url = str(db.engine.url.render_as_string(hide_password=False))\n"
            "print('CFG_URI=' + app.app.config['SQLALCHEMY_DATABASE_URI'])\n"
            "print('ENG_URI=' + eng_url)\n"
        )
        p1 = subprocess.run(
            [sys.executable, "-c", probe1],
            cwd=base_dir,
            env=env1,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(p1.returncode, 0, f".env import failed:\n{p1.stderr}")
        self.assertIn("CFG_URI=postgresql+psycopg://dotenv_user:DotenvSecret@127.0.0.1:1/loramesh_dotenv", p1.stdout)
        self.assertIn("ENG_URI=postgresql+psycopg://dotenv_user:DotenvSecret@127.0.0.1:1/loramesh_dotenv", p1.stdout)

        # 2. Explicit DATABASE_URL environment variable overrides .env value
        env2 = dict(os.environ)
        env2["DATABASE_URL"] = "postgresql://env_user:EnvSecret@127.0.0.1:1/loramesh_env"
        env2["LORA_DOTENV_PATH"] = dotenv_file
        p2 = subprocess.run(
            [sys.executable, "-c", probe1],
            cwd=base_dir,
            env=env2,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(p2.returncode, 0, f"env precedence import failed:\n{p2.stderr}")
        self.assertIn("CFG_URI=postgresql+psycopg://env_user:EnvSecret@127.0.0.1:1/loramesh_env", p2.stdout)
        self.assertIn("ENG_URI=postgresql+psycopg://env_user:EnvSecret@127.0.0.1:1/loramesh_env", p2.stdout)
        self.assertNotIn("loramesh_dotenv", p2.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

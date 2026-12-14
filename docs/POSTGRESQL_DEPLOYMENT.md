# LoRaMesh PostgreSQL Deployment Guide (Windows)

This guide covers setting up PostgreSQL locally on Windows for **LoRaMesh**, applying Flask-Migrate/Alembic schema migrations, migrating existing SQLite/JSON data safely, and running backups and restores.

## 1. Prerequisites
- PostgreSQL 15+ installed locally on Windows (`psql`, `pg_dump`, `pg_restore` on `PATH`).
- Python virtual environment (`.venv`) with dependencies installed:
  ```powershell
  cd "D:\Trupti_programming\AI\LoRa D2D\LoRaMesh"
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
  ```

## 2. Create Dedicated PostgreSQL Role and Database
Never use the `postgres` superuser for the Flask app, and never hardcode passwords in source code.

```powershell
psql -U postgres -h 127.0.0.1 -c "CREATE ROLE loramesh WITH LOGIN PASSWORD '<STRONG_PASSWORD>';"
psql -U postgres -h 127.0.0.1 -c "CREATE DATABASE loramesh OWNER loramesh ENCODING 'UTF8';"
```

## 3. Configure Environment Variables (PowerShell 5.1)
```powershell
cd "D:\Trupti_programming\AI\LoRa D2D\LoRaMesh"
$env:FLASK_APP = "app.py"
$env:DATABASE_URL = "postgresql+psycopg://loramesh:<STRONG_PASSWORD>@127.0.0.1:5432/loramesh"
# Optional: set LORA_SECRET_KEY to a 64-char hex secret (otherwise .flask_secret is used)
```

> **Security:** Keep credentials in environment variables or an untracked `.env` file (ignored by `.gitignore`). Never commit database passwords.

## 4. Apply Schema Migrations (Flask-Migrate / Alembic)
```powershell
.\.venv\Scripts\flask.exe db upgrade
```
This creates all 5 tables (`users`, `system_settings`, `nodes`, `broadcast_sessions`, `broadcast_participants`) with all constraints, foreign keys, and indexes (including the case-insensitive unique `(lower(host), port)` index on `nodes`).

## 5. Migrate Existing Data (Idempotent & Read-Only Source)
`users.db`, `nodes.json`, and `runtime_config.json` are opened strictly read-only and preserved untouched as backups.

```powershell
# Migrate users.db, nodes.json, and runtime_config.json (if present):
.\.venv\Scripts\python.exe scripts\migrate_sqlite_to_pg.py --include-config

# Re-run verification only:
.\.venv\Scripts\python.exe scripts\migrate_sqlite_to_pg.py --include-config --verify-only
```
- Preserves exact `users.id`, `username`, Werkzeug `scrypt` `password_hash`, `role`, `is_active`, and `created_at`, and synchronizes `users_id_seq`.
- Preserves exact node IDs, roles, labels, hosts, ports, enabled flags, and per-node `drop_dl` / `drop_d2d` settings.
- Safe to re-run (skips identical already-migrated rows; aborts on conflicts without overwriting).

## 6. Start the Application
```powershell
.\.venv\Scripts\python.exe app.py
```
- If PostgreSQL is temporarily unreachable, the app starts safely and returns HTTP `503` without exposing connection strings or credentials.
- Demo Mode (`/demo/login/*`, `/api/demo/*`, `/guest/*`) stays 100% in-memory and never touches PostgreSQL.
- Uploaded and received files remain on the local filesystem (`uploads/`, `agent_data/`).

## 7. Backup and Restore
### Backup PostgreSQL
```powershell
New-Item -ItemType Directory -Force -Path backups | Out-Null
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
pg_dump -U loramesh -h 127.0.0.1 -F c -f "backups\loramesh_$stamp.dump" loramesh
```

### Restore PostgreSQL
```powershell
# Stop app.py first, then restore:
pg_restore -U loramesh -h 127.0.0.1 -d loramesh --clean --if-exists "backups\loramesh_<STAMP>.dump"
```

### Filesystem Assets to Back Up Separately
- `.flask_secret` (or `LORA_SECRET_KEY`)
- `uploads/` and `agent_data/`
- Archived `users.db` and `nodes.json` until PostgreSQL cutover is verified

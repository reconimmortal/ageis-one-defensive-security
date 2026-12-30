# AEGIS ONE — Operational Runbook

## 1. Prerequisites & Configuration
- Python 3.12+ (`.venv`) with `pip install -r requirements.lock.txt`
- Node.js 22+ (`frontend/`) with `npm ci`
- Copy `.env.example` to `.env` and set a 64+ character `AEGIS_SECRET_KEY`.
- For SQLite development, set `DATABASE_URL_OVERRIDE=sqlite+aiosqlite:///./aegis_one_clean_dev.db` (or omit to default to `aegis_one_dev.db` when `POSTGRES_PASSWORD` is unset).

## 2. Database Schema Initialization & Admin Bootstrap
Apply migrations (e.g., IAM `0010` and Audit `0011`) and bootstrap the initial Platform Owner:
```powershell
python -c "import asyncio; from backend.app.db.session import engine; from backend.app.db.migrations.manager import migration_manager; asyncio.run(migration_manager.apply_phase10b_migration(engine)); asyncio.run(migration_manager.apply_phase11_audit_migration(engine))"
python -m backend.app.cli bootstrap_admin
```
(`bootstrap_admin` reads `AEGIS_BOOTSTRAP_ADMIN_EMAIL` and `AEGIS_BOOTSTRAP_ADMIN_PASSWORD` from the environment.)

## 3. Starting Services
**Backend:**
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
**Frontend (development):**
```powershell
cd frontend
npm run dev
```

## 4. Health & Readiness Checks
- **Liveness:** `GET http://127.0.0.1:8000/healthz/liveness` → `200 OK` (`status: "alive"`)
- **Readiness:** `GET http://127.0.0.1:8000/healthz/readiness` → `200 OK` (`database: "connected"`), or `503` if DB is unreachable
- **Detailed Health:** `GET http://127.0.0.1:8000/api/v1/health` → `200 OK` (`human_in_the_loop_gate: "active"`)

# AEGIS ONE — Disposable Live Lab Setup Guide

This guide provides exact commands to enable Docker Desktop, PostgreSQL 16, and Redis in an **elevated PowerShell** session **without touching `aegis_one_db`, `aegis_one_dev.db`, `.env`, or production data**.

---

## 1. Host Prerequisites (Elevated PowerShell)

```powershell
# Check WSL2 status
wsl --status

# Option A: Install Docker Desktop
winget install -e --id Docker.DockerDesktop

# Option B: Install PostgreSQL 16 directly
winget install -e --id PostgreSQL.PostgreSQL.16
```

---

## 2. Start Disposable PostgreSQL 16 & Redis (Docker)

```powershell
# Disposable PostgreSQL 16 container on an isolated port (55432)
docker run -d --name aegis-test-pg16 `
  -e POSTGRES_DB=aegis_rls_test `
  -e POSTGRES_USER=aegis_test_admin `
  -e POSTGRES_PASSWORD=ChangeMeTempOnly123! `
  -p 127.0.0.1:55432:5432 `
  postgres:16

# Disposable Redis container on an isolated port (56379)
docker run -d --name aegis-test-redis `
  -p 127.0.0.1:56379:6379 `
  redis:7-alpine
```

---

## 3. Run Isolated PostgreSQL 16 RLS Verification

```powershell
# Run RLS & PG16 session recovery tests against the disposable database ONLY
$env:DATABASE_URL_OVERRIDE = "postgresql+asyncpg://aegis_test_admin:ChangeMeTempOnly123!@127.0.0.1:55432/aegis_rls_test"
.\.venv\Scripts\python.exe -m pytest tests/integration/test_pg_rls_enforcement.py tests/integration/test_session_recovery.py -v --tb=short
Remove-Item Env:DATABASE_URL_OVERRIDE
```

> **Note:** `tests/conftest.py` blocks `aegis_one_db`, `aegis_one_dev.db`, `aegis_one_clean_dev.db`, `aegis_one_stage1_test.db`, and `aegis_one_stage2_test.db` fail-closed.

---

## 4. Run Isolated Playwright E2E Tests

```powershell
# Terminal 1: Start backend against a disposable SQLite or PG16 test DB (NOT aegis_one_db)
$env:DATABASE_URL_OVERRIDE = "sqlite+aiosqlite:///./aegis_e2e_disposable.db"
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Build/serve frontend and run Playwright
cd frontend
npm run build
npx playwright test
```

When finished, remove only the disposable containers and temporary E2E database:

```powershell
docker rm -f aegis-test-pg16 aegis-test-redis
```

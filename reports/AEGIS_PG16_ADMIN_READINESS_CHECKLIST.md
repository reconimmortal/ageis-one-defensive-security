# AEGIS ONE — PostgreSQL 16 (`aegis_one_db`) Administrator Readiness Checklist

**Date:** 2026-12-25  
**Target Account:** `aegisonesecurity@gmail.com`  
**Target Database:** PostgreSQL 16 (`aegis_one_db`) — **NOT YET AVAILABLE**  
**Account Status:** **NOT CREATED** (waiting for PostgreSQL 16 installation/startup)

---

## 1. Preservation Confirmation

- `aegis_one_dev.db`: **Untouched** (1,416 existing user rows preserved).
- New SQLite database: **Not created**.
- `.env`, backups, Docker/WSL, and Git state: **Untouched**.
- Passwords/hashes/secrets: **Never logged or printed**.

---

## 2. Step-by-Step Readiness Checklist (Run After PG16 Is Available)

1. **Install / start PostgreSQL 16** (requires elevated approval outside this session).
2. **Verify database identity** (without printing credentials):
   - Confirm `settings.database_url` resolves to `postgresql+asyncpg` / `aegis_one_db`.
   - Confirm `SELECT version();` reports PostgreSQL 16.
   - Confirm `SELECT current_database();` returns `aegis_one_db`.
3. **Verify existing migrations** (read-only first):
   - Check `schema_migrations` ledger table via `migration_manager.get_applied_migrations(conn)`.
   - Confirm `0010` (IAM/sessions) and `0024` (session recovery) are applied before creating the user.
4. **Check idempotency before creation**:
   - Confirm `aegisonesecurity@gmail.com` does not already exist in `iam_users` (never create duplicates, never modify existing admin accounts or sessions).
5. **Create the account once using the existing secure bcrypt/RBAC workflow**:
   - Invoke `iam_service.bootstrap_admin(email="aegisonesecurity@gmail.com", password=<from secure env/prompt>)` or the existing admin creation path.
   - Never pass plaintext passwords via CLI history or logs.
   - Assign `Platform Owner` / `Security Administrator` via the existing RBAC model.
6. **Verify end-to-end authentication & persistence**:
   - `POST /api/v1/auth/login` → HTTP `200` with JWT + HttpOnly refresh cookie.
   - `GET /api/v1/auth/me` → HTTP `200` with expected roles & permissions.
   - `POST /api/v1/auth/refresh` → HTTP `200` with rotated access token.
   - `POST /api/v1/auth/logout` → HTTP `200`; subsequent `/api/v1/auth/me` returns HTTP `401`.
   - Restart the backend process and confirm fresh login succeeds.

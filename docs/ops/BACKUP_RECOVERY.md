# AEGIS ONE — Backup & Disaster Recovery Guide

## 1. Scope
Covers database backups (SQLite development/single-node and PostgreSQL 16 production), tamper-evident `audit_ledger` verification, and safe restoration.

## 2. SQLite Backup (Development / Single-Node)
Always use SQLite's online backup API or stop the backend before copying so no partial WAL/journal state is captured:
```powershell
python -c "import sqlite3; src=sqlite3.connect('aegis_one_dev.db'); dst=sqlite3.connect('aegis_one_dev.db.backup'); src.backup(dst); dst.close(); src.close()"
Get-FileHash .\aegis_one_dev.db, .\aegis_one_dev.db.backup -Algorithm SHA256
```

## 3. PostgreSQL 16 Backup (Production)
Use `pg_dump` in custom format for atomic, compressed backups:
```bash
pg_dump -h "$POSTGRES_SERVER" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -Fc -f "aegis_one_$(date -u +%Y%m%dT%H%M%SZ).dump" "$POSTGRES_DB"
```

## 4. Audit Ledger Integrity Verification
After restoring any backup, start the backend or run `AuditService.aload_from_db(engine)` and call `GET /api/v1/admin/audit-logs/verify-chain` (with an authorized `audit:read` operator token) to confirm `is_valid: true` across the `audit_ledger` HMAC-SHA256 chain.

## 5. Restoration Procedure
1. Stop the backend service (`uvicorn`) to prevent concurrent writes.
2. Restore the database file (SQLite) or run `pg_restore --clean --if-exists -d "$POSTGRES_DB" <dump_file>` (PostgreSQL).
3. Verify schema migrations (`0006`–`0011`) and `audit_ledger` HMAC chain integrity.
4. Start the backend and verify `/healthz/readiness` returns HTTP 200.

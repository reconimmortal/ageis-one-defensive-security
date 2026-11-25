-- AEGIS ONE Phase 10.1B — Tenant Session Lifecycle Database Migration (DOWN - SQLite)
-- Migration: 0010_phase10b_session_lifecycle_down_sqlite.sql
-- Drops all Phase 10.1B session lifecycle tables in reverse dependency order on SQLite.

DROP TABLE IF EXISTS iam_invitations;
DROP TABLE IF EXISTS iam_revoked_tokens;
DROP TABLE IF EXISTS iam_sessions;
DROP TABLE IF EXISTS iam_users;
DROP TABLE IF EXISTS iam_tenants;

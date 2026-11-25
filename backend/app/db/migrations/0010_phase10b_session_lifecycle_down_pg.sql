-- AEGIS ONE Phase 10.1B — Tenant Session Lifecycle Database Migration (DOWN - PostgreSQL 16)
-- Migration: 0010_phase10b_session_lifecycle_down_pg.sql
-- Drops all Phase 10.1B session lifecycle tables in reverse dependency order on PostgreSQL 16.

DROP TABLE IF EXISTS iam_invitations CASCADE;
DROP TABLE IF EXISTS iam_revoked_tokens CASCADE;
DROP TABLE IF EXISTS iam_sessions CASCADE;
DROP TABLE IF EXISTS iam_users CASCADE;
DROP TABLE IF EXISTS iam_tenants CASCADE;

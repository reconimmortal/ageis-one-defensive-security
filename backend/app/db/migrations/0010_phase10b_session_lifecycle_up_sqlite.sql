-- AEGIS ONE Phase 10.1B — Tenant Session Lifecycle Database Migration (UP - SQLite)
-- Migration: 0010_phase10b_session_lifecycle_up_sqlite.sql
-- SQLite-portable DDL for unit and integration testing.

CREATE TABLE IF NOT EXISTS iam_tenants (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    plan_tier TEXT NOT NULL DEFAULT 'standard',
    max_sessions_per_user INTEGER DEFAULT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    created_by TEXT
);

CREATE INDEX IF NOT EXISTS ix_iam_tenants_status ON iam_tenants (status);

CREATE TABLE IF NOT EXISTS iam_users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES iam_tenants(id),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    roles TEXT NOT NULL DEFAULT '[]',
    is_active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc TEXT,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_login_at TEXT
);

CREATE INDEX IF NOT EXISTS ix_iam_users_tenant ON iam_users (tenant_id);
CREATE INDEX IF NOT EXISTS ix_iam_users_email ON iam_users (email);

CREATE TABLE IF NOT EXISTS iam_sessions (
    session_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES iam_users(id),
    tenant_id TEXT NOT NULL REFERENCES iam_tenants(id),
    refresh_hash TEXT NOT NULL UNIQUE,
    family_id TEXT NOT NULL,
    client_type TEXT NOT NULL DEFAULT 'browser',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_rotated_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    revoked_reason TEXT,
    ip_address TEXT,
    user_agent TEXT
);

CREATE INDEX IF NOT EXISTS ix_iam_sessions_user ON iam_sessions (user_id, is_revoked);
CREATE INDEX IF NOT EXISTS ix_iam_sessions_family ON iam_sessions (family_id);
CREATE INDEX IF NOT EXISTS ix_iam_sessions_expire ON iam_sessions (expires_at);
CREATE INDEX IF NOT EXISTS ix_iam_sessions_tenant ON iam_sessions (tenant_id);

CREATE TABLE IF NOT EXISTS iam_revoked_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    revoked_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    revoked_by TEXT
);

CREATE INDEX IF NOT EXISTS ix_iam_revoked_expires ON iam_revoked_tokens (expires_at);

CREATE TABLE IF NOT EXISTS iam_invitations (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL REFERENCES iam_tenants(id),
    email TEXT,
    roles TEXT NOT NULL DEFAULT '[]',
    expires_at TEXT NOT NULL,
    is_used INTEGER NOT NULL DEFAULT 0,
    used_at TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS ix_iam_invitations_tenant ON iam_invitations (tenant_id);
CREATE INDEX IF NOT EXISTS ix_iam_invitations_expires ON iam_invitations (expires_at);

-- Deterministic, idempotent system tenant seed (admin user is bootstrapped separately via CLI)
INSERT INTO iam_tenants (id, display_name, status, plan_tier, created_by)
VALUES ('org-00000000-0000-0000-0000-000000000001', 'AEGIS ONE System Tenant', 'ACTIVE', 'enterprise', 'migration:0010')
ON CONFLICT (id) DO NOTHING;

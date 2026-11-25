-- AEGIS ONE Phase 10.1B — Tenant Session Lifecycle Database Migration (UP - PostgreSQL 16)
-- Migration: 0010_phase10b_session_lifecycle_up_pg.sql
-- Creates persistent tenant registry, IAM user, session, revoked token, and invitation tables.
-- Uses standard PostgreSQL 16 types: VARCHAR, TEXT, INTEGER, BOOLEAN, TIMESTAMPTZ.

CREATE TABLE IF NOT EXISTS iam_tenants (
    id VARCHAR(128) PRIMARY KEY,
    display_name VARCHAR(256) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    plan_tier VARCHAR(32) NOT NULL DEFAULT 'standard',
    max_sessions_per_user INTEGER DEFAULT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(256)
);

CREATE INDEX IF NOT EXISTS ix_iam_tenants_status ON iam_tenants (status);

CREATE TABLE IF NOT EXISTS iam_users (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL REFERENCES iam_tenants(id),
    email VARCHAR(256) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    roles TEXT NOT NULL DEFAULT '[]',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret_enc TEXT,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_iam_users_tenant ON iam_users (tenant_id);
CREATE INDEX IF NOT EXISTS ix_iam_users_email ON iam_users (email);

CREATE TABLE IF NOT EXISTS iam_sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES iam_users(id),
    tenant_id VARCHAR(128) NOT NULL REFERENCES iam_tenants(id),
    refresh_hash VARCHAR(64) NOT NULL UNIQUE,
    family_id VARCHAR(64) NOT NULL,
    client_type VARCHAR(32) NOT NULL DEFAULT 'browser',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_rotated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,
    revoked_reason VARCHAR(64),
    ip_address VARCHAR(64),
    user_agent TEXT
);

CREATE INDEX IF NOT EXISTS ix_iam_sessions_user ON iam_sessions (user_id, is_revoked);
CREATE INDEX IF NOT EXISTS ix_iam_sessions_family ON iam_sessions (family_id);
CREATE INDEX IF NOT EXISTS ix_iam_sessions_expire ON iam_sessions (expires_at);
CREATE INDEX IF NOT EXISTS ix_iam_sessions_tenant ON iam_sessions (tenant_id);

CREATE TABLE IF NOT EXISTS iam_revoked_tokens (
    token_hash VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_by VARCHAR(256)
);

CREATE INDEX IF NOT EXISTS ix_iam_revoked_expires ON iam_revoked_tokens (expires_at);

CREATE TABLE IF NOT EXISTS iam_invitations (
    id VARCHAR(64) PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL REFERENCES iam_tenants(id),
    email VARCHAR(256),
    roles TEXT NOT NULL DEFAULT '[]',
    expires_at TIMESTAMPTZ NOT NULL,
    is_used BOOLEAN NOT NULL DEFAULT FALSE,
    used_at TIMESTAMPTZ,
    created_by VARCHAR(256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS ix_iam_invitations_tenant ON iam_invitations (tenant_id);
CREATE INDEX IF NOT EXISTS ix_iam_invitations_expires ON iam_invitations (expires_at);

-- Deterministic, idempotent system tenant seed (admin user is bootstrapped separately via CLI)
INSERT INTO iam_tenants (id, display_name, status, plan_tier, created_by)
VALUES ('org-00000000-0000-0000-0000-000000000001', 'AEGIS ONE System Tenant', 'ACTIVE', 'enterprise', 'migration:0010')
ON CONFLICT (id) DO NOTHING;

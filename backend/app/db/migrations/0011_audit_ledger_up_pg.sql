-- AEGIS ONE — Persistent Tamper-Evident Audit Ledger Migration (UP - PostgreSQL 16)
-- Migration: 0011_audit_ledger_up_pg.sql

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq BIGSERIAL PRIMARY KEY,
    id VARCHAR(64) NOT NULL UNIQUE,
    organization_id VARCHAR(128) NOT NULL,
    user_id VARCHAR(64),
    actor_email VARCHAR(256) NOT NULL,
    action VARCHAR(128) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id VARCHAR(128),
    outcome VARCHAR(32) NOT NULL,
    ip_address VARCHAR(64) NOT NULL,
    context_json TEXT NOT NULL DEFAULT '{}',
    prev_hash VARCHAR(64) NOT NULL,
    hmac_signature VARCHAR(64) NOT NULL,
    timestamp VARCHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_audit_ledger_org ON audit_ledger (organization_id, seq);
CREATE INDEX IF NOT EXISTS ix_audit_ledger_action ON audit_ledger (action);
CREATE INDEX IF NOT EXISTS ix_audit_ledger_timestamp ON audit_ledger (timestamp);

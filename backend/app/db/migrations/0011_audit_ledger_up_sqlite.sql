-- AEGIS ONE — Persistent Tamper-Evident Audit Ledger Migration (UP - SQLite)
-- Migration: 0011_audit_ledger_up_sqlite.sql

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    organization_id TEXT NOT NULL,
    user_id TEXT,
    actor_email TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    outcome TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    context_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    hmac_signature TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_audit_ledger_org ON audit_ledger (organization_id, seq);
CREATE INDEX IF NOT EXISTS ix_audit_ledger_action ON audit_ledger (action);
CREATE INDEX IF NOT EXISTS ix_audit_ledger_timestamp ON audit_ledger (timestamp);

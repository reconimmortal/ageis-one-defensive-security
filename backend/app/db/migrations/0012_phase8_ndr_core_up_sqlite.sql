-- AEGIS ONE Phase 8.2-8.4 — NDR Flow Rollups & Passive DNS Security (UP - SQLite)
-- Migration: 0012_phase8_ndr_core_up_sqlite.sql

CREATE TABLE IF NOT EXISTS network_flow_rollups (
    rollup_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    flow_count INTEGER NOT NULL DEFAULT 1,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    is_lateral_candidate INTEGER NOT NULL DEFAULT 0,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_net_flow_rollups_tenant ON network_flow_rollups (tenant_id, last_seen_at);
CREATE INDEX IF NOT EXISTS ix_net_flow_rollups_tuple ON network_flow_rollups (tenant_id, src_ip, dst_ip, dst_port, protocol);

CREATE TABLE IF NOT EXISTS dns_security_logs (
    log_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    query_name TEXT NOT NULL,
    record_type TEXT NOT NULL DEFAULT 'A',
    shannon_entropy REAL NOT NULL DEFAULT 0.0,
    is_tunneling_suspect INTEGER NOT NULL DEFAULT 0,
    advisory_reason TEXT,
    observed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_dns_logs_tenant ON dns_security_logs (tenant_id, observed_at);
CREATE INDEX IF NOT EXISTS ix_dns_logs_suspect ON dns_security_logs (tenant_id, is_tunneling_suspect);

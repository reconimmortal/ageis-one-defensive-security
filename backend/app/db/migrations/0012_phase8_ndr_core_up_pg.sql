-- AEGIS ONE Phase 8.2-8.4 — NDR Flow Rollups & Passive DNS Security (UP - PostgreSQL 16)
-- Migration: 0012_phase8_ndr_core_up_pg.sql

CREATE TABLE IF NOT EXISTS network_flow_rollups (
    rollup_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    src_ip VARCHAR(64) NOT NULL,
    dst_ip VARCHAR(64) NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol VARCHAR(16) NOT NULL,
    flow_count INTEGER NOT NULL DEFAULT 1,
    bytes_in BIGINT NOT NULL DEFAULT 0,
    bytes_out BIGINT NOT NULL DEFAULT 0,
    is_lateral_candidate BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_net_flow_rollups_tenant ON network_flow_rollups (tenant_id, last_seen_at);
CREATE INDEX IF NOT EXISTS ix_net_flow_rollups_tuple ON network_flow_rollups (tenant_id, src_ip, dst_ip, dst_port, protocol);

CREATE TABLE IF NOT EXISTS dns_security_logs (
    log_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    src_ip VARCHAR(64) NOT NULL,
    query_name VARCHAR(512) NOT NULL,
    record_type VARCHAR(16) NOT NULL DEFAULT 'A',
    shannon_entropy DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    is_tunneling_suspect BOOLEAN NOT NULL DEFAULT FALSE,
    advisory_reason TEXT,
    observed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_dns_logs_tenant ON dns_security_logs (tenant_id, observed_at);
CREATE INDEX IF NOT EXISTS ix_dns_logs_suspect ON dns_security_logs (tenant_id, is_tunneling_suspect);

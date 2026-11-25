-- AEGIS ONE Phase 8.1 — Passive Network Telemetry & Asset Discovery Schema (Forward Migration)
-- Strict multi-tenant isolation with portable cross-engine types (PostgreSQL & SQLite compatible).
-- Scope strictly pruned to Milestone 8.1: network_adapters and network_assets.
-- Deferring network_flow_rollups (Milestone 8.2) and dns_security_logs (Milestone 8.3/8.4).

CREATE TABLE IF NOT EXISTS network_adapters (
    adapter_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    adapter_name VARCHAR(128) NOT NULL,
    adapter_type VARCHAR(32) NOT NULL,
    telemetry_scope VARCHAR(32) NOT NULL,
    api_key_hash VARCHAR(64) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMP WITH TIME ZONE,
    last_heartbeat TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_adapters_tenant 
ON network_adapters (tenant_id, is_active);

CREATE UNIQUE INDEX IF NOT EXISTS uq_adapters_tenant_name 
ON network_adapters (tenant_id, adapter_name);

CREATE INDEX IF NOT EXISTS idx_adapters_key_hash 
ON network_adapters (api_key_hash);

CREATE TABLE IF NOT EXISTS network_assets (
    asset_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    mac_address VARCHAR(17),
    hostname VARCHAR(255),
    asset_type VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    vendor VARCHAR(128),
    os_fingerprint VARCHAR(128),
    confidence_device FLOAT NOT NULL DEFAULT 0.0,
    confidence_os FLOAT NOT NULL DEFAULT 0.0,
    confidence_service FLOAT NOT NULL DEFAULT 0.0,
    lifecycle_status VARCHAR(32) NOT NULL DEFAULT 'DISCOVERED',
    authorized_by VARCHAR(255),
    authorized_at TIMESTAMP WITH TIME ZONE,
    first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    open_ports JSON NOT NULL DEFAULT '[]',
    metadata JSON NOT NULL DEFAULT '{}',
    CONSTRAINT chk_net_lifecycle CHECK (
        lifecycle_status IN ('DISCOVERED', 'PARTIALLY_FINGERPRINTED', 'FINGERPRINTED', 'AUTHORIZED', 'FLAGGED_UNAUTHORIZED')
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_net_assets_tenant_ip_mac 
ON network_assets (tenant_id, ip_address, mac_address) 
WHERE mac_address IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_net_assets_tenant_ip_only 
ON network_assets (tenant_id, ip_address) 
WHERE mac_address IS NULL;

CREATE INDEX IF NOT EXISTS idx_net_assets_tenant_status 
ON network_assets (tenant_id, lifecycle_status);

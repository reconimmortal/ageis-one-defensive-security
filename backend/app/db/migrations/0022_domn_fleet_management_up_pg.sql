-- DOM-N Enterprise & Fleet Management (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS fleet_nodes (
    id VARCHAR(36) PRIMARY KEY,
    node_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    hostname VARCHAR(256) NOT NULL,
    platform VARCHAR(32) NOT NULL,
    agent_version VARCHAR(64) NOT NULL DEFAULT 'unknown',
    posture_status VARCHAR(32) NOT NULL DEFAULT 'healthy',
    approval_gate VARCHAR(32) NOT NULL DEFAULT 'human_approval_required',
    notes TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_fleet_nodes_tenant_plat
    ON fleet_nodes (tenant_id, platform);

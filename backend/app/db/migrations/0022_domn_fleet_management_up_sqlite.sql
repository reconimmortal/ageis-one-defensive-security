-- DOM-N Enterprise & Fleet Management (SQLite UP)
CREATE TABLE IF NOT EXISTS fleet_nodes (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    platform TEXT NOT NULL,
    agent_version TEXT NOT NULL DEFAULT 'unknown',
    posture_status TEXT NOT NULL DEFAULT 'healthy',
    approval_gate TEXT NOT NULL DEFAULT 'human_approval_required',
    notes TEXT NOT NULL DEFAULT '',
    last_seen_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_fleet_nodes_tenant_plat
    ON fleet_nodes (tenant_id, platform);

-- AEGIS ONE Phase 7 — Threat Intelligence & Persistent Security Graph (Forward Migration)
-- Safe upgrade script with strict multi-tenant isolation indices.

CREATE TABLE IF NOT EXISTS threat_intel_sources (
    source_id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    source_type VARCHAR(32) NOT NULL,
    url VARCHAR(512),
    confidence_weight FLOAT NOT NULL DEFAULT 1.0,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    last_synced_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_threat_sources_tenant ON threat_intel_sources (tenant_id);

CREATE TABLE IF NOT EXISTS threat_intel_indicators (
    indicator_id VARCHAR(64) PRIMARY KEY,
    indicator_type VARCHAR(32) NOT NULL,
    value VARCHAR(512) NOT NULL,
    confidence FLOAT NOT NULL DEFAULT 0.80,
    threat_actor VARCHAR(128),
    malware_family VARCHAR(128),
    mitre_attack_techniques JSON,
    source_id VARCHAR(64),
    source_name VARCHAR(128),
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    valid_from TIMESTAMP WITH TIME ZONE NOT NULL,
    valid_until TIMESTAMP WITH TIME ZONE,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_lookup ON threat_intel_indicators (tenant_id, indicator_type, value);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_val ON threat_intel_indicators (tenant_id, valid_until);

CREATE TABLE IF NOT EXISTS security_graph_nodes (
    node_id VARCHAR(128) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    node_type VARCHAR(32) NOT NULL,
    label VARCHAR(255) NOT NULL,
    properties JSON NOT NULL DEFAULT '{}',
    is_crown_jewel BOOLEAN NOT NULL DEFAULT FALSE,
    exposure_level VARCHAR(16) NOT NULL DEFAULT 'INTERNAL',
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_tenant ON security_graph_nodes (tenant_id, node_type);

CREATE TABLE IF NOT EXISTS security_graph_edges (
    edge_id VARCHAR(128) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    source_id VARCHAR(128) NOT NULL,
    target_id VARCHAR(128) NOT NULL,
    relationship VARCHAR(32) NOT NULL,
    weight FLOAT NOT NULL DEFAULT 1.0,
    observed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_predicted BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_graph_edges_lookup ON security_graph_edges (tenant_id, source_id, target_id);

CREATE TABLE IF NOT EXISTS hitl_action_proposals (
    proposal_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    incident_id VARCHAR(64) NOT NULL,
    agent_name VARCHAR(64) NOT NULL,
    action_type VARCHAR(64) NOT NULL,
    target_entity VARCHAR(128) NOT NULL,
    rationale TEXT NOT NULL,
    predicted_blast_radius TEXT,
    confidence FLOAT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_REVIEW',
    reviewed_by VARCHAR(255),
    reviewed_at TIMESTAMP WITH TIME ZONE,
    review_note TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_hitl_proposals_tenant ON hitl_action_proposals (tenant_id, status);

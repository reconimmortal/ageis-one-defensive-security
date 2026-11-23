-- AEGIS ONE Phase 6 — Threat Detection & SIEM Database Schema (Forward Migration)
-- Safe upgrade script with strict multi-tenant isolation indices.

CREATE TABLE IF NOT EXISTS siem_events (
    id VARCHAR(36) PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL UNIQUE,
    schema_version VARCHAR(16) NOT NULL DEFAULT '1.0',
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    source VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    asset_id VARCHAR(64),
    user_id VARCHAR(64),
    user_email VARCHAR(255),
    ip_address VARCHAR(45),
    category VARCHAR(32) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'INFORMATIONAL',
    details JSON NOT NULL,
    raw_event JSON,
    correlation_id VARCHAR(64) NOT NULL,
    evidence_references JSON,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_siem_events_tenant_ts ON siem_events (tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_siem_events_tenant_cat ON siem_events (tenant_id, category);
CREATE INDEX IF NOT EXISTS idx_siem_events_tenant_sev ON siem_events (tenant_id, severity);
CREATE INDEX IF NOT EXISTS idx_siem_events_tenant_asset ON siem_events (tenant_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_siem_events_corr ON siem_events (correlation_id);

CREATE TABLE IF NOT EXISTS siem_alerts (
    id VARCHAR(36) PRIMARY KEY,
    alert_id VARCHAR(64) NOT NULL UNIQUE,
    rule_id VARCHAR(32) NOT NULL,
    rule_name VARCHAR(128) NOT NULL,
    rule_version VARCHAR(16) NOT NULL DEFAULT '1.0.0',
    category VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'HIGH',
    confidence FLOAT NOT NULL DEFAULT 0.80,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    asset_id VARCHAR(64),
    user_id VARCHAR(64),
    user_email VARCHAR(255),
    ip_address VARCHAR(45),
    mitre_attack_technique VARCHAR(32),
    evidence_event_ids JSON,
    evidence_details JSON,
    recommendations JSON,
    automated_actions_permitted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_siem_alerts_tenant_ts ON siem_alerts (tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_siem_alerts_tenant_sev ON siem_alerts (tenant_id, severity);
CREATE INDEX IF NOT EXISTS idx_siem_alerts_tenant_rule ON siem_alerts (tenant_id, rule_id);

CREATE TABLE IF NOT EXISTS siem_incidents (
    id VARCHAR(36) PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL UNIQUE,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    severity VARCHAR(16) NOT NULL,
    risk_score FLOAT NOT NULL,
    risk_explanation JSON NOT NULL,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'system',
    asset_id VARCHAR(64),
    user_id VARCHAR(64),
    event_count INTEGER NOT NULL DEFAULT 0,
    affected_assets JSON,
    affected_users JSON,
    alert_ids JSON,
    event_ids JSON,
    timeline JSON,
    context_graph JSON,
    summary_findings JSON,
    mitre_attack_techniques JSON,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_siem_incidents_tenant_status ON siem_incidents (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_siem_incidents_tenant_risk ON siem_incidents (tenant_id, risk_score DESC);

CREATE TABLE IF NOT EXISTS siem_rules (
    rule_id VARCHAR(32) PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    description TEXT,
    version VARCHAR(16) NOT NULL DEFAULT '1.0.0',
    category VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    confidence FLOAT NOT NULL,
    mitre_attack_technique VARCHAR(32),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

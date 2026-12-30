-- DOM-F Data Security & Privacy (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS data_security_assessments (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    classification VARCHAR(32) NOT NULL,
    total_pii_detections INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_data_security_assessments_tenant_id
    ON data_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS data_security_findings (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessment_id VARCHAR(64) NOT NULL REFERENCES data_security_assessments (assessment_id) ON DELETE CASCADE,
    pii_type VARCHAR(32) NOT NULL,
    field_or_location VARCHAR(256) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_data_sec_findings_tenant_sev
    ON data_security_findings (tenant_id, severity);

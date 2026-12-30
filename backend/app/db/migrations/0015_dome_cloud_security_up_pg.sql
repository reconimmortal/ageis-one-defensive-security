-- DOM-E Cloud & Infrastructure Security (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS cloud_security_assessments (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    provider VARCHAR(32) NOT NULL,
    resources_inspected INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    posture_score INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_cloud_security_assessments_tenant_id
    ON cloud_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS cloud_security_findings (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessment_id VARCHAR(64) NOT NULL REFERENCES cloud_security_assessments (assessment_id) ON DELETE CASCADE,
    rule_id VARCHAR(64) NOT NULL,
    resource_type VARCHAR(128) NOT NULL,
    resource_id VARCHAR(256) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    finding TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_tenant_sev
    ON cloud_security_findings (tenant_id, severity);

-- DOM-M Compliance, Audit & Continuous Governance (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS compliance_assessments (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    framework VARCHAR(32) NOT NULL,
    total_controls INTEGER NOT NULL DEFAULT 0,
    implemented INTEGER NOT NULL DEFAULT 0,
    partially_implemented INTEGER NOT NULL DEFAULT 0,
    not_implemented INTEGER NOT NULL DEFAULT 0,
    compliance_percentage DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_compliance_assessments_tenant_id
    ON compliance_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS compliance_controls (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessment_id VARCHAR(64) NOT NULL REFERENCES compliance_assessments (assessment_id) ON DELETE CASCADE,
    control_id VARCHAR(64) NOT NULL,
    framework VARCHAR(32) NOT NULL,
    title VARCHAR(256) NOT NULL,
    status VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    evidence TEXT NOT NULL,
    gap_description TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_compliance_controls_tenant_sev
    ON compliance_controls (tenant_id, severity);

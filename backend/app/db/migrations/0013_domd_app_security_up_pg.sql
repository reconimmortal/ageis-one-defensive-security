-- DOM-D Application & Web Security (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS app_security_assessments (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_app_security_assessments_tenant_id
    ON app_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS app_security_findings (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessment_id VARCHAR(64) NOT NULL REFERENCES app_security_assessments (assessment_id) ON DELETE CASCADE,
    rule_id VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    confidence VARCHAR(16) NOT NULL,
    resource VARCHAR(512) NOT NULL,
    evidence TEXT NOT NULL,
    rationale TEXT NOT NULL,
    remediation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_app_sec_findings_tenant_sev
    ON app_security_findings (tenant_id, severity);

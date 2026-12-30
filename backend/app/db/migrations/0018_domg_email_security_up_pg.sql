-- DOM-G Email, Browser & Human Security (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS email_security_assessments (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    emails_analyzed INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    high_risk_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_email_security_assessments_tenant_id
    ON email_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS email_security_findings (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessment_id VARCHAR(64) NOT NULL REFERENCES email_security_assessments (assessment_id) ON DELETE CASCADE,
    indicator VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_email_sec_findings_tenant_sev
    ON email_security_findings (tenant_id, severity);

-- DOM-G Email, Browser & Human Security (SQLite UP)
CREATE TABLE IF NOT EXISTS email_security_assessments (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessed_at DATETIME NOT NULL,
    emails_analyzed INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    high_risk_count INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_email_security_assessments_tenant_id
    ON email_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS email_security_findings (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    indicator TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES email_security_assessments (assessment_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_email_sec_findings_tenant_sev
    ON email_security_findings (tenant_id, severity);

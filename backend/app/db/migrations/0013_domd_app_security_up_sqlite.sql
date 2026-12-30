-- DOM-D Application & Web Security (SQLite UP)
CREATE TABLE IF NOT EXISTS app_security_assessments (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessed_at DATETIME NOT NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 100,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_app_security_assessments_tenant_id
    ON app_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS app_security_findings (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    resource TEXT NOT NULL,
    evidence TEXT NOT NULL,
    rationale TEXT NOT NULL,
    remediation TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES app_security_assessments (assessment_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_app_sec_findings_tenant_sev
    ON app_security_findings (tenant_id, severity);

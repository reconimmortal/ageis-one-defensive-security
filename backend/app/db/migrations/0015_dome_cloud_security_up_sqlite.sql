-- DOM-E Cloud & Infrastructure Security (SQLite UP)
CREATE TABLE IF NOT EXISTS cloud_security_assessments (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessed_at DATETIME NOT NULL,
    provider TEXT NOT NULL,
    resources_inspected INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    posture_score INTEGER NOT NULL DEFAULT 100,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_cloud_security_assessments_tenant_id
    ON cloud_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS cloud_security_findings (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    provider TEXT NOT NULL,
    finding TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES cloud_security_assessments (assessment_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_tenant_sev
    ON cloud_security_findings (tenant_id, severity);

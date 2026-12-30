-- DOM-F Data Security & Privacy (SQLite UP)
CREATE TABLE IF NOT EXISTS data_security_assessments (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessed_at DATETIME NOT NULL,
    classification TEXT NOT NULL,
    total_pii_detections INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 100,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_data_security_assessments_tenant_id
    ON data_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS data_security_findings (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    pii_type TEXT NOT NULL,
    field_or_location TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES data_security_assessments (assessment_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_data_sec_findings_tenant_sev
    ON data_security_findings (tenant_id, severity);

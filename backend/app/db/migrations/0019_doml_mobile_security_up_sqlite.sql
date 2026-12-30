-- DOM-L Mobile Security Sensors (SQLite UP)
CREATE TABLE IF NOT EXISTS mobile_security_assessments (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessed_at DATETIME NOT NULL,
    devices_inspected INTEGER NOT NULL DEFAULT 0,
    compliant_devices INTEGER NOT NULL DEFAULT 0,
    non_compliant_devices INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    fleet_risk_score INTEGER NOT NULL DEFAULT 100,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_mobile_security_assessments_tenant_id
    ON mobile_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS mobile_security_findings (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    device_id TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES mobile_security_assessments (assessment_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_mobile_sec_findings_tenant_sev
    ON mobile_security_findings (tenant_id, severity);

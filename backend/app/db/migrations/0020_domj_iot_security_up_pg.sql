-- DOM-J IoT / OT / ICS Security (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS iot_security_assessments (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    devices_inspected INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_iot_security_assessments_tenant_id
    ON iot_security_assessments (tenant_id);

CREATE TABLE IF NOT EXISTS iot_security_findings (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    assessment_id VARCHAR(64) NOT NULL REFERENCES iot_security_assessments (assessment_id) ON DELETE CASCADE,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    device_id VARCHAR(256) NOT NULL,
    protocol VARCHAR(32) NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_iot_sec_findings_tenant_sev
    ON iot_security_findings (tenant_id, severity);

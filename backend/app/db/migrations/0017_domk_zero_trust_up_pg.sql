-- DOM-K Zero Trust Architecture (PostgreSQL UP)
CREATE TABLE IF NOT EXISTS zero_trust_evaluations (
    id VARCHAR(36) PRIMARY KEY,
    evaluation_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    subject_id VARCHAR(128) NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL,
    trust_score DOUBLE PRECISION NOT NULL,
    access_recommendation VARCHAR(32) NOT NULL,
    signals_evaluated INTEGER NOT NULL DEFAULT 0,
    signals_satisfied INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_zero_trust_evaluations_tenant_id
    ON zero_trust_evaluations (tenant_id);

CREATE TABLE IF NOT EXISTS zero_trust_findings (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    tenant_id VARCHAR(128) NOT NULL,
    evaluation_id VARCHAR(64) NOT NULL REFERENCES zero_trust_evaluations (evaluation_id) ON DELETE CASCADE,
    signal VARCHAR(64) NOT NULL,
    satisfied BOOLEAN NOT NULL,
    weight DOUBLE PRECISION NOT NULL,
    severity VARCHAR(16) NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_zt_findings_tenant_sev
    ON zero_trust_findings (tenant_id, severity);

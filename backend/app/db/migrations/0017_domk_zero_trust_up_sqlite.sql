-- DOM-K Zero Trust Architecture (SQLite UP)
CREATE TABLE IF NOT EXISTS zero_trust_evaluations (
    id TEXT PRIMARY KEY,
    evaluation_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    evaluated_at DATETIME NOT NULL,
    trust_score REAL NOT NULL,
    access_recommendation TEXT NOT NULL,
    signals_evaluated INTEGER NOT NULL DEFAULT 0,
    signals_satisfied INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_zero_trust_evaluations_tenant_id
    ON zero_trust_evaluations (tenant_id);

CREATE TABLE IF NOT EXISTS zero_trust_findings (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    evaluation_id TEXT NOT NULL,
    signal TEXT NOT NULL,
    satisfied INTEGER NOT NULL,
    weight REAL NOT NULL,
    severity TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY (evaluation_id) REFERENCES zero_trust_evaluations (evaluation_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_zt_findings_tenant_sev
    ON zero_trust_findings (tenant_id, severity);

-- Migration 0024 (SQLite UP): Dedicated single-use session recovery challenges table.
-- Additive only. Does not modify or drop any existing tables or rows.

CREATE TABLE IF NOT EXISTS iam_session_recovery_challenges (
    challenge_id    VARCHAR(64)  PRIMARY KEY,
    token_hash      VARCHAR(64)  NOT NULL UNIQUE,
    user_id         VARCHAR(64)  NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,
    tenant_id       VARCHAR(128) NOT NULL REFERENCES iam_tenants(id) ON DELETE CASCADE,
    purpose         VARCHAR(32)  NOT NULL DEFAULT 'session_recovery'
                                 CHECK (purpose = 'session_recovery'),
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      TIMESTAMP    NOT NULL,
    consumed_at     TIMESTAMP    NULL,
    consumed_by_ip  VARCHAR(64)  NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_challenge_user_tenant
    ON iam_session_recovery_challenges (user_id, tenant_id);

CREATE INDEX IF NOT EXISTS idx_recovery_challenge_expires
    ON iam_session_recovery_challenges (expires_at);

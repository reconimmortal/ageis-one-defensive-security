-- Migration 0025 (PostgreSQL UP): Persistent Endpoint Inventory & FIM Events
-- Additive only. Does not modify or drop any existing tables or rows.

CREATE TABLE IF NOT EXISTS endpoints (
    id                VARCHAR(64)  PRIMARY KEY,
    device_id         VARCHAR(128) NOT NULL,
    tenant_id         VARCHAR(128) NOT NULL,
    hostname          VARCHAR(255) NOT NULL,
    platform_name     VARCHAR(64)  NOT NULL,
    platform_version  VARCHAR(128) NOT NULL DEFAULT '',
    sensor_version    VARCHAR(64)  NOT NULL DEFAULT 'unknown',
    status            VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    registered_by     VARCHAR(255) NOT NULL DEFAULT 'sensor',
    registered_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_seen_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, device_id)
);

CREATE INDEX IF NOT EXISTS ix_endpoints_tenant_status
    ON endpoints (tenant_id, status);

CREATE TABLE IF NOT EXISTS fim_events (
    id                VARCHAR(64)  PRIMARY KEY,
    event_id          VARCHAR(128) NOT NULL UNIQUE,
    tenant_id         VARCHAR(128) NOT NULL,
    device_id         VARCHAR(128) NOT NULL,
    hostname          VARCHAR(255) NOT NULL,
    event_type        VARCHAR(64)  NOT NULL,
    severity          VARCHAR(32)  NOT NULL DEFAULT 'INFO',
    path              TEXT,
    old_path          TEXT,
    sha256_before     VARCHAR(64),
    sha256_after      VARCHAR(64),
    sha256_baseline   VARCHAR(64),
    file_size_bytes   BIGINT,
    file_mtime        VARCHAR(64),
    details_json      JSONB        NOT NULL DEFAULT '{}'::jsonb,
    event_timestamp   TIMESTAMPTZ  NOT NULL,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_fim_events_tenant_device_ts
    ON fim_events (tenant_id, device_id, event_timestamp DESC);

ALTER TABLE endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE endpoints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON endpoints;
CREATE POLICY tenant_isolation_policy ON endpoints
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

ALTER TABLE fim_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fim_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON fim_events;
CREATE POLICY tenant_isolation_policy ON fim_events
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

-- Migration 0025 (SQLite UP): Persistent Endpoint Inventory & FIM Events
-- Additive only. Does not modify or drop any existing tables or rows.

CREATE TABLE IF NOT EXISTS endpoints (
    id                TEXT PRIMARY KEY,
    device_id         TEXT NOT NULL,
    tenant_id         TEXT NOT NULL,
    hostname          TEXT NOT NULL,
    platform_name     TEXT NOT NULL,
    platform_version  TEXT NOT NULL DEFAULT '',
    sensor_version    TEXT NOT NULL DEFAULT 'unknown',
    status            TEXT NOT NULL DEFAULT 'ACTIVE',
    registered_by     TEXT NOT NULL DEFAULT 'sensor',
    registered_at     TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen_at      TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (tenant_id, device_id)
);

CREATE INDEX IF NOT EXISTS ix_endpoints_tenant_status
    ON endpoints (tenant_id, status);

CREATE TABLE IF NOT EXISTS fim_events (
    id                TEXT PRIMARY KEY,
    event_id          TEXT NOT NULL UNIQUE,
    tenant_id         TEXT NOT NULL,
    device_id         TEXT NOT NULL,
    hostname          TEXT NOT NULL,
    event_type        TEXT NOT NULL,
    severity          TEXT NOT NULL DEFAULT 'INFO',
    path              TEXT,
    old_path          TEXT,
    sha256_before     TEXT,
    sha256_after      TEXT,
    sha256_baseline   TEXT,
    file_size_bytes   INTEGER,
    file_mtime        TEXT,
    details_json      TEXT NOT NULL DEFAULT '{}',
    event_timestamp   TEXT NOT NULL,
    created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS ix_fim_events_tenant_device_ts
    ON fim_events (tenant_id, device_id, event_timestamp DESC);

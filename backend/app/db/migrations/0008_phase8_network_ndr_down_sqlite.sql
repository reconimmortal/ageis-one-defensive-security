-- AEGIS ONE Phase 8.1 — Clean Rollback Migration for SQLite (Downgrade)
-- Drops Phase 8.1 tables in reverse order of creation.

DROP TABLE IF EXISTS network_assets;
DROP TABLE IF EXISTS network_adapters;

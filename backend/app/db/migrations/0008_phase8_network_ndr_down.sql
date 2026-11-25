-- AEGIS ONE Phase 8.1 — Clean Rollback Migration (Downgrade)
-- Drops Phase 8.1 tables in reverse order of creation.

DROP TABLE IF EXISTS network_assets CASCADE;
DROP TABLE IF EXISTS network_adapters CASCADE;

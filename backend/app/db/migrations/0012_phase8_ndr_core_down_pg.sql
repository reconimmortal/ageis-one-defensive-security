-- AEGIS ONE Phase 8.2-8.4 — NDR Flow Rollups & Passive DNS Security (DOWN - PostgreSQL 16)
-- Migration: 0012_phase8_ndr_core_down_pg.sql

DROP TABLE IF EXISTS dns_security_logs CASCADE;
DROP TABLE IF EXISTS network_flow_rollups CASCADE;

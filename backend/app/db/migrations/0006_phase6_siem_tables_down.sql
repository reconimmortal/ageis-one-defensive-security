-- AEGIS ONE Phase 6 — Threat Detection & SIEM Database Schema (Rollback Migration)
-- Safe downgrade script removing SIEM tables and associated indices in clean reverse order.

DROP TABLE IF EXISTS siem_rules CASCADE;
DROP TABLE IF EXISTS siem_incidents CASCADE;
DROP TABLE IF EXISTS siem_alerts CASCADE;
DROP TABLE IF EXISTS siem_events CASCADE;

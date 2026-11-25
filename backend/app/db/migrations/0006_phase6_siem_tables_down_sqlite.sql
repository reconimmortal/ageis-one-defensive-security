-- AEGIS ONE Phase 6 — Threat Detection & SIEM Database Schema (Rollback Migration for SQLite)
-- Safe downgrade script removing SIEM tables in clean reverse dependency order.

DROP TABLE IF EXISTS siem_rules;
DROP TABLE IF EXISTS siem_incidents;
DROP TABLE IF EXISTS siem_alerts;
DROP TABLE IF EXISTS siem_events;

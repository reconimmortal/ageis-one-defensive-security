-- AEGIS ONE Phase 9 — Orchestration Database Migration (DOWN - PostgreSQL 16)
-- Migration: 0009_phase9_orchestration_down_pg.sql
-- Drops all Phase 9 orchestration tables in reverse dependency order on PostgreSQL 16.

DROP TABLE IF EXISTS orch_audit_evidence CASCADE;
DROP TABLE IF EXISTS orch_execution_outcomes CASCADE;
DROP TABLE IF EXISTS orch_step_attempts CASCADE;
DROP TABLE IF EXISTS orch_approvals CASCADE;
DROP TABLE IF EXISTS orch_execution_runs CASCADE;
DROP TABLE IF EXISTS orch_trigger_events CASCADE;
DROP TABLE IF EXISTS orch_playbook_versions CASCADE;
DROP TABLE IF EXISTS orch_playbooks CASCADE;
DROP TABLE IF EXISTS orch_connectors CASCADE;
DROP TABLE IF EXISTS orch_tenant_policies CASCADE;

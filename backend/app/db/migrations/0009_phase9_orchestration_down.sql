-- AEGIS ONE Phase 9 — Orchestration Database Migration (DOWN)
-- Migration: 0009_phase9_orchestration_down.sql
-- Drops all Phase 9 orchestration tables in reverse dependency order.

DROP TABLE IF EXISTS orch_audit_evidence;
DROP TABLE IF EXISTS orch_execution_outcomes;
DROP TABLE IF EXISTS orch_step_attempts;
DROP TABLE IF EXISTS orch_approvals;
DROP TABLE IF EXISTS orch_execution_runs;
DROP TABLE IF EXISTS orch_trigger_events;
DROP TABLE IF EXISTS orch_playbook_versions;
DROP TABLE IF EXISTS orch_playbooks;
DROP TABLE IF EXISTS orch_connectors;
DROP TABLE IF EXISTS orch_tenant_policies;

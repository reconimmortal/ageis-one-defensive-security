-- AEGIS ONE Phase 7 — Threat Intelligence & Persistent Security Graph (Rollback Migration for SQLite)
-- Safe downgrade script removing Phase 7 tables in reverse dependency order.

DROP TABLE IF EXISTS hitl_action_proposals;
DROP TABLE IF EXISTS security_graph_edges;
DROP TABLE IF EXISTS security_graph_nodes;
DROP TABLE IF EXISTS threat_intel_indicators;
DROP TABLE IF EXISTS threat_intel_sources;

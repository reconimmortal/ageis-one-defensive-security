-- AEGIS ONE Phase 7 — Threat Intelligence & Persistent Security Graph (Rollback Migration)
-- Safe downgrade script removing Phase 7 tables in reverse dependency order.

DROP TABLE IF EXISTS hitl_action_proposals CASCADE;
DROP TABLE IF EXISTS security_graph_edges CASCADE;
DROP TABLE IF EXISTS security_graph_nodes CASCADE;
DROP TABLE IF EXISTS threat_intel_indicators CASCADE;
DROP TABLE IF EXISTS threat_intel_sources CASCADE;

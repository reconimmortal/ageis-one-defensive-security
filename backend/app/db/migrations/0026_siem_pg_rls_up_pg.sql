-- Migration 0026 (PostgreSQL UP): Enforce Tenant RLS on SIEM Tables
-- Additive security hardening only. Does not modify columns, drop data, or alter siem_rules (global).

ALTER TABLE siem_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE siem_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON siem_events;
CREATE POLICY tenant_isolation_policy ON siem_events
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

ALTER TABLE siem_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE siem_alerts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON siem_alerts;
CREATE POLICY tenant_isolation_policy ON siem_alerts
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

ALTER TABLE siem_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE siem_incidents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON siem_incidents;
CREATE POLICY tenant_isolation_policy ON siem_incidents
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

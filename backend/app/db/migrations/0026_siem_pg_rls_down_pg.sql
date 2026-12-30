-- Migration 0026 (PostgreSQL DOWN): Revert Tenant RLS on SIEM Tables

DROP POLICY IF EXISTS tenant_isolation_policy ON siem_incidents;
ALTER TABLE siem_incidents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE siem_incidents DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_policy ON siem_alerts;
ALTER TABLE siem_alerts NO FORCE ROW LEVEL SECURITY;
ALTER TABLE siem_alerts DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_policy ON siem_events;
ALTER TABLE siem_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE siem_events DISABLE ROW LEVEL SECURITY;

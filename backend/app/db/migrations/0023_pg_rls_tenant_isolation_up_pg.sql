-- Phase 10: PostgreSQL Row-Level Security (RLS) for DOM-D..DOM-N tenant-scoped tables (PostgreSQL UP)
DO $$
DECLARE
    tbl TEXT;
    tables TEXT[] := ARRAY[
        'app_security_assessments',
        'app_security_findings',
        'data_security_assessments',
        'data_security_findings',
        'cloud_security_assessments',
        'cloud_security_findings',
        'ai_security_assessments',
        'ai_security_findings',
        'zero_trust_evaluations',
        'zero_trust_findings',
        'email_security_assessments',
        'email_security_findings',
        'mobile_security_assessments',
        'mobile_security_findings',
        'iot_security_assessments',
        'iot_security_findings',
        'compliance_assessments',
        'compliance_controls',
        'fleet_nodes'
    ];
BEGIN
    FOREACH tbl IN ARRAY tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_policy ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_policy ON %I '
            'USING (tenant_id = current_setting(''app.current_tenant_id'', true)) '
            'WITH CHECK (tenant_id = current_setting(''app.current_tenant_id'', true))',
            tbl
        );
    END LOOP;
END $$;

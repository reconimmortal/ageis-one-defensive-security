-- Phase 10: PostgreSQL Row-Level Security (RLS) rollback (PostgreSQL DOWN)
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
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_policy ON %I', tbl);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', tbl);
    END LOOP;
END $$;

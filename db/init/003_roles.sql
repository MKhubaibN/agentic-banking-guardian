-- Least-privilege database roles (Security Specification v1.0, Section 10.4).
-- DEVELOPMENT PASSWORDS ONLY: this is a simulated bank with synthetic data.
SET search_path = guardian, public;

-- roles are cluster-wide, so create them only once (test databases are created next to each other)
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_app') THEN
        CREATE ROLE guardian_app LOGIN PASSWORD 'guardian_app_dev';           -- gateway and API
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_auditor') THEN
        CREATE ROLE guardian_auditor LOGIN PASSWORD 'guardian_auditor_dev';   -- read-only verification
    END IF;
END $$;

ALTER ROLE guardian_app SET search_path = guardian, public;
ALTER ROLE guardian_auditor SET search_path = guardian, public;

GRANT USAGE ON SCHEMA guardian TO guardian_app, guardian_auditor;

-- the app may read and write banking tables, but never delete
GRANT SELECT, INSERT, UPDATE ON users, accounts, beneficiaries, financial_policies,
      agent_identities, transactions, risk_assessments, approvals, agent_actions TO guardian_app;
GRANT SELECT ON current_policies, seed_runs TO guardian_app;
-- audit log: insert and read only (triggers also block UPDATE, DELETE and TRUNCATE for everyone)
GRANT SELECT, INSERT ON audit_log TO guardian_app;
GRANT EXECUTE ON FUNCTION risk_context(uuid, timestamptz, uuid, uuid), verify_audit_chain() TO guardian_app;

GRANT SELECT ON ALL TABLES IN SCHEMA guardian TO guardian_auditor;
GRANT EXECUTE ON FUNCTION verify_audit_chain() TO guardian_auditor;

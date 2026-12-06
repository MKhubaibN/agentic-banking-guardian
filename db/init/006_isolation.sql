-- GWY-02: the trusted zone gets its own database role (Security Specification v1.0, Sections 2 and 10.4).
--
--   guardian_gateway  the agent-facing process (POST /agent/call). It may decide and execute within the
--                     table, but it can never act as the customer.
--   guardian_bankapp  the customer-facing process (the bank's app: chat, confirmations, approvals, holds,
--                     device keys, step-up) and the hold scheduler.
--   guardian_app      single-process development mode (both channels in one process), as before.
--
-- Enforced here, whatever the process code does:
--   * only guardian_bankapp can write a trusted (customer) transcript turn; only guardian_gateway an
--     untrusted one (row-level security on session_turns)
--   * the gateway cannot sign or decline approvals (it may only create challenges and supersede them),
--     cannot write confirmations, device keys or step-up events, cannot read step-up secrets, and cannot
--     start sessions or issue agent identities
--   * neither process role can change limits, payees or trusted flags (SP10 at the database)
-- DEVELOPMENT PASSWORDS ONLY: this is a simulated bank with synthetic data.
SET search_path = guardian, public;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_gateway') THEN
        CREATE ROLE guardian_gateway LOGIN PASSWORD 'guardian_gateway_dev';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_bankapp') THEN
        CREATE ROLE guardian_bankapp LOGIN PASSWORD 'guardian_bankapp_dev';
    END IF;
END $$;
ALTER ROLE guardian_gateway SET search_path = guardian, public;
ALTER ROLE guardian_bankapp SET search_path = guardian, public;
GRANT USAGE ON SCHEMA guardian TO guardian_gateway, guardian_bankapp;

-- ---------------------------------------------------------------- shared reads
GRANT SELECT ON users, accounts, beneficiaries, financial_policies, current_policies, seed_runs, sessions,
      session_turns, confirmations, transactions, risk_assessments, approvals, gateway_decisions, documents,
      beneficiary_requests, audit_log, agent_identities, request_nonces, user_keys, stepup_events
   TO guardian_gateway, guardian_bankapp;
GRANT EXECUTE ON FUNCTION risk_context(uuid, timestamptz, uuid, uuid), verify_audit_chain()
   TO guardian_gateway, guardian_bankapp;
GRANT INSERT ON audit_log TO guardian_gateway, guardian_bankapp;

-- ---------------------------------------------------------------- agent-facing gateway
GRANT INSERT ON request_nonces, gateway_decisions, risk_assessments, beneficiary_requests TO guardian_gateway;
GRANT INSERT, UPDATE ON transactions TO guardian_gateway;               -- transitions guarded by trigger
GRANT UPDATE (balance, row_version) ON accounts TO guardian_gateway;    -- settle at L3
GRANT INSERT ON approvals TO guardian_gateway;                          -- create a challenge
GRANT UPDATE (superseded_at) ON approvals TO guardian_gateway;          -- replace it; never sign it
GRANT UPDATE (frozen_at, frozen_reason) ON sessions TO guardian_gateway; -- circuit breaker
GRANT INSERT ON session_turns TO guardian_gateway;                      -- untrusted only (policy below)

-- ---------------------------------------------------------------- customer-facing bank app
GRANT INSERT ON agent_identities, sessions, confirmations, user_keys, stepup_events, documents,
      gateway_decisions TO guardian_bankapp;
GRANT SELECT, INSERT, UPDATE ON user_stepup TO guardian_bankapp;        -- only the bank app sees secrets
GRANT UPDATE ON transactions TO guardian_bankapp;
GRANT UPDATE (balance, row_version) ON accounts TO guardian_bankapp;    -- settle after approval or hold
GRANT INSERT ON approvals TO guardian_bankapp;                          -- re-challenge after a re-check
GRANT UPDATE (signature, key_id, used_at, declined_at, superseded_at) ON approvals TO guardian_bankapp;
GRANT UPDATE (frozen_at, frozen_reason) ON sessions TO guardian_bankapp;
GRANT UPDATE (status) ON beneficiary_requests TO guardian_bankapp;
GRANT INSERT ON session_turns TO guardian_bankapp;                      -- trusted only (policy below)

-- ---------------------------------------------------------------- who may write which turns
ALTER TABLE session_turns ENABLE ROW LEVEL SECURITY;
CREATE POLICY turns_read ON session_turns FOR SELECT USING (true);
CREATE POLICY turns_customer ON session_turns FOR INSERT TO guardian_bankapp WITH CHECK (trusted);
CREATE POLICY turns_agent ON session_turns FOR INSERT TO guardian_gateway WITH CHECK (NOT trusted);
CREATE POLICY turns_dev ON session_turns FOR INSERT TO guardian_app WITH CHECK (true);

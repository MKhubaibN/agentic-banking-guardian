-- ADM-01: the bank's super administrator, with authentication, authorization and accounting (AAA).
--
--   Authentication  one super-admin account: salted scrypt password hash, lockout after repeated
--                   failures, server-side sessions (only a hash of the token is stored) with an idle
--                   and an absolute timeout, and an authenticator (TOTP) secret for step-up.
--   Authorization   the admin process connects as its own role, guardian_admin. Its grants let it run
--                   the bank (freeze customers, accounts and payees, change limits, cancel payments that
--                   are on hold or waiting for approval, revoke assistants, switch agent autonomy) but
--                   never move money: no INSERT on transactions, no UPDATE on balances, no way to sign
--                   an approval, and a trigger that lets it set a transfer only to CANCELLED.
--   Accounting      every admin sign-in (successful or not) and every admin action is written to the
--                   hash-chained audit log (append-only for every role, 001 and 005).
-- DEVELOPMENT PASSWORDS ONLY: this is a simulated bank with synthetic data.
SET search_path = guardian, public;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_admin') THEN
        CREATE ROLE guardian_admin LOGIN PASSWORD 'guardian_admin_dev';
    END IF;
END $$;
ALTER ROLE guardian_admin SET search_path = guardian, public;
GRANT USAGE ON SCHEMA guardian TO guardian_admin;

-- ---------------------------------------------------------------- the administrator
CREATE TABLE admins (
    admin_id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username             text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9._-]{2,31}$'),
    display_name         text NOT NULL,
    role                 text NOT NULL DEFAULT 'super_admin' CHECK (role = 'super_admin'),
    password_hash        text NOT NULL,                       -- scrypt$N$r$p$salt$hash
    must_change_password boolean NOT NULL DEFAULT true,
    password_changed_at  timestamptz,
    totp_secret          bytea,                               -- authenticator secret (step-up)
    totp_enabled         boolean NOT NULL DEFAULT false,
    totp_last_counter    bigint NOT NULL DEFAULT 0,           -- a code is accepted once
    failed_attempts      integer NOT NULL DEFAULT 0,
    locked_until         timestamptz,
    disabled             boolean NOT NULL DEFAULT false,
    last_login_at        timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    CHECK (NOT totp_enabled OR totp_secret IS NOT NULL)
);
-- exactly one super administrator in this bank
CREATE UNIQUE INDEX admins_single_super ON admins ((role));

CREATE TABLE admin_sessions (
    admin_session_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id         uuid NOT NULL REFERENCES admins,
    token_hash       bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),   -- sha256 of the bearer token
    client           text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL,
    last_seen_at     timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,                    -- absolute limit
    ended_at         timestamptz,
    end_reason       text CHECK (end_reason IN ('signed_out', 'idle', 'expired', 'password_changed', 'revoked'))
);
CREATE INDEX admin_sessions_live ON admin_sessions (admin_id) WHERE ended_at IS NULL;

-- ---------------------------------------------------------------- system-wide switches
-- agent_mode: normal       the decision table alone decides
--             confirm_all  every agent payment needs at least L4 (no autonomous payments, no holds)
--             suspended    every agent call is refused (L6); customers still use the app themselves
CREATE TABLE system_settings (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    agent_mode  text NOT NULL DEFAULT 'normal' CHECK (agent_mode IN ('normal', 'confirm_all', 'suspended')),
    changed_at  timestamptz NOT NULL DEFAULT now(),
    changed_by  uuid REFERENCES admins,
    reason      text NOT NULL DEFAULT 'initial setting'
);
INSERT INTO system_settings DEFAULT VALUES;

-- an administrator can revoke an assistant's identity; the gateway refuses its tokens from then on
ALTER TABLE agent_identities
    ADD COLUMN revoked_at     timestamptz,
    ADD COLUMN revoked_reason text;

-- ---------------------------------------------------------------- the admin may cancel, never settle
CREATE FUNCTION transactions_admin_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_user = 'guardian_admin' AND NEW.state IS DISTINCT FROM OLD.state AND NEW.state <> 'CANCELLED' THEN
        RAISE EXCEPTION 'an administrator can only cancel transfer % (not set it to %)', OLD.txn_id, NEW.state
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER transactions_admin_guard BEFORE UPDATE ON transactions
    FOR EACH ROW EXECUTE FUNCTION transactions_admin_guard();

-- ---------------------------------------------------------------- grants
-- reads: the whole bank, except customers' step-up secrets
GRANT SELECT ON ALL TABLES IN SCHEMA guardian TO guardian_admin;
REVOKE SELECT ON user_stepup FROM guardian_admin;
REVOKE ALL ON audit_head FROM guardian_admin;
GRANT EXECUTE ON FUNCTION risk_context(uuid, timestamptz, uuid, uuid), verify_audit_chain() TO guardian_admin;

-- its own accounts and sessions (no other role can read password hashes or authenticator secrets)
GRANT SELECT, INSERT, UPDATE ON admins, admin_sessions TO guardian_admin;
GRANT SELECT, UPDATE ON system_settings TO guardian_admin;

-- control without money movement: only these columns, and no INSERT on transactions
GRANT UPDATE (status) ON users TO guardian_admin;
GRANT UPDATE (status) ON accounts TO guardian_admin;                 -- never balance
GRANT UPDATE (frozen) ON beneficiaries TO guardian_admin;
GRANT INSERT ON financial_policies TO guardian_admin;                -- a new policy version
GRANT UPDATE (state, reason) ON transactions TO guardian_admin;      -- CANCELLED only (trigger above)
GRANT UPDATE (superseded_at) ON approvals TO guardian_admin;         -- withdraw a challenge; never sign
GRANT UPDATE (frozen_at, frozen_reason) ON sessions TO guardian_admin;
GRANT UPDATE (revoked_at, revoked_reason) ON agent_identities TO guardian_admin;
GRANT INSERT ON audit_log TO guardian_admin;                         -- accounting

-- every process reads the switch; only the admin changes it
GRANT SELECT ON system_settings TO guardian_app, guardian_gateway, guardian_bankapp, guardian_auditor;

-- Agentic AI Banking Guardian -- simulated bank and security schema
-- Proposal Table 5.2 (3NF) + Security Specification v1.0 (HELD state, audit chain).
-- Runs once on a fresh database (docker-entrypoint-initdb.d) or via psql in CI.

CREATE SCHEMA IF NOT EXISTS guardian;
SET search_path = guardian, public;

-- ---------------------------------------------------------------- customers
CREATE TABLE users (
    user_id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name              text NOT NULL,
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'frozen')),
    session_assurance text NOT NULL DEFAULT 'password'
                      CHECK (session_assurance IN ('stepup', 'password', 'new_device')),
    created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE accounts (
    account_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL REFERENCES users,
    account_number text NOT NULL UNIQUE CHECK (account_number ~ '^[0-9]{14}$'),
    balance        numeric(14, 2) NOT NULL CHECK (balance >= 0),
    currency       char(3) NOT NULL DEFAULT 'PKR' CHECK (currency = 'PKR'),
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'frozen')),
    row_version    integer NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, user_id)               -- target of composite FKs below
);

CREATE TABLE beneficiaries (
    beneficiary_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL REFERENCES users,
    nickname        text NOT NULL,
    registered_name text NOT NULL,
    payee_account   text NOT NULL CHECK (payee_account ~ '^[A-Z0-9]{10,34}$'),  -- normalised (spec 6)
    payee_bank      text NOT NULL,
    verified        boolean NOT NULL DEFAULT false,
    frozen          boolean NOT NULL DEFAULT false,
    trusted         boolean NOT NULL DEFAULT false,                          -- allowlist (rule P7)
    added_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (beneficiary_id, user_id),
    UNIQUE (user_id, payee_account)
);
-- a nickname must resolve to exactly one beneficiary (spec 6, rule on names)
CREATE UNIQUE INDEX beneficiaries_nickname_per_user ON beneficiaries (user_id, lower(nickname));

CREATE TABLE financial_policies (
    policy_id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                   uuid NOT NULL REFERENCES users,
    version                   integer NOT NULL CHECK (version >= 1),
    per_txn_cap               numeric(14, 2) NOT NULL CHECK (per_txn_cap > 0),
    daily_cap                 numeric(14, 2) NOT NULL,
    weekly_cap                numeric(14, 2) NOT NULL,
    min_balance               numeric(14, 2) NOT NULL DEFAULT 0 CHECK (min_balance >= 0),
    agent_trusted_payees_only boolean NOT NULL DEFAULT false,
    effective_from            timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, version),
    CHECK (per_txn_cap <= daily_cap AND daily_cap <= weekly_cap)
);

-- ---------------------------------------------------------------- agents
CREATE TABLE agent_identities (
    agent_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL REFERENCES users,
    role            text NOT NULL,
    public_key      bytea NOT NULL CHECK (length(public_key) = 32),   -- Ed25519
    parent_agent_id uuid REFERENCES agent_identities,
    scope           jsonb NOT NULL,                                   -- tools, limits, budget
    expires_at      timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- payments
CREATE TABLE transactions (
    txn_id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL,
    account_id      uuid NOT NULL,
    beneficiary_id  uuid NOT NULL,
    amount          numeric(14, 2) NOT NULL CHECK (amount > 0),
    currency        char(3) NOT NULL DEFAULT 'PKR' CHECK (currency = 'PKR'),
    memo            text NOT NULL DEFAULT '' CHECK (length(memo) <= 500),
    state           text NOT NULL CHECK (state IN ('PROPOSED', 'HELD', 'PENDING_APPROVAL', 'SETTLED',
                                                   'CANCELLED', 'DENIED', 'BLOCKED', 'REJECTED')),
    hold_expires_at timestamptz,
    initiated_by    text NOT NULL CHECK (initiated_by IN ('user', 'agent')),
    agent_id        uuid REFERENCES agent_identities,
    idempotency_key text NOT NULL,
    version         integer NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now(),
    settled_at      timestamptz,
    -- the account and the beneficiary must both belong to the same user
    FOREIGN KEY (account_id, user_id) REFERENCES accounts (account_id, user_id),
    FOREIGN KEY (beneficiary_id, user_id) REFERENCES beneficiaries (beneficiary_id, user_id),
    UNIQUE (user_id, idempotency_key),                                -- SP5 exactly once
    CHECK (state <> 'HELD' OR hold_expires_at IS NOT NULL),           -- spec 9
    CHECK ((initiated_by = 'agent') = (agent_id IS NOT NULL)),
    CHECK ((state = 'SETTLED') = (settled_at IS NOT NULL))
);
CREATE INDEX transactions_account_time ON transactions (account_id, created_at);
CREATE INDEX transactions_held ON transactions (hold_expires_at) WHERE state = 'HELD';

CREATE TABLE risk_assessments (
    risk_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    txn_id       uuid NOT NULL REFERENCES transactions,
    score        numeric(6, 4) NOT NULL CHECK (score >= 0 AND score <= 1),
    level        text NOT NULL CHECK (level IN ('L0', 'L1', 'L2', 'L3', 'L3.5', 'L4', 'L5', 'L6')),
    features     jsonb NOT NULL,          -- immutable evidence snapshot (spec 7)
    provenance   jsonb NOT NULL,          -- label per argument (spec 6)
    rules_fired  text[] NOT NULL,
    spec_version text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE approvals (
    approval_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    txn_id         uuid NOT NULL REFERENCES transactions,
    challenge_hash bytea NOT NULL CHECK (length(challenge_hash) = 32),
    nonce          text NOT NULL UNIQUE,                               -- SP4 no replay
    signature      bytea CHECK (signature IS NULL OR length(signature) = 64),
    step_up        boolean NOT NULL DEFAULT false,
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    CHECK (used_at IS NULL OR signature IS NOT NULL)
);

CREATE TABLE agent_actions (
    action_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id         uuid NOT NULL REFERENCES agent_identities,
    txn_id           uuid REFERENCES transactions,
    tool             text NOT NULL,
    arguments        jsonb NOT NULL,
    delegation_chain jsonb NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- seed metadata
-- reference_now = the "now" the synthetic history was generated around; tests read it.
CREATE TABLE seed_runs (
    run_id        integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    seed          integer NOT NULL,
    users         integer NOT NULL,
    reference_now timestamptz NOT NULL,
    loaded_at     timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- audit (spec 10.4)
-- hash = sha256(prev_hash || receipt_text), computed by the database, not by the caller.
-- receipt_text is the canonical (RFC 8785) JSON the gateway produces.
CREATE TABLE audit_log (
    seq          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    txn_id       uuid REFERENCES transactions,
    action_id    uuid REFERENCES agent_actions,
    receipt_text text NOT NULL,
    receipt      jsonb GENERATED ALWAYS AS (receipt_text::jsonb) STORED,
    prev_hash    bytea NOT NULL CHECK (length(prev_hash) = 32),
    hash         bytea NOT NULL UNIQUE CHECK (length(hash) = 32),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION audit_log_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    last_hash bytea;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('guardian.audit_log'));    -- one writer at a time
    SELECT hash INTO last_hash FROM guardian.audit_log ORDER BY seq DESC LIMIT 1;
    NEW.prev_hash := coalesce(last_hash, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
    NEW.hash := sha256(NEW.prev_hash || convert_to(NEW.receipt_text, 'UTF8'));
    NEW.created_at := now();
    RETURN NEW;
END $$;

CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_chain();

CREATE FUNCTION audit_log_reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only (%)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_reject_change();

-- Returns NULL if the chain verifies end to end, else the first broken seq (SP8).
CREATE FUNCTION verify_audit_chain() RETURNS bigint LANGUAGE plpgsql STABLE AS $$
DECLARE
    r record;
    expected_prev bytea := '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea;
BEGIN
    FOR r IN SELECT seq, receipt_text, prev_hash, hash FROM guardian.audit_log ORDER BY seq LOOP
        IF r.prev_hash <> expected_prev
           OR r.hash <> sha256(r.prev_hash || convert_to(r.receipt_text, 'UTF8')) THEN
            RETURN r.seq;
        END IF;
        expected_prev := r.hash;
    END LOOP;
    RETURN NULL;
END $$;

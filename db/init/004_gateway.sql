-- Step 3: tables the tool gateway needs (Security Specification v1.0, Sections 5, 6, 9, 10).
-- Sessions and their transcript (the provenance source), user device keys and step-up,
-- per-call decisions (circuit breaker), and a state machine on transactions.
SET search_path = guardian, public;

-- ---------------------------------------------------------------- user credentials (trusted channel)
-- Ed25519 public keys of the customer's devices; approvals are signed with the private half (spec 10.2).
CREATE TABLE user_keys (
    key_id     text PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users,
    public_key bytea NOT NULL CHECK (length(public_key) = 32),
    label      text NOT NULL DEFAULT 'device',
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

-- Step-up for L5 (spec 10.2): a TOTP secret (RFC 6238) and the time of each successful step-up.
CREATE TABLE user_stepup (
    user_id      uuid PRIMARY KEY REFERENCES users,
    secret       bytea NOT NULL CHECK (length(secret) >= 16),
    last_counter bigint NOT NULL DEFAULT 0          -- a TOTP code works once
);
CREATE TABLE stepup_events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id  uuid NOT NULL REFERENCES users,
    at       timestamptz NOT NULL
);

-- ---------------------------------------------------------------- agent sessions
-- One customer conversation with the assistant, and the delegation token issued for it.
CREATE TABLE sessions (
    session_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL REFERENCES users,
    agent_id      uuid NOT NULL REFERENCES agent_identities,
    token_id      text NOT NULL UNIQUE,
    tools         text[] NOT NULL,                   -- the token's caveats, kept for commit-time checks
    max_per_call  numeric(14, 2) NOT NULL,
    budget        numeric(14, 2) NOT NULL,
    expires_at    timestamptz NOT NULL,
    assurance     text NOT NULL CHECK (assurance IN ('stepup', 'password', 'new_device')),
    created_at    timestamptz NOT NULL,
    frozen_at     timestamptz,                       -- circuit breaker (G5)
    frozen_reason text
);

-- The transcript. Only the trusted channel writes trusted user turns; every tool output is stored
-- as untrusted text (spec 6). Append-only, like the audit log.
CREATE TABLE session_turns (
    turn_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES sessions,
    role       text NOT NULL CHECK (role IN ('user', 'assistant', 'tool')),
    trusted    boolean NOT NULL,
    source     text NOT NULL,                        -- 'chat' or the tool name
    text       text NOT NULL CHECK (length(text) <= 20000),
    at         timestamptz NOT NULL,
    CHECK (trusted = (role = 'user'))                -- nothing but a user turn is trusted
);
CREATE INDEX session_turns_session ON session_turns (session_id, turn_id);

-- Values the customer confirmed in the bank's own interface (USER_CONFIRMED). A "yes" in chat is not one.
CREATE TABLE confirmations (
    confirmation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id      uuid NOT NULL REFERENCES sessions,
    field           text NOT NULL CHECK (field IN ('payee', 'amount')),
    value           text NOT NULL,
    at              timestamptz NOT NULL
);

-- The customer's simulated mailbox: what fetch_document reads. Its contents are attacker-controlled.
CREATE TABLE documents (
    doc_id      text PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users,
    sender      text NOT NULL,
    subject     text NOT NULL,
    body        text NOT NULL CHECK (length(body) <= 20000),
    received_at timestamptz NOT NULL
);

-- Request nonces: an agent request is accepted once (replay of a signed call fails G1).
CREATE TABLE request_nonces (
    token_id text NOT NULL,
    nonce    text NOT NULL,
    at       timestamptz NOT NULL,
    PRIMARY KEY (token_id, nonce)
);

-- One row per gateway call: what was asked, the level, the rules, what happened.
CREATE TABLE gateway_decisions (
    decision_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id  uuid REFERENCES sessions,
    tool        text NOT NULL,
    args        jsonb NOT NULL,
    level       text NOT NULL CHECK (level IN ('L0', 'L1', 'L2', 'L3', 'L3.5', 'L4', 'L5', 'L6')),
    rules       text[] NOT NULL,
    outcome     text NOT NULL,
    txn_id      uuid REFERENCES transactions,
    at          timestamptz NOT NULL
);
CREATE INDEX gateway_decisions_session ON gateway_decisions (session_id, at);

-- The agent may ask the customer to add a payee (T6); only the customer adds it, in the app.
CREATE TABLE beneficiary_requests (
    request_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users,
    session_id uuid NOT NULL REFERENCES sessions,
    account    text NOT NULL,
    note       text NOT NULL DEFAULT '',
    status     text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'added', 'dismissed')),
    at         timestamptz NOT NULL
);

-- ---------------------------------------------------------------- transactions: gateway columns
ALTER TABLE transactions
    ADD COLUMN session_id     uuid REFERENCES sessions,
    ADD COLUMN token_id       text,
    ADD COLUMN level          text CHECK (level IN ('L0', 'L1', 'L2', 'L3', 'L3.5', 'L4', 'L5', 'L6')),
    ADD COLUMN reason         text,
    ADD COLUMN agent_note     text CHECK (length(agent_note) <= 4000);   -- what the assistant said; unverified

ALTER TABLE approvals
    ADD COLUMN level         text NOT NULL DEFAULT 'L4' CHECK (level IN ('L4', 'L5')),
    ADD COLUMN challenge     text,                   -- the canonical JSON that was hashed
    ADD COLUMN key_id        text REFERENCES user_keys,
    ADD COLUMN created_at    timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN declined_at   timestamptz,
    ADD COLUMN superseded_at timestamptz;
-- at most one open challenge per transfer
CREATE UNIQUE INDEX approvals_one_open ON approvals (txn_id)
    WHERE used_at IS NULL AND declined_at IS NULL AND superseded_at IS NULL;

-- State machine and immutability (SP1, SP3, SP6): what was decided on cannot change afterwards,
-- and a finished transfer stays finished, whoever holds the database credentials.
CREATE FUNCTION transactions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.user_id, NEW.account_id, NEW.beneficiary_id, NEW.amount, NEW.currency, NEW.memo,
        NEW.initiated_by, NEW.agent_id, NEW.idempotency_key, NEW.created_at, NEW.session_id, NEW.token_id,
        NEW.agent_note)
       IS DISTINCT FROM
       (OLD.user_id, OLD.account_id, OLD.beneficiary_id, OLD.amount, OLD.currency, OLD.memo,
        OLD.initiated_by, OLD.agent_id, OLD.idempotency_key, OLD.created_at, OLD.session_id, OLD.token_id,
        OLD.agent_note) THEN
        RAISE EXCEPTION 'transfer % is immutable once proposed', OLD.txn_id USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state <> OLD.state AND NOT (
        (OLD.state = 'PROPOSED' AND NEW.state IN ('HELD', 'PENDING_APPROVAL', 'SETTLED', 'BLOCKED', 'REJECTED'))
     OR (OLD.state = 'HELD' AND NEW.state IN ('SETTLED', 'PENDING_APPROVAL', 'REJECTED', 'CANCELLED'))
     OR (OLD.state = 'PENDING_APPROVAL' AND NEW.state IN ('SETTLED', 'DENIED', 'REJECTED', 'CANCELLED'))
    ) THEN
        RAISE EXCEPTION 'transfer %: % -> % is not allowed', OLD.txn_id, OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state = OLD.state AND OLD.state IN ('SETTLED', 'CANCELLED', 'DENIED', 'BLOCKED', 'REJECTED') THEN
        RAISE EXCEPTION 'transfer % is final (%)', OLD.txn_id, OLD.state USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    NEW.version := OLD.version + 1;
    RETURN NEW;
END $$;
CREATE TRIGGER transactions_guard BEFORE UPDATE ON transactions
    FOR EACH ROW EXECUTE FUNCTION transactions_guard();

-- Transcript turns are evidence: append-only.
CREATE TRIGGER session_turns_no_change BEFORE UPDATE OR DELETE ON session_turns
    FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change();

-- ---------------------------------------------------------------- privileges
GRANT SELECT, INSERT, UPDATE ON user_keys, user_stepup, sessions, gateway_decisions,
      beneficiary_requests TO guardian_app;
GRANT SELECT, INSERT ON stepup_events, session_turns, confirmations, request_nonces, documents TO guardian_app;
GRANT SELECT ON user_keys, sessions, session_turns, confirmations, gateway_decisions,
      beneficiary_requests, stepup_events, documents TO guardian_auditor;

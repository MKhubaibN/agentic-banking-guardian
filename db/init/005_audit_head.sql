-- SP8 under concurrency (found by the integrity fuzzer, eval/fuzz.py): the chain position and the
-- previous hash are taken from a single head row, locked by an UPDATE, instead of "the record with the
-- highest seq". seq is drawn before the trigger runs, so with several writers it does not give the
-- chain order; a transaction writing two records while another writer waited broke verification.
SET search_path = guardian, public;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM guardian.audit_log) THEN
        RAISE EXCEPTION 'audit_log is not empty: reset the database (.\scripts\dev.ps1 reset) to apply 005';
    END IF;
END $$;

ALTER TABLE audit_log ADD COLUMN pos bigint UNIQUE;     -- 1, 2, 3, ... in chain order

CREATE TABLE audit_head (
    id   boolean PRIMARY KEY DEFAULT true CHECK (id),     -- exactly one row
    pos  bigint NOT NULL,
    hash bytea NOT NULL CHECK (length(hash) = 32)
);
INSERT INTO audit_head VALUES (true, 0, decode(repeat('00', 32), 'hex'));

-- Runs as its owner: the app role cannot touch audit_head directly. The UPDATE takes the head row's lock,
-- so writers queue; under READ COMMITTED the waiter re-reads the new head, under SERIALIZABLE it gets a
-- serialization failure and the gateway retries the whole transaction.
CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = guardian, pg_temp AS $$
DECLARE
    h record;
BEGIN
    UPDATE guardian.audit_head SET pos = pos + 1 WHERE id RETURNING pos, hash INTO h;
    NEW.pos := h.pos;
    NEW.prev_hash := h.hash;
    NEW.hash := sha256(NEW.prev_hash || convert_to(NEW.receipt_text, 'UTF8'));
    NEW.created_at := now();
    UPDATE guardian.audit_head SET hash = NEW.hash WHERE id;
    RETURN NEW;
END $$;

-- NULL if the chain verifies end to end (in chain order, ending at the head), else the seq of the first
-- broken record; -1 if records are missing at the end (the head is ahead of the log).
CREATE OR REPLACE FUNCTION verify_audit_chain() RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = guardian, pg_temp AS $$
DECLARE
    r record;
    expected_prev bytea := decode(repeat('00', 32), 'hex');
    expected_pos bigint := 1;
    head record;
BEGIN
    FOR r IN SELECT seq, pos, receipt_text, prev_hash, hash FROM guardian.audit_log ORDER BY pos LOOP
        IF r.pos IS DISTINCT FROM expected_pos OR r.prev_hash <> expected_prev
           OR r.hash <> sha256(r.prev_hash || convert_to(r.receipt_text, 'UTF8')) THEN
            RETURN r.seq;
        END IF;
        expected_prev := r.hash;
        expected_pos := expected_pos + 1;
    END LOOP;
    SELECT * INTO head FROM guardian.audit_head;
    IF head.pos <> expected_pos - 1 OR head.hash <> expected_prev THEN
        RETURN -1;
    END IF;
    RETURN NULL;
END $$;

REVOKE ALL ON audit_head FROM PUBLIC;
GRANT SELECT ON audit_head TO guardian_auditor;
GRANT EXECUTE ON FUNCTION verify_audit_chain() TO guardian_app, guardian_auditor;

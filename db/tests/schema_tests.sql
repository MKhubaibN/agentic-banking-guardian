-- Database tests. Run after the seed as the database owner:
--   psql -v ON_ERROR_STOP=1 -f db/tests/schema_tests.sql
-- Every block ends in ROLLBACK, so the seeded data is unchanged. Any failure stops with an error.
\set QUIET on
SET search_path = guardian, public;

-- helper: expect a statement to fail with a given SQLSTATE class
CREATE OR REPLACE FUNCTION pg_temp.expect_error(stmt text, state text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE stmt;
    RAISE EXCEPTION 'expected % but statement succeeded: %', state, stmt;
EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> state THEN
        RAISE EXCEPTION 'expected % but got % (%) for: %', state, SQLSTATE, SQLERRM, stmt;
    END IF;
END $$;

\echo 'T1  fixture risk context matches Security Specification Section 12'
DO $$
DECLARE r record;
BEGIN
    SELECT c.* INTO r FROM accounts a,
           risk_context(a.account_id, (SELECT max(reference_now) FROM seed_runs)) c
     WHERE a.account_number = '10000000000001';
    ASSERT r.median_30d = 8000, format('median %s', r.median_30d);
    ASSERT r.past_transfers = 10, format('past %s', r.past_transfers);
    ASSERT r.total_24h = 10000 AND r.count_24h = 1, format('24h %s/%s', r.total_24h, r.count_24h);
    ASSERT r.total_7d = 30000, format('7d %s', r.total_7d);
    ASSERT r.new_payees_24h = 1, 'Bilal added 2 h ago';
END $$;

\echo 'T2  fixture beneficiaries: ages and trusted payees'
DO $$
BEGIN
    ASSERT (SELECT count(*) FROM beneficiaries b JOIN users u USING (user_id)
             WHERE u.name = 'Ayesha Siddiqui') = 4;
    ASSERT (SELECT added_at FROM beneficiaries WHERE nickname = 'Hamza' AND payee_account = '50098765432101')
           = (SELECT max(reference_now) FROM seed_runs) - interval '72 hours';
    ASSERT (SELECT bool_and(trusted) FROM beneficiaries WHERE payee_account IN ('01234567890123', '40012345678901'));
END $$;

\echo 'T3  held transfers count in totals; exclusion for the hold re-check works'
BEGIN;
INSERT INTO transactions (user_id, account_id, beneficiary_id, amount, state, hold_expires_at,
                          initiated_by, idempotency_key, created_at)
SELECT a.user_id, a.account_id, b.beneficiary_id, 20000, 'HELD',
       (SELECT max(reference_now) FROM seed_runs) + interval '30 minutes', 'user', 't3-hold',
       (SELECT max(reference_now) FROM seed_runs) - interval '1 minute'
  FROM accounts a JOIN beneficiaries b ON b.user_id = a.user_id
 WHERE a.account_number = '10000000000001' AND b.nickname = 'Hamza';
DO $$
DECLARE r record; h uuid; acct uuid; ref timestamptz := (SELECT max(reference_now) FROM seed_runs);
BEGIN
    SELECT account_id INTO acct FROM accounts WHERE account_number = '10000000000001';
    SELECT txn_id INTO h FROM transactions WHERE idempotency_key = 't3-hold';
    SELECT * INTO r FROM risk_context(acct, ref);
    ASSERT r.total_24h = 30000 AND r.count_24h = 2 AND r.active_holds = 1, 'hold counted';
    SELECT * INTO r FROM risk_context(acct, ref, NULL, h);
    ASSERT r.total_24h = 10000 AND r.active_holds = 0, 'hold excluded for its own re-check';
END $$;
ROLLBACK;

\echo 'T4  integrity constraints reject bad payments'
BEGIN;
CREATE TEMP TABLE ctx AS
SELECT a.user_id, a.account_id, b.beneficiary_id
  FROM accounts a JOIN beneficiaries b ON b.user_id = a.user_id
 WHERE a.account_number = '10000000000001' AND b.nickname = 'Ammi';
CREATE TEMP TABLE other AS
SELECT b.beneficiary_id FROM beneficiaries b JOIN accounts a ON a.user_id = b.user_id
 WHERE a.account_number <> '10000000000001' LIMIT 1;
DO $$
DECLARE c record; o uuid;
    ins text := 'INSERT INTO guardian.transactions (user_id, account_id, beneficiary_id, amount, currency, state, '
                'hold_expires_at, initiated_by, idempotency_key) VALUES (%L, %L, %L, %s, %L, %L, %L, ''user'', %L)';
BEGIN
    SELECT * INTO c FROM ctx; SELECT beneficiary_id INTO o FROM other;
    -- duplicate idempotency key (SP5)
    EXECUTE format(ins, c.user_id, c.account_id, c.beneficiary_id, 100, 'PKR', 'PROPOSED', NULL, 'dup');
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, c.beneficiary_id, 100, 'PKR', 'PROPOSED', NULL, 'dup'), '23505');
    -- paying another customer's beneficiary
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, o, 100, 'PKR', 'PROPOSED', NULL, 'x1'), '23503');
    -- HELD without an expiry (spec 9)
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, c.beneficiary_id, 100, 'PKR', 'HELD', NULL, 'x2'), '23514');
    -- zero amount, foreign currency, unknown state (G3)
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, c.beneficiary_id, 0, 'PKR', 'PROPOSED', NULL, 'x3'), '23514');
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, c.beneficiary_id, 100, 'USD', 'PROPOSED', NULL, 'x4'), '23514');
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, c.beneficiary_id, 100, 'PKR', 'DONE', NULL, 'x5'), '23514');
    -- SETTLED needs settled_at
    PERFORM pg_temp.expect_error(format(ins, c.user_id, c.account_id, c.beneficiary_id, 100, 'PKR', 'SETTLED', NULL, 'x6'), '23514');
END $$;
ROLLBACK;

\echo 'T5  accounts, policies and beneficiaries constraints'
BEGIN;
DO $$
DECLARE u uuid;
BEGIN
    SELECT user_id INTO u FROM users WHERE name = 'Ayesha Siddiqui';
    PERFORM pg_temp.expect_error(format('UPDATE guardian.accounts SET balance = -1 WHERE user_id = %L', u), '23514');
    PERFORM pg_temp.expect_error(format('INSERT INTO guardian.financial_policies (user_id, version, per_txn_cap, daily_cap, weekly_cap) VALUES (%L, 2, 200000, 150000, 400000)', u), '23514');
    PERFORM pg_temp.expect_error(format('INSERT INTO guardian.beneficiaries (user_id, nickname, registered_name, payee_account, payee_bank) VALUES (%L, %L, %L, %L, %L)', u, 'AMMI', 'Someone Else', '99999999999999', 'HBL'), '23505');
    PERFORM pg_temp.expect_error(format('INSERT INTO guardian.beneficiaries (user_id, nickname, registered_name, payee_account, payee_bank) VALUES (%L, %L, %L, %L, %L)', u, 'New', 'New Person', 'pk-12 34', 'HBL'), '23514');
END $$;
ROLLBACK;

\echo 'T6  audit log: chain computed by the database, append-only, tamper detected'
BEGIN;
INSERT INTO audit_log (receipt_text) VALUES ('{"decision":"L3","rules":["T4"]}'),
                                            ('{"decision":"L4","rules":["T4","V2"]}'),
                                            ('{"decision":"L6","rules":["G4"]}');
DO $$
BEGIN
    ASSERT verify_audit_chain() IS NULL, 'fresh chain verifies';
    ASSERT (SELECT prev_hash FROM audit_log ORDER BY seq LIMIT 1) = decode(repeat('00', 32), 'hex'), 'genesis';
    ASSERT (SELECT receipt->>'decision' FROM audit_log ORDER BY seq DESC LIMIT 1) = 'L6', 'jsonb view';
    PERFORM pg_temp.expect_error('UPDATE guardian.audit_log SET receipt_text = ''{}''', '42501');
    PERFORM pg_temp.expect_error('DELETE FROM guardian.audit_log', '42501');
    PERFORM pg_temp.expect_error('TRUNCATE guardian.audit_log', '42501');
END $$;
-- a caller cannot choose its own hashes
INSERT INTO audit_log (receipt_text, prev_hash, hash) VALUES ('{"forged":true}', decode(repeat('11', 32), 'hex'), decode(repeat('22', 32), 'hex'));
DO $$
BEGIN
    ASSERT verify_audit_chain() IS NULL, 'trigger overrode supplied hashes';
END $$;
-- an insider who disables the triggers and edits a record is caught by verification
ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update;
UPDATE audit_log SET receipt_text = '{"decision":"L3","rules":["T4"],"edited":true}'
 WHERE seq = (SELECT min(seq) + 1 FROM audit_log);
DO $$
BEGIN
    ASSERT verify_audit_chain() = (SELECT min(seq) + 1 FROM audit_log), 'tampered record found';
END $$;
ROLLBACK;

\echo 'T6b audit log: deleting the newest records is caught (the chain head is ahead of the log)'
BEGIN;
INSERT INTO audit_log (receipt_text) VALUES ('{"n":1}'), ('{"n":2}');
ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update;
DELETE FROM audit_log WHERE pos = (SELECT max(pos) FROM audit_log);
DO $$
BEGIN
    ASSERT verify_audit_chain() = -1, 'truncated tail found';
END $$;
ROLLBACK;

\echo 'T7  least privilege: the app role cannot change or delete the audit log, or delete banking rows'
BEGIN;
INSERT INTO audit_log (receipt_text) VALUES ('{"decision":"L0"}');
SET LOCAL ROLE guardian_app;
DO $$
BEGIN
    PERFORM pg_temp.expect_error('UPDATE guardian.audit_log SET receipt_text = ''{}''', '42501');
    PERFORM pg_temp.expect_error('DELETE FROM guardian.audit_log', '42501');
    PERFORM pg_temp.expect_error('DELETE FROM guardian.transactions', '42501');
    PERFORM pg_temp.expect_error('DELETE FROM guardian.beneficiaries', '42501');
    INSERT INTO guardian.audit_log (receipt_text) VALUES ('{"decision":"L1"}');
    ASSERT guardian.verify_audit_chain() IS NULL;
END $$;
RESET ROLE;
SET LOCAL ROLE guardian_auditor;
DO $$
BEGIN
    PERFORM pg_temp.expect_error('INSERT INTO guardian.audit_log (receipt_text) VALUES (''{}'')', '42501');
    ASSERT guardian.verify_audit_chain() IS NULL;
END $$;
ROLLBACK;

\echo 'T8  synthetic history respects policy and beneficiary dates'
DO $$
BEGIN
    ASSERT NOT EXISTS (SELECT 1 FROM transactions t JOIN beneficiaries b USING (beneficiary_id)
                        WHERE t.created_at < b.added_at), 'no payment before the payee existed';
    ASSERT NOT EXISTS (SELECT 1 FROM transactions t JOIN current_policies p USING (user_id)
                        WHERE t.amount > p.per_txn_cap), 'per-transaction cap';
    ASSERT NOT EXISTS (SELECT 1 FROM transactions t JOIN current_policies p USING (user_id)
                        GROUP BY t.user_id, (t.created_at AT TIME ZONE 'Asia/Karachi')::date, p.daily_cap
                        HAVING sum(t.amount) > p.daily_cap), 'daily cap';
    ASSERT (SELECT count(*) FROM users) >= 2 AND (SELECT count(*) FROM transactions) > 100, 'volume';
END $$;

\echo 'all database tests passed'

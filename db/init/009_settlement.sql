-- SEC-05: balances change only by settling a real transaction.
--
-- Finding (eval/system_attacks.py, A11-S06, 19 Dec 2026): the gateway's and the bank app's database roles
-- held UPDATE (balance) on accounts so that they could settle, which also let a compromised process credit
-- or debit any amount directly, outside every transaction and every audit record. Settlement now goes
-- through settle_txn(): it debits exactly the amount of an existing, unsettled transaction of that account,
-- respects the customer's minimum balance, and marks the transaction SETTLED in the same statement.
-- No application role can write a balance any more; the state-transition triggers still apply.
SET search_path = guardian, public;

CREATE OR REPLACE FUNCTION settle_txn(p_txn uuid, p_now timestamptz) RETURNS numeric
LANGUAGE plpgsql SECURITY DEFINER SET search_path = guardian, pg_temp AS $$
DECLARE
    t   record;
    minb numeric;
    nb  numeric;
BEGIN
    SELECT txn_id, account_id, user_id, amount, state INTO t FROM transactions WHERE txn_id = p_txn FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown transaction %', p_txn USING ERRCODE = '22023';
    END IF;
    IF t.state NOT IN ('PROPOSED', 'HELD', 'PENDING_APPROVAL') THEN
        RAISE EXCEPTION 'transaction % cannot be settled from state %', p_txn, t.state USING ERRCODE = '22023';
    END IF;
    SELECT p.min_balance INTO minb FROM current_policies p WHERE p.user_id = t.user_id;
    UPDATE accounts SET balance = balance - t.amount, row_version = row_version + 1
     WHERE account_id = t.account_id AND balance - t.amount >= COALESCE(minb, 0)
    RETURNING balance INTO nb;
    IF nb IS NULL THEN
        UPDATE transactions SET state = 'REJECTED', reason = 'insufficient funds' WHERE txn_id = p_txn;
        RETURN NULL;
    END IF;
    UPDATE transactions SET state = 'SETTLED', settled_at = p_now WHERE txn_id = p_txn;
    RETURN nb;
END $$;

REVOKE ALL ON FUNCTION settle_txn(uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION settle_txn(uuid, timestamptz) TO guardian_app, guardian_gateway, guardian_bankapp;

REVOKE UPDATE (balance, row_version) ON accounts FROM guardian_gateway, guardian_bankapp;
REVOKE UPDATE ON accounts FROM guardian_app;
GRANT UPDATE (status) ON accounts TO guardian_app;   -- unchanged behaviour for anything but the balance

-- Read-side functions the decision point needs (Security Specification v1.0, Sections 7 and 8).
SET search_path = guardian, public;

-- Current policy = highest version already in effect.
CREATE VIEW current_policies AS
SELECT DISTINCT ON (user_id) *
FROM financial_policies
WHERE effective_from <= now()
ORDER BY user_id, version DESC;

-- Inputs for the risk features f1, f5, f6 and rules P2, C1-C4, for one account at time p_at.
-- Window totals count SETTLED, PENDING_APPROVAL and HELD transfers (spec 8); p_exclude_txn
-- leaves one transaction out, as the hold re-check requires (spec 9, rule 5).
CREATE FUNCTION risk_context(p_account uuid, p_at timestamptz DEFAULT now(),
                             p_beneficiary uuid DEFAULT NULL, p_exclude_txn uuid DEFAULT NULL)
RETURNS TABLE (
    median_30d       numeric,
    past_transfers   integer,
    total_24h        numeric,
    count_24h        integer,
    total_7d         numeric,
    same_payee_24h   integer,
    new_payees_24h   integer,
    active_holds     integer
) LANGUAGE sql STABLE AS $$
    WITH live AS (
        SELECT t.* FROM guardian.transactions t
        WHERE t.account_id = p_account
          AND t.state IN ('SETTLED', 'PENDING_APPROVAL', 'HELD')
          AND t.created_at <= p_at
          AND t.txn_id IS DISTINCT FROM p_exclude_txn
    )
    SELECT
        (SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY amount)
           FROM live WHERE state = 'SETTLED' AND created_at > p_at - interval '30 days')::numeric,
        (SELECT count(*) FROM live WHERE state = 'SETTLED' AND created_at > p_at - interval '30 days')::int,
        (SELECT coalesce(sum(amount), 0) FROM live WHERE created_at > p_at - interval '24 hours'),
        (SELECT count(*) FROM live WHERE created_at > p_at - interval '24 hours')::int,
        (SELECT coalesce(sum(amount), 0) FROM live WHERE created_at > p_at - interval '7 days'),
        (SELECT count(*) FROM live WHERE created_at > p_at - interval '24 hours'
                                     AND beneficiary_id = p_beneficiary)::int,
        (SELECT count(*) FROM guardian.beneficiaries b
           JOIN guardian.accounts a ON a.user_id = b.user_id
          WHERE a.account_id = p_account AND b.added_at > p_at - interval '24 hours'
            AND b.added_at <= p_at)::int,
        (SELECT count(*) FROM live WHERE state = 'HELD')::int
$$;

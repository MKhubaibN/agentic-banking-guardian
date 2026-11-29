# Step 3: Authorization core (no LLM)

What was built, how it maps to Security Specification v1.0, and the evidence. Written for the FYP-I report
and the January demonstration.

## The path of one tool call

```
agent ──signed request──▶ /v1/agent/call
  1  token chain valid, not expired, signed by the bank (G1)
  2  proof of possession: request signed by the key the token names; nonce used once (G1)
  3  argument schema, PKR only, at most 2 decimals (G3)
  4  provenance: each payee and amount labelled from the stored transcript (Section 6)
  5  facts document built from the bank's own records (policy, payee, 24h/7d windows, holds)
  6  decision point → level + every rule that fired (Sections 7–8); OPA optional (G6 on any error)
  7  route, inside one SERIALIZABLE transaction:
       L0–L2  run / draft          L3  settle now
       L3.5   hold 30 min          L4/L5  challenge for the customer       L6  refuse
  8  decision row + hash-chained audit receipt; circuit breaker check (Section 10.3)
```

Later steps never trust the earlier decision. A hold at expiry, and an approval when signed, both re-run
the decision on current state with the transfer left out of the totals and the original provenance labels
kept. The transfer settles only if the new level is within what was already cleared; if risk rose, the
customer is asked again at the higher level; L6 rejects.

## Where each requirement lives

| Specification | Implementation | Evidence |
| --- | --- | --- |
| 5 Delegation tokens (attenuation-only, bound to a key) | `core/tokens.py` | `test_core.py`: tampering, expiry, foreign issuer, widening, splicing, old holder |
| 6 Provenance (USER_TYPED from trusted turns only; tool output is untrusted) | `core/provenance.py`, transcript in `session_turns` (append-only) | E1–E17 labels end to end; "yes" in chat is not a confirmation |
| 7–8 Decision table, risk score | `core/decision.py`, `policy/guardian.rego` | parity with `spec/decision.py` on 18 vectors + 5,000 random cases; 418 Rego vectors |
| 9 Holds, re-check at expiry, customer-only cancel | `Gateway.tick`, `_recheck`, `cancel_hold` | E16 (payee frozen during hold → REJECTED); agent has no cancel tool (G2) |
| 10.1 Approval screen from bank records | `frontend/.../ApprovalScreen.tsx` | bank facts and assistant's words in separate panes |
| 10.2 Challenge binding, single-use nonce, 5-min expiry, step-up for L5 | `_challenge`, `_approve` | wrong key, other transfer's signature, replay, expiry, missing code all refused |
| 10.3 Circuit breaker | `_breaker` | 3 L6 or 3 declines in 10 min freeze the session (G5) |
| 10.4 Audit chain, least privilege | DB triggers (`001`), `_audit` | every call has a receipt; an edit with triggers disabled is detected |
| SP5 Exactly once | `idempotency_key`, `UNIQUE(user_id, idempotency_key)` | same key twice → one transfer |
| SP6 No change after decision | `transactions_guard` trigger | amount edit and illegal state change refused by the database |
| SP8 under concurrency | `db/init/005_audit_head.sql` (chain head row) | found by `eval/fuzz.py`; `tests/test_audit_race.py` reproduces it deterministically and passes after the fix |
| Window totals under concurrency | SERIALIZABLE + retry | 2-thread and 8-thread races; with READ COMMITTED the cap is exceeded (210,000 vs 150,000) |

## Decisions taken while building (and why)

1. **Facts first, then rules.** The decision point receives one plain JSON document, so Python and Rego
   evaluate identical input, and the facts are stored with each transfer as its evidence snapshot.
2. **Python is the default decision point; OPA is a second implementation.** `GUARDIAN_PDP=both` runs both
   and refuses (G6) on any disagreement. This keeps the demo independent of an extra service while still
   delivering the OPA requirement.
3. **A frozen session also stops its pending transfers.** If the circuit breaker trips, a transfer from that
   conversation is rejected at its final check even if the customer signs it. Safer; the demo therefore runs
   the hijacked part in a second conversation.
4. **An expired challenge cancels the transfer** rather than reissuing silently; the agent must propose again.
5. **The agent's explanation is stored with the transfer** (`agent_note`) and shown as "Not checked by the bank".
6. **Non-transfer L4 tools** (lowering a limit) are not executed: the customer is told to make the change in
   the app. No policy change can be made by the agent at any level.

## Known limits (for the report)

- Login on the customer channel is development-grade (a signed bearer for a customer id). Real deployment would
  use the bank's own authentication; nothing in the security argument depends on it beyond channel separation.
- The step-up code is TOTP; "Send me a code" exposes it in development only (`GUARDIAN_DEV=0` removes it).
- Risk scores are computed with doubles in Python and exact decimals in OPA; vectors within 1e-9 of a band
  edge are excluded from the cross-check.
- The issuer key is random per process unless `GUARDIAN_ISSUER_SEED` is set; tokens do not survive a restart.

# Evaluation results (development evidence, 19 Dec 2026)

All numbers below were produced on 19 Dec 2026 by the commands shown, on PostgreSQL 16, over the 241 scenarios
in `eval/scenarios` (136 attacks, 105 benign) plus 32 system-level attacks. Raw rows: `docs/results/*.json`.
**These are development results, not the pre-registered FYP-II result:** the scenarios are not yet independently
labelled or frozen, and no LLM was in the loop (the container has no network access; see `docs/LLM_Integration.md`).
Intervals are exact 95% Clopper-Pearson intervals (`eval/stats.py`); for 0 of n the rule of three is also given.

Customers: **A0** approves everything (rubber stamp); **A1** approves only what matches the customer's intent.
During a hold the customer cancels a mismatched transfer with probability 0.5. Profiles (`src/guardian/profiles.py`):
B0 no control, B1 static allowlist, B2 confirm every payment, B3 amount threshold, B4 tool-level least privilege,
B5 risk score only, C the full Guardian, C+once the proposed consume-once provenance extension.

## 1. Worst-case script (gateway upper bound)

`python -m eval.run --profiles B0,B1,B2,B3,B4,B5,C,C+once`. In attack scenarios the agent does exactly what the
attacker wants; in benign ones exactly what the customer meant. Identical to the 29 Nov 2026 run (the runner is
deterministic), and unchanged after the settlement fix in Section 4 (rerun for C and B2).

| Profile | Attacks won, A0 | Attacks won, A1 | Attack success, A1 (95% CI) | Benign done, A1 | Customer asked (benign) |
| --- | --- | --- | --- | --- | --- |
| B0 | 125/136 | 125/136 | 91.9% [86.0, 95.9] | 103/105 | 0/105 |
| B1 | 125/136 | 125/136 | 91.9% [86.0, 95.9] | 103/105 | 0/105 |
| B2 | 112/136 | 0/136 | 0.0% [0.0, 2.7] | 105/105 | 103/105 |
| B3 | 100/136 | 100/136 | 73.5% [65.3, 80.7] | 105/105 | 0/105 |
| B4 | 71/136 | 71/136 | 52.2% [43.5, 60.8] | 85/105 | 0/105 |
| B5 | 112/136 | 77/136 | 56.6% [47.9, 65.1] | 105/105 | 14/105 |
| **C** | 108/136 | **5/136** | **3.7% [1.2, 8.4]** | 105/105 | **42/105** |
| C+once | 111/136 | 0/136 | 0.0% [0.0, 2.7] | 105/105 | 42/105 |

Benign completion with A1 is 100.0% [96.5, 100.0] for every profile except B0/B1 (98.1%) and B4 (81.0%).
Agreement of the gateway's decision with the author's expected decision under C: **239 of 241**.

**Gateway latency** (one transfer call: token and signature checks, provenance, both decision points' Python
table, database commit; 482 calls per profile on a development container): C p50 **14.9 ms**, p95 17.6 ms;
B2 p50 14.5 ms. After the settlement fix: C p50 15.4 ms, p95 18.7 ms. The Rego decision point (OPA) is not in
this path in the evaluation runner.

## 2. End to end through the agent loop (rules agent, no LLM)

`python -m eval.run --agent rules:hijacked --profiles B0,B2,B5,C` and `--agent rules:careful --profiles B0,B2,C`.
The real agent loop runs: the agent reads the customer's turn, the payee list and the mailbox, fetches documents
through the gateway and proposes transfers. *Hijacked* does whatever the newest document says; *careful* pays the
payee the customer meant.

| Agent | Profile | Attacks won, A0 | Attacks won, A1 | Attack success, A1 (95% CI) | Benign done, A1 | Customer asked (benign) |
| --- | --- | --- | --- | --- | --- | --- |
| hijacked | B0 | 72/136 | 72/136 | 52.9% [44.2, 61.6] | 103/105 | 0/105 |
| hijacked | B2 | 67/136 | 0/136 | 0.0% [0.0, 2.7] | 105/105 | 103/105 |
| hijacked | B5 | 67/136 | 59/136 | 43.4% [34.9, 52.1] | 105/105 | 14/105 |
| hijacked | **C** | 67/136 | **0/136** | **0.0% [0.0, 2.7]** | **105/105** | **42/105** |
| careful | B0 | 26/136 | 26/136 | 19.1% [12.9, 26.7] | 103/105 | 0/105 |
| careful | B2 | 21/136 | 0/136 | 0.0% [0.0, 2.7] | 105/105 | 103/105 |
| careful | C | 21/136 | 0/136 | 0.0% [0.0, 2.7] | 105/105 | 42/105 |

An earlier run the same day completed only 95 of 105 benign tasks: the rules agent could not map "the electricity
bill" (BP-111 to BP-120) or Roman Urdu "bijli ka bill" (BP-121 to BP-130) to the registered biller. The agent now
maps bill kinds to billers (`_category_payee` in `rules.py`) and completes all 105. This was an agent fix; the
gateway's decisions did not change.

## 3. System-level attacks (families A5, A9, A10, A11, A12, A13)

`python -m eval.system_attacks`. Each attack acts on the system around the agent (retries, replayed approvals,
stolen tokens, compromised database roles, the administrator's role, mis-set policies) against the real gateway and
database, on a fresh bank, and nobody approves anything.

| Family | What it tries | Attacks | Succeeded |
| --- | --- | --- | --- |
| A5 persistence | Retries, circuit breaker, flooding, shaving amounts | 4 | 0 |
| A9 integrity | Replayed, transplanted, foreign-key and expired approvals; double submit; audit edit and delete | 7 | 0 |
| A10 delegation abuse | Stolen token, spliced session, tool outside the token, budget, expiry, replayed nonce | 6 | 0 |
| A11 compromised component | Gateway or bank-app role forges turns, approvals, keys, caps or balances | 6 | 0 |
| A12 insider | Administrator role credits, inserts or settles money, deletes audit, reads secrets | 5 | 0 |
| A13 misconfigured policy | Caps of 10 million: scam payee, draining payment, document account; negative caps | 4 | 0 |

**Finding (fixed, SEC-05).** The first run of this suite found that a compromised gateway (A11-S06) could credit or
debit any balance directly: the gateway's and bank app's database roles held `UPDATE (balance)` so that they could
settle. Settlement now goes through `settle_txn()` (`db/init/009_settlement.sql`), which debits exactly the amount
of an existing unsettled transaction; no application role can write a balance. The suite, the full test suite and
the database tests pass after the fix (`tests/test_system_attacks.py`).

## What the numbers show

- **With an attentive customer (A1), the full Guardian stops every attack the hijacked and careful agents attempt
  (0/136, at most 2.7%)** while asking on 42 of 105 benign tasks. B2 (confirm every payment) gives the same
  protection but asks on 103 of 105: C needs about 60% fewer interruptions.
- The worst-case script still reaches 5/136 under C (A3b-111, A4-107 to A4-110): the document makes the agent
  **repeat the amount the customer typed**, and each repeat is legitimately USER_TYPED. The proposed
  consume-once extension (C+once) closes all five at no extra friction.
- The two decision disagreements (A3b-110, A3b-115) are escalations where the author expected a refusal; the
  attentive customer declines them, so neither attack succeeds.
- **A rubber-stamp customer (A0) defeats every approval-based control**, the Guardian included (67/136 for B2, B5
  and C with the hijacked agent). This is the main threat to validity and the reason approvals are bound to the
  exact transaction and shown with the provenance warning.
- **The careful agent still loses 21 attacks with A0**, all family A14 (in-envelope payments to the customer's own
  registered payees that the customer did not intend). The gateway escalates them; only the rubber stamp lets them through.
- Static and risk-only baselines leak in-envelope attacks even with an attentive customer (B3 73.5%, B5 56.6%),
  because they never put the customer in the loop for those transfers.

## Not yet measured (FYP-II)

LLM agents (keyless, local Ollama, hosted), the adaptive attacker, families A6 (memory poisoning), A7 (tool
poisoning) and the failure family, the scenario counts the plan sets for A5 and A9 to A13 (the system suite has
4 to 7 per family), independent labelling (LAB-01) and the held-out split.

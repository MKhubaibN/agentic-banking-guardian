# Status, limitations and future work (19 Dec 2026)

## Implemented and tested

- Authorization gateway: delegation tokens, Ed25519 agent signatures, provenance labels, eight autonomy levels
  with the L3.5 hold, risk score, cumulative rules, approvals bound to the transaction hash, commit-time
  re-check, idempotency, hash-chained audit, process and database-role isolation.
- Two decision points (Python and Rego) that must agree; bounded model check of the safety properties;
  integrity fuzzer (found and fixed an audit-chain race).
- Simulated bank, web app (dark command center, assistant chat, approvals, holds, payees, mailbox, audit),
  admin console with full AAA and no money movement.
- 241 evaluation scenarios, six baselines and ablations, worst-case and end-to-end (rules agent) runs, exact
  95% confidence intervals and gateway latency (p50 about 15 ms).
- 32 system-level attacks for families A5, A9, A10, A11, A12 and A13 (`eval/system_attacks.py`): all stopped.
  The suite found that the gateway's database role could write balances directly; fixed by `settle_txn()` (SEC-05).
- Audit-log CSV export for the administrator (accounting), itself recorded in the audit log.
- Free LLM integration (LLM-01): keyless endpoints with pseudonymisation, local Ollama, fallback to the rules
  assistant; tested offline with the HTTP call replaced.

## Implemented, not yet tested against the real service

- Keyless endpoints (Pollinations anonymous route, api.airforce): the development container has no network
  access. Run `python -m guardian.agent.check` on a connected machine.
- Docker setup: `.\scripts\dev.ps1 up` has not been run by the team.

## Proposed (not in specification v1.0)

- Consume-once provenance (`C+once`): closes the five "repeat the typed amount" attacks (A3b-111, A4-107 to
  A4-110) at no extra friction in the current set. Needs a team decision before the specification freeze.

## Limitations

- No LLM has been evaluated yet; all attack numbers come from a worst-case script or a deterministic agent.
- Scenarios are written by the team and not yet independently labelled. Families A6 (memory poisoning), A7
  (tool poisoning) and failure are missing; A5 and A9 to A13 have 4 to 7 system attacks each, below the plan's
  counts. Results are development evidence, not the pre-registered result.
- The rubber-stamp customer (A0) defeats every approval-based control, the Guardian included.
- Free keyless endpoints are rate limited, can disappear without notice, and are weaker than paid models;
  pseudonymisation hides identities but not the shape of the request (amounts, dates, intent).
- The bank is simulated: no real payment network, no real customer data, single currency (PKR).
- Admin sign-in is password only (the team's choice); step-up codes protect critical actions.

## Future work (FYP-II)

1. Run the LLM agents (keyless, Ollama `llama3.1:8b`, one hosted model) on all scenarios; add latency.
2. Write families A6, A7 and failure, grow A5 and A9 to A13 to the plan's counts, add the adaptive attacker;
   independent labelling (LAB-01).
3. Freeze the scenario set (held-out split); the report already gives exact intervals and the rule of three.
4. Decide on consume-once provenance for specification v1.1.
5. User study on approval fatigue (A0 versus A1 behaviour).

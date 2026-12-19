# Architecture

Diagram sources are in `docs/diagrams/*.mmd` (Mermaid); rendered PNGs sit next to them
(`mmdc -i architecture.mmd -o architecture.png -w 1600 -b white`).

## Components

![System architecture](diagrams/architecture.png)

| Component | Where | Trust | Role |
| --- | --- | --- | --- |
| Web app | `frontend/` (React 19, TypeScript, Vite 7) | Customer's device | Command center, assistant chat, approvals (Ed25519 key in the browser), holds, payees, mailbox, audit; admin console at `#admin` |
| Bank app + gateway API | `src/guardian/api/gateway_app.py` (Starlette) | Bank | Trusted transcript (USER_TYPED), approvals, holds, bank views |
| Assistant host | `src/guardian/assistant.py`, `src/guardian/agent/loop.py` | Untrusted output | Runs the model; sends signed tool calls; never holds payment authority |
| Agent-facing gateway | `src/guardian/api/agent_app.py`, `src/guardian/gateway.py` | Bank | Separate process and database role; verifies token and signature, labels provenance, decides, executes, audits |
| Decision core | `src/guardian/core/decision.py`, `policy/guardian.rego` | Bank | Same decision table in Python and Rego; disagreement or error refuses (G6) |
| Database | `db/init/*.sql` (PostgreSQL 16) | Bank | Ledger, payees, policies (versioned), approvals, holds, append-only hash-chained audit, least-privilege roles |
| Admin console | `src/guardian/admin.py`, `src/guardian/api/admin_app.py` | Bank staff | Authentication, authorization, accounting; freeze, limits, cancel, revoke, K1/K2 switch; cannot move money |
| Model providers | `src/guardian/agent/providers.py`, `privacy.py` | Untrusted | Keyless public endpoints (pseudonymised), local Ollama, rules assistant; `auto` falls back in that order |

## One payment, end to end

![Request workflow](diagrams/workflow.png)

## How the level is decided

![Decision pipeline](diagrams/decision.png)

`L_req = max(L_policy, L_prov, L_risk, L_cum)`. Risk `r = 0.25 f_amt + 0.25 f_age + 0.10 f_night + 0.15 f_sess
+ 0.10 f_vel + 0.15 f_cap`, bands R1 0.30 (L3.5 hold), R2 0.50 (L4), R3 0.70 (L5).

## Model fallback and privacy

![Fallback chain](diagrams/fallback.png)

Details: `docs/LLM_Integration.md`.

## Security properties checked

| Property | Mechanism | Evidence |
| --- | --- | --- |
| No payment without the gateway | Agent has no database credentials; separate process | `tests/test_isolation.py` |
| Approval binds one transaction | Ed25519 over the RFC 8785 hash; single-use challenge | `tests/test_gateway.py` |
| State changes between decision and commit are caught | Commit-time re-check, SERIALIZABLE | race tests in `tests/test_gateway.py` |
| Tamper-evident audit | Hash chain; `verify_audit_chain()` | `tests/test_audit_race.py`, fuzzer seed 162 |
| Python and Rego agree | Shared vectors (418) | `opa test policy/`, `tests/test_policy.py` |
| Safety properties hold in every interleaving | Bounded model check (SP1, SP3 to SP6, SP9) | `tests/test_formal.py` |
| Admin cannot move money | Database role grants | `tests/test_admin.py` |
| No role writes a balance directly | `settle_txn()` debits exactly a real transaction (SEC-05) | `tests/test_system_attacks.py` |
| System-level attacks (A5, A9 to A13) fail | 32 executable attacks | `python -m eval.system_attacks` |
| Customer data does not reach keyless endpoints | Pseudonymisation | `tests/test_llm_keyless.py` |

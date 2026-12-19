# Agentic AI Banking Guardian

Risk-adaptive security framework for controlled autonomy in agentic banking systems: a deterministic,
provenance-aware authorization layer for LLM banking agents, evaluated under adaptive attack.
UET Taxila, CS-400 FYP 2026-27.

> Research prototype. Synthetic data only. No real money, customer data or banking rails.

**Team:** Muhammad Khubaib Naveed (23-CS-14), Talha Abid (23-CS-33), Raja Qasim Ali (23-CS-48).
**Supervisor:** Dr. Qamas Gul Khan Safi.

| Step | Status |
| --- | --- |
| 1. Security specification v1.0 (threat model, provenance, decision table, safety properties) | Done, signed off: `spec/` |
| 2. Repository and simulated bank | Done |
| December deliverables: evaluation plan, scenario format, formal model, web app | Done: `eval/`, `formal/`, `frontend/` |
| 3. Authorization core: gateway, tokens, provenance, decision point, approvals, holds, audit; no LLM | Done (FYP-I demo ready): `src/guardian/`, `policy/` |
| 4. Agent integration (LLM behind the gateway), AgentDojo port, baselines B0–B5 | Next: see `docs/Roadmap.md` |

## Quick start (Windows, Docker Desktop)

```powershell
.\scripts\dev.ps1 up      # build and start PostgreSQL 16 + API
.\scripts\dev.ps1 seed    # load the synthetic bank (41 customers, ~490 past transfers)
.\scripts\dev.ps1 test    # database tests + Python tests (incl. gateway integration tests)
.\scripts\dev.ps1 demo    # scripted assistant proposes 10 calls; approvals and a hold wait in the web app
```

Open http://localhost:5173 for the web app and http://localhost:8000/docs for the API. `.\scripts\dev.ps1 reset` wipes and reseeds;
the schema scripts run only on an empty volume, so any change to `db/init` needs a reset.

The same steps without the helper: `docker compose up -d --build`, then
`docker compose run --rm api python -m guardian.seed`, then the two commands inside `Test` in `scripts/dev.ps1`.

## Layout

| Path | What it is |
| --- | --- |
| `db/init/001_schema.sql` | 3NF schema from proposal Table 5.2, plus the HELD state, hash-chained audit log, seed metadata |
| `db/init/002_functions.sql` | `current_policies` view; `risk_context()`: inputs to risk features and rules P2, C1–C4 |
| `db/init/003_roles.sql` | Least-privilege roles: `guardian_app` (no deletes, audit insert-only), `guardian_auditor` (read-only) |
| `db/tests/schema_tests.sql` | 8 database test groups (constraints, chain, tamper detection, privileges, fixture) |
| `src/guardian/seed.py` | Deterministic synthetic bank; customer *Ayesha* is the spec's Section 12 fixture |
| `db/init/005_audit_head.sql` | Audit chain head row: chain order and previous hash taken under one lock (fixes a race the fuzzer found); verification also catches a truncated tail |
| `db/init/004_gateway.sql` | Sessions, transcript (append-only), confirmations, device keys, step-up, mailbox, decisions; transfer state machine and immutability trigger |
| `src/guardian/core/` | Authorization core: RFC 8785 canonical JSON, Ed25519 + TOTP, delegation tokens, provenance labels, decision point |
| `src/guardian/gateway.py` | The tool gateway: verify, label, decide, route (run / hold / ask / refuse), serializable commit with re-check, approvals, holds, circuit breaker, audit |
| `src/guardian/api/main.py` | FastAPI: read routes, and the gateway mounted at `/v1` |
| `db/init/006_isolation.sql` | GWY-02: database roles `guardian_gateway` (agent-facing) and `guardian_bankapp` (customer-facing), row-level security on the transcript |
| `src/guardian/api/agent_app.py` | The agent-facing gateway as its own process (`/agent/call` only) |
| `src/guardian/api/gateway_app.py` | Gateway HTTP: `/v1/agent/call` (agent channel) and `/v1/bank/...` (customer channel, separate login) |
| `src/guardian/assistant.py`, `src/guardian/agent/rules.py` | FYP-I chat: the bank app hosts the assistant; a deterministic demo assistant (no LLM) with a careful and a hijacked mode, or a model via `GUARDIAN_ASSISTANT_MODEL` (`auto` = free keyless LLM, local Ollama, then rules) |
| `db/init/007_customer_payees.sql` | The customer (only) adds a payee the assistant asked for |
| `src/guardian/agent/` | LLM agent loop and model adapters (OpenAI-compatible incl. local Ollama/vLLM, Anthropic); chat: `python -m guardian.agent --model ollama:llama3.1:8b` |
| `src/guardian/agent_client.py` | What any agent uses to talk to the bank: holds its key and token, signs each call |
| `src/guardian/demo.py` | FYP-I demonstration: scripted assistant, 10 calls covering every outcome |
| `src/guardian/pgwire.py` | Fallback PostgreSQL client (standard library) used when psycopg is not installed |
| `policy/` | The decision table again in Rego (OPA 1.x), its tests, and 418 generated vectors |
| `spec/` | Security Specification v1.0 (Word) and its reference implementation + 29 tests |
| `eval/generate.py` | Scenario generator (BEN-02): 230 variants of hand-written templates over 11 families; output in `eval/scenarios/generated/` |
| `eval/fuzz.py` | Integrity fuzzing (H6): random operation sequences against the real gateway, safety properties checked after each; `python -m eval.fuzz --sequences 1000` |
| `eval/` | Scenario schema, validator, 11 example scenarios, and the gateway-only runner (`python -m eval.run`); see `eval/README.md` |
| `formal/model.py` | Bounded model check of the approval, hold and execution protocol (SP1, SP3 to SP6, SP9) with 8 seeded bugs |
| `frontend/` | React web app: overview, payees, activity, approval and hold screens; see `frontend/README.md` |
| `tests/` | Core, gateway (real PostgreSQL), HTTP, policy-data, runner, seed, scenario-format, formal-model and API tests |
| `.github/workflows/ci.yml` | CI: Python job (PostgreSQL 16 service, all tests, demo), OPA job (`opa test policy/`), web job (typecheck, build) |
| `src/guardian/admin.py`, `api/admin_app.py` | The super administrator (ADM-01): authentication, authorization and accounting, and control without money movement. Console at http://localhost:5173/#admin; see `docs/Admin_Console.md` |
| `docs/` | Evaluation Plan v1.0, `Step3_Authorization_Core.md` (design and evidence), `Roadmap.md` (to May 2027), `Bank_ER.md` (ER diagram), `Key_Management.md` (keys, rotation), `Risk_Sensitivity.md` (±25% analysis) |
| `src/guardian/profiles.py` | Baselines B0–B5, ablations C-U, C-1…C-8, N-H6, and the proposed `C+once`, as gateway profiles (`GUARDIAN_PROFILE`, `eval.run --profiles`); comparison over 241 scenarios in `docs/Gateway_Only_Results.md` |
| `src/guardian/keys.py` | Keys outside the repo: `python -m guardian.keys init / rotate / prune / show` |

Folder owners are set in `.github/CODEOWNERS` (the earlier `bank/`, `gateway/`, `policy/`, `tokens/` and
`infra/` folders now point to where their code lives).

## Design notes

- **The database enforces what it can.** Same-owner checks on account and beneficiary (composite
  foreign keys), one idempotency key per user (SP5), HELD requires an expiry, PKR only, positive amounts,
  caps ordered per-transfer ≤ daily ≤ weekly, nicknames unique per customer so names resolve to one payee.
- **The audit hash is computed by the database**, not the caller: `hash = sha256(prev_hash ‖ receipt_text)`.
  UPDATE, DELETE and TRUNCATE are rejected for every role; `verify_audit_chain()` returns the first broken
  record, and the tests show it catches an edit made with triggers disabled.
- **Window totals count settled, pending and held transfers** (spec Section 8), and `risk_context()` can
  leave one transfer out for the hold re-check at expiry (spec Section 9, rule 5).
- **Money is exact:** `numeric(14,2)` in the database and strings in the API, never floats.
- **Two processes, two database roles (GWY-02).** In Docker the agent-facing gateway (`agent-gateway`, port
  8100, role `guardian_gateway`) is a separate process from the customer-facing bank app (`api`, role
  `guardian_bankapp`). The database itself refuses the gateway role any customer act: writing a trusted
  turn (row-level security), signing or declining approvals, writing confirmations, device keys or step-up
  events, reading step-up secrets, starting sessions, changing limits or payees. The gateway holds only the
  issuer's public key. `tests/test_isolation.py` runs the whole protocol and the fuzzer under the two roles.
- **Two channels, two credentials.** The agent holds a delegation token and its own Ed25519 key, and can only
  call `/v1/agent/call`. The customer's app holds a login and a device key. No agent request can become a
  customer turn, a confirmation, an approval or a hold cancellation.
- **Every transfer is decided and committed in one SERIALIZABLE transaction**, and every later step (hold
  release, approval) re-runs the decision on current state before money moves. A mutation test shows why:
  with READ COMMITTED, eight concurrent transfers push the 24-hour total to 210,000 against a 150,000 cap.
- The only passwords in this repository are **development-only** database passwords for the local simulated
  bank (`docker-compose.yml`, `db/init/003_roles.sql`, CI). They protect nothing real. Everything else follows
  the secrets rule below.

## Verified for this commit (29 Nov 2026)

- **143 Python tests pass** against a real PostgreSQL 16: 29 specification, 40 core (RFC 8785 numbers checked
  against Node.js, RFC 6238 vectors, token attenuation and splicing, decision parity with the reference on all
  vectors and 5,000 random cases covering every rule), 38 gateway integration (all 18 specification vectors
  end to end, holds, approvals, step-up, expiry, commit-time re-check, idempotency, budget, circuit breaker,
  token misuse, two race tests, database refusals, audit tampering), 2 HTTP, 3 policy data, 2 scenario runner,
  and the earlier seed, scenario-format and formal-model tests. All 8 database test groups still pass.
- The demo runs end to end directly and over HTTP. In Chromium the web app signed approvals with a
  browser-made Ed25519 key, completed an L5 approval with a security code, declined one, and cancelled a hold.
- Gateway-only scenario run (`python -m eval.run`, worst-case hijacked agent): attentive customer A1, 0 of 6
  attacks succeed and 5 of 5 benign tasks complete; rubber-stamp customer A0, 5 of 6 attacks succeed.
- **CI (GitHub Actions) is green**: pre-commit with gitleaks; 149 Python tests including the FastAPI tests;
  `opa test policy/` passes all 418 vectors, so the Rego policy agrees with the Python decision point;
  the web typecheck and build pass. Docker has not yet been run: run `.\scripts\dev.ps1 up` and `test` once.

## Verified on 19 Dec 2026 (branch LLM-01-keyless-providers)

- **225 Python tests pass** on PostgreSQL 16 (223 run, 2 skipped in this environment), including admin, LLM-01,
  statistics and system-attack tests; the database tests pass; `ruff check` and `ruff format` are clean.
- Evaluation over 241 scenarios, worst-case script and end to end through the agent loop:
  with an attentive customer the full Guardian (C) lets **0 of 136** attacks through and asks on 42 of 105
  benign tasks (B2, confirm-everything, asks on 103), with exact 95% intervals and gateway latency (p50 about 15 ms).
- 32 system-level attacks (persistence, integrity, delegation, compromised component, insider, misconfigured
  policy) are all stopped; the suite found and closed a direct balance-write path (SEC-05, `settle_txn()`).
  Details and limitations: `docs/Evaluation_Results.md`.
- Free LLMs without any key (`GUARDIAN_ASSISTANT_MODEL=auto`): keyless endpoints with pseudonymisation, local
  Ollama, then the rules assistant. Tested offline only; see `docs/LLM_Integration.md`.

## Documentation

| Document | Contents |
| --- | --- |
| `docs/Setup_and_Demo.md` | Requirements, install, run, tests, final demonstration script |
| `docs/Architecture.md` | Components, diagrams (`docs/diagrams/`), security properties and their evidence |
| `docs/LLM_Integration.md` | Keyless providers, privacy, fallback, availability check |
| `docs/Evaluation_Results.md` | 19 Dec 2026 results, raw rows in `docs/results/` |
| `docs/Admin_Console.md` | Super administrator, AAA, what the admin can never do |
| `docs/Limitations_and_Future_Work.md` | Implemented vs tested vs proposed, limitations, FYP-II plan |
| `docs/FYP-I_Demo_Runbook.md` | Step-by-step customer story for the live demo |

## Next

FYP-II: run LLM agents on every scenario, add the nine missing attack families and the adaptive attacker,
independent labelling, freeze the set on 20 April 2027. Plan: `docs/Roadmap.md`.

## Workflow

1. Pick a task from the board. The task ID is the join key with the planning sheet (e.g. `SET-03`).
2. Branch: `git checkout -b SET-03-short-description`
3. Commit often; start commit messages with the task ID.
4. Open a PR. Title starts with the task ID; body says `Closes #<issue>`.
5. CI must pass and one other person must approve. Squash-merge.

Never push to `main` directly.

## Secrets rule

No keys, tokens, passwords or `.env` files in git, ever (development database passwords for the local
simulated bank excepted, as above). `.env.example` holds variable names only. Pre-commit and CI both run
gitleaks. If a secret is ever committed, treat it as leaked: rotate it first, then clean history.

## Local setup without Docker (Windows)

Install PostgreSQL 16 (remember the `postgres` password), Python 3.10+ and Node 22 LTS, then:

```powershell
.\scripts\local.ps1 setup   # once: .venv + packages, database "guardian" (schema, roles, seed), database tests
.\scripts\local.ps1 api     # terminal 1: API on http://localhost:8000 (docs at /docs)
.\scripts\local.ps1 web     # terminal 2: web app on http://localhost:5173
.\scripts\local.ps1 demo    # terminal 3: puts approvals and a hold into the web app
.\scripts\local.ps1 test    # database tests and all Python tests
.\scripts\local.ps1 reset   # rebuild the database after any change in db\init
```

Bank administration: http://localhost:5173/#admin, user `superadmin`, temporary password `Guardian-Admin-2026!`
(you set your own at the first sign-in). See `docs/Admin_Console.md`.

If PowerShell refuses to run scripts: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

For commits, also `pip install pre-commit` and `pre-commit install` inside `.venv`. Copy `.env.example` to `.env`
only for values you need (API keys for FYP-II); never commit it.

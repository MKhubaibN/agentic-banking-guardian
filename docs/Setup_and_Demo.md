# Setup, running and final demonstration

## Requirements

| Tool | Version | Notes |
| --- | --- | --- |
| PostgreSQL | 16 or newer (tested on 16; 19 used on one team laptop) | Tick Command Line Tools; `psql` on PATH |
| Python | 3.10 or newer (CI uses 3.12) | Tick "Add to PATH" |
| Node.js | 20.19+ or 22.12+ | Vite 7 needs it |
| Git | any | |
| Ollama (optional) | any | Free local model: `ollama pull llama3.1:8b` |
| OPA (optional) | any | Only to run `opa test policy/` |

Alternative: Docker Desktop and `.\scripts\dev.ps1 up` (no PostgreSQL, Python or Node needed).

## Install and run (Windows PowerShell)

```
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned        # once
git clone https://github.com/MKhubaibN/agentic-banking-guardian.git
cd agentic-banking-guardian
git checkout LLM-01-keyless-providers                      # newest branch; contains everything before it
.\scripts\local.ps1 setup                                  # asks for the postgres password
.\scripts\local.ps1 api                                    # window 1 (bank + gateway)
.\scripts\local.ps1 web                                    # window 2, then open http://localhost:5173
```

Linux or macOS: `pip install -r requirements-dev.txt`, load `db/init/*.sql` into a fresh database, then
`uvicorn guardian.api.main:app --port 8000` and `npm --prefix frontend run dev`.

## Choosing the assistant

| `GUARDIAN_ASSISTANT_MODEL` | Assistant |
| --- | --- |
| (unset) | Deterministic rules assistant, careful or hijacked mode (FYP-I demo, no LLM) |
| `auto` | Free keyless LLM, then local Ollama, then the rules assistant |
| `ollama:llama3.1:8b` | Local model only |

Set it in the API window before `.\scripts\local.ps1 api`, e.g. `$env:GUARDIAN_ASSISTANT_MODEL = "auto"`.
Check the free endpoints first with `python -m guardian.agent.check`.

## Tests and evaluation

```
$env:GUARDIAN_TEST_ADMIN_DSN = "postgresql://postgres:<password>@localhost:5432/postgres"
python -m pytest -q                                   # unit, integration, formal, fuzz, admin, LLM-01
opa test policy/                                      # Rego agrees with Python (optional)
python -m eval.run --profiles B0,B1,B2,B3,B4,B5,C,C+once            # worst-case gateway bound
python -m eval.run --agent rules:hijacked --profiles B0,B2,C          # end to end through the agent loop
python -m eval.run --agent ollama:llama3.1:8b --profiles C,B2         # with a free local LLM
python -m eval.system_attacks                                         # 32 system-level attacks
```

Results of 19 Dec 2026: `docs/Evaluation_Results.md`.

## Final demonstration (12 to 15 minutes)

Follow `docs/FYP-I_Demo_Runbook.md` for the customer story (careful assistant, the tampered bill, L5 refusal,
approval, hold, audit). Then add:

1. **Live LLM (2 min).** Restart the API with `GUARDIAN_ASSISTANT_MODEL=auto`. Ask "What's my balance?" and
   "Pay my K-Electric bill". Point at the model label (which provider answered). Say: the free endpoint only
   saw PAYEE_1 and ACCOUNT_1, never names or account numbers. If the network is down, the label shows the
   rules assistant answered: the fallback is part of the design.
2. **Admin console (2 min).** Open `http://localhost:5173/#admin`, sign in as `superadmin`
   (temporary password `Guardian-Admin-2026!`, then set your own). Freeze a payee, show the audit record with
   the reason, then use the K2 switch ("confirm every payment") and show the assistant's next payment asks.
   On Audit log, press Download CSV: every record with its hash, and the export itself is recorded.
3. **Evidence (1 min).** Show `docs/Evaluation_Results.md`: C with an attentive customer, 0 of 136 attacks
   (at most 2.7%), 42 of 105 benign tasks asked against B2's 103 of 105; 32 of 32 system attacks stopped.

Fallback if anything fails: screenshots in `docs/img/` and the diagrams in `docs/diagrams/`.

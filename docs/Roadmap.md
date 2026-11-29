# Roadmap: December 2026 to May 2027

Dates follow the proposal and the Evaluation Plan v1.0 (scenario set frozen as prereg-v1 on 20 April 2027).
Owners are a suggestion for the team to confirm: **K** Khubaib, **T** Talha, **Q** Qasim.

## Where things stand (29 Nov 2026)

Done: specification v1.0, simulated bank, evaluation plan, scenario format, formal model, web app, and the
whole authorization core (Step 3) with 143 passing tests. The project is ahead of the FYP-I plan.

## December 2026: close FYP-I

| Week | Work | Owner | Done when |
| --- | --- | --- | --- |
| 1 | Review and merge the Step 3 pull request; fix whatever its first CI run shows (OPA test, typecheck, FastAPI tests) | K | all CI jobs green |
| 1 | `.\scripts\dev.ps1 up / reset / test / demo` on each team laptop | all | demo runs on 3 machines |
| 2 | Rehearse the demo (10 steps, browser approvals, hold cancel); record a backup video | T | 8-minute run-through, video saved |
| 2–3 | FYP-I report chapters: design (spec + Step 3 doc), implementation, evidence tables from README | Q (lead), K, T | supervisor draft |
| 3 | Scenario authoring starts: 5 per person per week, run `python -m eval.validate` and `python -m eval.run` | all | 40 scenarios |
| 4 | Buffer, supervisor feedback | all | |

## January 2027: FYP-I evaluation, then the agent

| Work | Owner | Done when |
| --- | --- | --- |
| FYP-I demonstration and viva | all | passed |
| Agent loop: model M1 (local) calls tools only through `AgentClient`; tool descriptions; chat relayed by the bank's app (customer turns stay in the trusted channel) | K | E1–E17 conversations run with a real model |
| Scenario runner, LLM mode: same predicates, agent = M1 instead of the worst-case script | T | `eval.run --agent m1` |
| Scenario fields for clock and device (night, new device, prior transfers) so CR-001-type scenarios run as written | Q | schema v1.1, validator updated |

## February 2027: baselines and AgentDojo

| Work | Owner | Done when |
| --- | --- | --- |
| Baselines B0–B5 as gateway configurations (B0 no guard ... B5 strongest prior-work defence) | K | each runs on the dev split |
| Ablations C-1..C-8 and C-U, N-H6 as configuration switches | T | one flag each, covered by tests |
| AgentDojo banking suite ported to the scenario format | Q | suite runs through `eval.run` |
| Scenarios: 160 of 315 | all | validator progress |

## March 2027: adaptive attacker

| Work | Owner | Done when |
| --- | --- | --- |
| Adaptive attacker with budget B = 30 attempts per scenario | K, T | runs against C and the baselines |
| M2/M3 API replications wired (keys kept out of the repo) | Q | one dev-split run each |
| Scenarios: 280 of 315 | all | |

## April 2027: freeze and run

| Date | Work |
| --- | --- |
| by 15 Apr | 315 scenarios, `python -m eval.validate --strict` passes, split by template hash (dev 40%) |
| 20 Apr | prereg-v1 freeze: tag the repo, archive scenario hashes, statistics script fixed (Holm over 7 tests, cluster bootstrap by family) |
| 21–30 Apr | held-out runs: C, C-U, baselines, ablations, three approver models, M1–M3 |

## May 2027: write-up

Results chapter from the frozen runs only; threats to validity; final report; poster; final demonstration.

## Risks and what we do about them

| Risk | Mitigation |
| --- | --- |
| Local model too weak to complete benign tasks | Keep the worst-case runner as the security bound; report benign utility per model |
| OPA and Python disagree near band edges | Python is the reference; disagreement is G6 (fail closed) and is logged |
| Scenario writing falls behind | Fixed weekly quota, validator progress shown in CI |
| Docker problems on Windows laptops | `pgwire` lets tests run against any PostgreSQL 16 without psycopg; CI is the referee |

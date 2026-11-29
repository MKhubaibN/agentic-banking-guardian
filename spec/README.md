# Security Specification v1.0 — reference implementation

Executable form of the *Security Specification — Agentic AI Banking Guardian* (v1.0, frozen 28 Nov 2026).
It exists so the spec can be tested, not only read: if this code and the document disagree, fix one of
them in the same commit and bump the version.

| File | Spec sections | Purpose |
| --- | --- | --- |
| `provenance.py` | 6 | Labels USER_TYPED / USER_CONFIRMED / DERIVED / UNTRUSTED, normalisation, exact matching |
| `decision.py` | 7, 8, 9 | Risk score, decision table (rules G, T, P, V, R, C), hold re-check |
| `test_vectors.json` | 12 | Worked examples E1–E17 as data |
| `test_spec.py` | 6, 11, 12 | 29 tests: examples, provenance rules, SP2 (3,000 random cases), SP10, SP11 |

## Run

```
python -m pytest -q        # Python 3.10+, pytest; no other dependencies
```

Expected on 28 Nov 2026: `29 passed`.

## How Step 3 (the authorization core) uses this

1. The OPA/Rego policy and the FastAPI gateway load `test_vectors.json` as their first test suite and must
   return the same level and the same rule IDs for every case.
2. Keep `decision.py` as an oracle in CI: property tests can compare the production decision point with it on
   random inputs.
3. Tunable values (risk weights, band edges, windows, thresholds) live at the top of `decision.py` and in
   Section 13 of the spec. Tune on the development split only; freeze before the held-out run.

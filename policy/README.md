# policy

Owner: see .github/CODEOWNERS

`guardian.rego` is the decision table of Security Specification v1.0 in Rego (OPA 1.x). It reads the facts
document built by `src/guardian/core/decision.py` (the Python decision point, the default).
`opa test policy/ -v` checks it against `vectors.json`, which `make_vectors.py` generates from the Python
decision point; `tests/test_policy.py` fails if the file is stale. Regenerate with `python policy/make_vectors.py`.

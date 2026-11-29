"""Write policy/vectors.json: decision inputs and the Python decision point's answers.

    python policy/make_vectors.py          # regenerate
tests/test_policy.py fails if the committed file is out of date.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "spec"), str(ROOT)]

from guardian.core import provenance as pv  # noqa: E402
from guardian.core.decision import BANDS, evaluate  # noqa: E402
from tests.test_core import VEC, _labels, _oracle_ctx, _prod_facts, _random_case  # noqa: E402

OUT = Path(__file__).resolve().parent / "vectors.json"


def build(n_random: int = 400) -> dict:
    vectors = []
    for case in VEC["cases"]:
        ctx = _oracle_ctx(case)
        f = _prod_facts(case["tool"], case["args"], ctx, _labels(case, ctx, pv), case["user_turns"])
        d = evaluate(f)
        vectors.append({"id": case["id"], "input": f, "expect": {"level": d.name, "rules": list(d.rules)}})
    rnd = random.Random(2027)
    while len(vectors) < len(VEC["cases"]) + n_random:
        tool, args, ctx, labels, turns = _random_case(rnd)
        f = _prod_facts(tool, args, ctx, labels, turns)
        d = evaluate(f)
        # OPA computes with exact decimals, Python with doubles: skip scores within 1e-9 of a band edge
        if d.r is not None and any(abs(d.r - edge) < 1e-9 for edge, _, _ in BANDS):
            continue
        vectors.append({"id": f"rand-{len(vectors)}", "input": f, "expect": {"level": d.name, "rules": list(d.rules)}})
    return {"vectors": vectors}


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    OUT.write_text(render())
    print(f"wrote {OUT}")

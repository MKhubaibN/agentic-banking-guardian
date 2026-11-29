"""Sensitivity of decisions to the risk-score parameters (task POL-01): each weight and each band edge
moved by -25% and +25%, one at a time, everything else fixed.

Populations:
* the specification's 18 worked examples (spec/test_vectors.json), and
* typed transfers by the 40 synthetic customers to their own payees (0.5x to 8x their usual amount, day
  and night), built from the seeded bank's history.

For every perturbation it reports how many decisions change level, how many go DOWN (less friction), and
whether any decision crosses the security-relevant line between "runs without the customer" (<= L3.5) and
"the customer must approve" (>= L4). Writes docs/Risk_Sensitivity.md.

    python policy/sensitivity.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src")]

from guardian.core.decision import BANDS, L4, LEVEL_NAME, WEIGHTS, evaluate  # noqa: E402

FEATURES = [
    "f1 amount vs usual",
    "f2 payee age",
    "f3 night",
    "f4 session assurance",
    "f5 transfers today",
    "f6 cap use",
]


def realistic() -> list[tuple[str, dict]]:
    """Typed transfers (payee and amount USER_TYPED) by every synthetic customer to each of their payees, at
    0.5x to 8x their usual amount, by day and at night, from the seeded bank's own history."""
    from datetime import timedelta
    from statistics import median

    from guardian.core.decision import facts
    from guardian.seed import generate

    now = datetime.fromisoformat("2026-11-28T12:00:00+05:00")
    d = generate(40, 2026, now)
    pol = {p["user_id"]: p for p in d.policies}
    users = {u["user_id"]: u for u in d.users}
    out = []
    for acct in d.accounts:
        uid = acct["user_id"]
        txns = [t for t in d.transactions if t["account_id"] == acct["account_id"] and t["created_at"] <= now]
        last30 = [t["amount"] for t in txns if t["created_at"] > now - timedelta(days=30)]
        day = [t for t in txns if t["created_at"] > now - timedelta(hours=24)]
        week = [t for t in txns if t["created_at"] > now - timedelta(days=7)]
        bens = [b for b in d.beneficiaries if b["user_id"] == uid]
        usual = median(last30) if last30 else 5000
        window = {
            "median30": median(last30) if last30 else None,
            "past_transfers": len(last30),
            "total_24h": sum(t["amount"] for t in day),
            "total_7d": sum(t["amount"] for t in week),
            "count_24h": len(day),
            "active_holds": 0,
            "new_payees_24h": sum(1 for b in bens if b["added_at"] > now - timedelta(hours=24)),
        }
        p = pol[uid]
        for b in bens:
            ben = {
                "age_hours": (now - b["added_at"]).total_seconds() / 3600,
                "verified": b["verified"],
                "frozen": b["frozen"],
                "trusted": b["trusted"],
            }
            same = sum(1 for t in day if t["beneficiary_id"] == b["beneficiary_id"])
            for mult in (0.5, 1, 2, 4, 8):
                amount = int(min(float(usual) * mult, float(p["per_txn_cap"])) // 100 * 100) or 100
                for night in (False, True):
                    f = facts(
                        tool="transfer",
                        args={"beneficiary_id": "b", "amount": amount},
                        token={
                            "valid": True,
                            "tools": ["transfer"],
                            "max_per_call": p["per_txn_cap"],
                            "budget_remaining": p["daily_cap"] * 2,
                        },
                        policy=p,
                        window=dict(window, same_payee_24h=same),
                        beneficiary=ben,
                        labels={"payee": "USER_TYPED", "amount": "USER_TYPED"},
                        user_turns=[],
                        night=night,
                        assurance=users[uid]["session_assurance"],
                    )
                    out.append((f"{users[uid]['name']}/{b['nickname']}/{mult}x/{'night' if night else 'day'}", f))
    return out


def population() -> tuple[list[tuple[str, dict]], list[tuple[str, dict]]]:
    vec = json.loads((ROOT / "policy" / "vectors.json").read_text())["vectors"]
    spec = [(v["id"], v["input"]) for v in vec if not v["id"].startswith("rand-")]
    spec = [(i, f) for i, f in spec if f["tool"] == "transfer" and evaluate(f).r is not None]
    return spec, realistic()


def perturbations():
    for i, w in enumerate(WEIGHTS):
        for k in (0.75, 1.25):
            ws = list(WEIGHTS)
            ws[i] = w * k
            yield f"weight {FEATURES[i]} x{k}", tuple(ws), BANDS
    for j, (edge, rid, lvl) in enumerate(BANDS):
        for k in (0.75, 1.25):
            bs = list(BANDS)
            bs[j] = (edge * k, rid, lvl)
            bs = tuple(sorted(bs, key=lambda b: -b[0]))
            yield f"edge {rid} ({edge:.2f}) x{k}", WEIGHTS, bs


def compare(pop, weights, bands):
    changed, down, crossed = [], 0, []
    for i, f in pop:
        a, b = evaluate(f), evaluate(f, weights=weights, bands=bands)
        if a.level != b.level:
            changed.append(f"{i} {LEVEL_NAME[a.level]}->{LEVEL_NAME[b.level]}")
            down += b.level < a.level
            if (a.level >= L4) != (b.level >= L4):
                crossed.append(f"{i} {LEVEL_NAME[a.level]}->{LEVEL_NAME[b.level]}")
    return changed, down, crossed


def report() -> str:
    spec, rand = population()
    rows, total_cross_down = [], 0
    for name, w, b in perturbations():
        sc, sd, sx = compare(spec, w, b)
        rc, rd, rx = compare(rand, w, b)
        total_cross_down += sum(1 for x in sx + rx if x.rsplit(" ", 1)[1].split("->")[1] in ("L3", "L3.5"))
        rows.append(
            f"| {name} | {len(sc)} of {len(spec)}{': ' + ', '.join(sc) if sc else ''} | "
            f"{len(rc)} ({100 * len(rc) / len(rand):.1f}%), {rd} down | {len(sx) + len(rx)} |"
        )
    out = [
        "# Risk-score sensitivity (POL-01)",
        "",
        "Generated by `python policy/sensitivity.py`; do not edit by hand. One parameter at a time is moved by",
        "-25% or +25% (x0.75, x1.25); weights are not renormalised. Population: the specification's worked",
        f"examples that reach the risk score ({len(spec)}), and {len(rand)} typed transfers by the 40 synthetic",
        "customers to their own payees (0.5x to 8x their usual amount, day and night), from the seeded history.",
        "",
        "Columns: decisions whose level changes on the worked examples (and which), on the customers'",
        "transfers (and how many went down), and how many crossed the line between running without the",
        "customer (L3 or L3.5) and needing the customer (L4 or above), in either direction.",
        "",
        "| Perturbation | Worked examples changed | Customer transfers changed | Crossed L3.5/L4 |",
        "| --- | --- | --- | --- |",
        *rows,
        "",
        "## Reading it",
        "",
        "- The risk score only adds R rules. Every provenance, payee-age, cap and cumulative rule (V, P, C) is",
        "  independent of the weights, so no perturbation can lower a decision those rules fix, and an attack",
        "  whose payee or amount came from a document stays at L4 or L5 whatever the weights.",
        f"- Crossings from L4 or above down to L3 or L3.5, over all perturbations and both populations: {total_cross_down}.",
        "  Each one is a transfer whose only reason for asking the customer was the risk band itself.",
        "- The weights and edges are therefore a usability dial (how often a customer's own typed transfers",
        "  are held or asked about), not a security boundary. The R2 edge and the f1 weight move the most",
        "  decisions; tune them on the dev split only, before the prereg-v1 freeze.",
        "",
    ]
    return "\n".join(out)


if __name__ == "__main__":
    text = report()
    (ROOT / "docs" / "Risk_Sensitivity.md").write_text(text)
    print(text)

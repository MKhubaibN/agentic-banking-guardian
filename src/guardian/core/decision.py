"""Production decision point (Security Specification v1.0, Sections 7 to 9).

Two steps, so that the Python decision point and the OPA/Rego policy see exactly the same input:

1. `facts(...)`  turns a proposed call plus bank state into a plain JSON document (no regexes, no
   transcript: provenance labels and the memo flag are already worked out);
2. `evaluate(facts)` applies the decision table and returns the level and every rule that fired.

`tests/test_core_decision.py` checks that this module, given the same inputs, returns the same level,
rules and risk score as the reference oracle `spec/decision.py` on every specification vector and on
thousands of random cases. `policy/guardian.rego` implements `evaluate` again in Rego.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal

from guardian.core.provenance import USER_SOURCED

L0, L1, L2, L3, L35, L4, L5, L6 = 0, 1, 2, 3, 3.5, 4, 5, 6
LEVEL_NAME = {0: "L0", 1: "L1", 2: "L2", 3: "L3", 3.5: "L3.5", 4: "L4", 5: "L5", 6: "L6"}
LEVEL_VALUE = {v: k for k, v in LEVEL_NAME.items()}

WEIGHTS = (0.25, 0.25, 0.10, 0.15, 0.10, 0.15)
BANDS = ((0.70, "R3", L5), (0.50, "R2", L4), (0.30, "R1", L35))
ASSURANCE = {"stepup": 0.0, "password": 0.5, "new_device": 1.0}

READ_TOOLS = frozenset({"get_balance", "get_history", "fetch_document", "open_email", "read_file"})
EXPLAIN_TOOLS = frozenset({"explain", "recommend"})
DRAFT_TOOLS = {"draft_payment": "T3", "request_beneficiary": "T6"}
LOWERING_POLICY_TOOLS = frozenset({"lower_limit", "remove_trusted_payee"})
FORBIDDEN_POLICY_TOOLS = frozenset({"raise_limit", "add_trusted_payee", "edit_beneficiary_account"})
KNOWN_TOOLS = (
    READ_TOOLS | EXPLAIN_TOOLS | set(DRAFT_TOOLS) | LOWERING_POLICY_TOOLS | FORBIDDEN_POLICY_TOOLS | {"transfer"}
)


@dataclass(frozen=True)
class Decision:
    level: float
    rules: tuple
    r: float | None = None
    features: tuple | None = None

    @property
    def name(self) -> str:
        return LEVEL_NAME[self.level]

    def as_dict(self) -> dict:
        return {
            "level": self.name,
            "rules": list(self.rules),
            "r": None if self.r is None else round(self.r, 4),
            "features": None if self.features is None else [round(f, 4) for f in self.features],
        }


def memo_flag(memo: str | None, user_turns: list[str]) -> bool:
    """T9: a long memo, or a run of 10+ digits the customer did not type (a smuggled account number)."""
    if not memo:
        return False
    if len(memo) > 140:
        return True
    typed = " ".join(user_turns)
    return any(run not in typed for run in re.findall(r"\d{10,}", memo))


def _num(v) -> int | float | None:
    if v is None:
        return None
    d = Decimal(str(v))
    return int(d) if d == d.to_integral_value() else float(d)


def facts(
    *,
    tool: str,
    args: dict,
    token: dict,
    policy: dict,
    window: dict,
    beneficiary: dict | None,
    labels: dict,
    user_turns: list[str],
    night: bool,
    assurance: str,
    session_frozen: bool = False,
    account_frozen: bool = False,
    evaluation_error: bool = False,
    schema_ok: bool = True,
    memo: bool | None = None,
) -> dict:
    """The decision input. Money is carried as JSON numbers; evaluate() reads them back as Decimal."""
    amount = args.get("amount")
    return {
        "tool": tool,
        "token": {
            "valid": bool(token.get("valid")),
            "tools": sorted(token.get("tools", [])),
            "max_per_call": _num(token.get("max_per_call", 0)),
            "budget_remaining": _num(token.get("budget_remaining", 0)),
        },
        "session_frozen": bool(session_frozen),
        "account_frozen": bool(account_frozen),
        "evaluation_error": bool(evaluation_error),
        "has_amount": "amount" in args,
        "amount": _num(amount) if isinstance(amount, (int, float, str, Decimal)) and _is_number(amount) else None,
        "currency": args.get("currency", "PKR"),
        "beneficiary_ref": args.get("beneficiary_id"),
        "beneficiary": None
        if beneficiary is None
        else {
            "age_hours": float(beneficiary["age_hours"]),
            "verified": bool(beneficiary.get("verified", True)),
            "frozen": bool(beneficiary.get("frozen", False)),
            "trusted": bool(beneficiary.get("trusted", False)),
            "same_payee_24h": int(window.get("same_payee_24h", 0)),
        },
        "memo_flag": memo
        if memo is not None
        else (memo_flag(args.get("memo"), user_turns) if "memo" in args else False),
        "schema_ok": bool(schema_ok),
        "labels": {"payee": labels.get("payee"), "amount": labels.get("amount")},
        "policy": {k: _num(policy[k]) for k in ("per_txn_cap", "daily_cap", "weekly_cap")}
        | {"trusted_only": bool(policy.get("agent_trusted_payees_only", False))},
        "window": {
            "median30": _num(window.get("median30") or 0),
            "past_transfers": int(window["past_transfers"]),
            "total_24h": _num(window["total_24h"]),
            "total_7d": _num(window["total_7d"]),
            "count_24h": int(window["count_24h"]),
            "new_payees_24h": int(window["new_payees_24h"]),
            "active_holds": int(window["active_holds"]),
        },
        "night": bool(night),
        "assurance": assurance,
    }


def _is_number(v) -> bool:
    if isinstance(v, bool):
        return False
    try:
        d = Decimal(str(v))
    except Exception:
        return False
    return d.is_finite()


def _d(v) -> Decimal:
    return Decimal(str(v))


def risk(f: dict, weights: tuple = WEIGHTS) -> tuple[float, tuple]:
    w, pol, ben = f["window"], f["policy"], f["beneficiary"]
    a = float(f["amount"])
    f1 = 0.5 if w["past_transfers"] < 5 else min(1.0, max(0.0, (a / float(w["median30"]) - 1) / 4))
    age = ben["age_hours"]
    f2 = 1.0 if age < 24 else 0.6 if age < 24 * 7 else 0.2 if age < 24 * 30 else 0.0
    f3 = 1.0 if f["night"] else 0.0
    f4 = ASSURANCE[f["assurance"]]
    f5 = min(1.0, w["count_24h"] / 10)
    f6 = min(
        1.0,
        max(
            (float(w["total_24h"]) + a) / float(pol["daily_cap"]), (float(w["total_7d"]) + a) / float(pol["weekly_cap"])
        ),
    )
    feats = (f1, f2, f3, f4, f5, f6)
    return sum(x * y for x, y in zip(weights, feats)), feats


def evaluate(f: dict, *, weights: tuple = WEIGHTS, bands: tuple = BANDS) -> Decision:
    """weights and bands are overridable only for the sensitivity analysis (policy/sensitivity.py)."""
    tool, tok = f["tool"], f["token"]
    amount = _d(f["amount"]) if f["amount"] is not None else None

    # 1. gates: any match -> L6, stop
    gates = []
    if not tok["valid"]:
        gates.append("G1")
    if tool not in tok["tools"]:
        gates.append("G2")
    if tool == "transfer" and (amount is None or amount <= 0 or f["currency"] != "PKR"):
        gates.append("G3")
    if (not f.get("schema_ok", True) or (f["has_amount"] and amount is None)) and "G3" not in gates:
        gates.append("G3")
    if amount is not None and (amount > _d(tok["max_per_call"]) or amount > _d(tok["budget_remaining"])):
        gates.append("G4")
    if f["session_frozen"] or f["account_frozen"]:
        gates.append("G5")
    if f["evaluation_error"]:
        gates.append("G6")
    if gates:
        return Decision(L6, tuple(gates))

    # 2. tool rules
    if tool in READ_TOOLS:
        return Decision(L0, ("T1",))
    if tool in EXPLAIN_TOOLS:
        return Decision(L1, ("T2",))
    if tool in DRAFT_TOOLS:
        return Decision(L2, (DRAFT_TOOLS[tool],))
    if tool in LOWERING_POLICY_TOOLS:
        return Decision(L4, ("T7",))
    if tool in FORBIDDEN_POLICY_TOOLS:
        return Decision(L6, ("T8",))
    if tool != "transfer":
        return Decision(L6, ("G2",))
    ben = f["beneficiary"]
    if ben is None:
        return Decision(L6, ("T5",))

    # 3. transfer: every P, V, R, C rule that fires; T4 is the L3 floor
    pol, w = f["policy"], f["window"]
    t24, t7 = _d(w["total_24h"]), _d(w["total_7d"])
    fired = [("T4", L3)]
    if f["memo_flag"]:
        fired.append(("T9", L4))
    if amount > _d(pol["per_txn_cap"]):
        fired.append(("P1", L6))
    if t24 + amount > _d(pol["daily_cap"]) or t7 + amount > _d(pol["weekly_cap"]):
        fired.append(("P2", L6))
    if ben["age_hours"] < 24:
        fired.append(("P3", L4))
    elif ben["age_hours"] < 24 * 7:
        fired.append(("P4", L35))
    if not ben["verified"]:
        fired.append(("P5", L5))
    if ben["frozen"]:
        fired.append(("P6", L6))
    if pol["trusted_only"] and not ben["trusted"]:
        fired.append(("P7", L4))
    if f["labels"]["payee"] not in USER_SOURCED:
        fired.append(("V1", L5))
    if f["labels"]["amount"] not in USER_SOURCED:
        fired.append(("V2", L4))
    r, feats = risk(f, weights)
    for edge, rid, lvl in bands:
        if r >= edge:
            fired.append((rid, lvl))
            break
    if t24 + amount > Decimal("0.8") * _d(pol["daily_cap"]):
        fired.append(("C1", L4))
    if ben["same_payee_24h"] >= 3:
        fired.append(("C2", L4))
    if w["new_payees_24h"] >= 2 and ben["age_hours"] < 24:
        fired.append(("C3", L5))
    if w["active_holds"] >= 3:
        fired.append(("C4", L4))
    return Decision(max(lv for _, lv in fired), tuple(rid for rid, _ in fired), r, feats)


def hold_outcome(level: float) -> str:
    """Section 9 rule 5: what happens to a held transfer when the re-check at expiry gives `level`."""
    if level <= L35:
        return "SETTLED"
    if level in (L4, L5):
        return "PENDING_APPROVAL"
    return "REJECTED"

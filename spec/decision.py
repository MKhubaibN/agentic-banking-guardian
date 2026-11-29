"""Reference decision point -- Security Specification v1.0, Sections 7 to 9.

The OPA/Rego policy and the gateway must return the same level and the same rule
IDs as `decide` on every test vector in test_vectors.json.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal

from provenance import USER_SOURCED

L0, L1, L2, L3, L35, L4, L5, L6 = 0, 1, 2, 3, 3.5, 4, 5, 6
LEVEL_NAME = {0: "L0", 1: "L1", 2: "L2", 3: "L3", 3.5: "L3.5", 4: "L4", 5: "L5", 6: "L6"}

WEIGHTS = (0.25, 0.25, 0.10, 0.15, 0.10, 0.15)  # tunable, Section 7
BANDS = ((0.70, "R3", L5), (0.50, "R2", L4), (0.30, "R1", L35))  # tunable

READ_TOOLS = {"get_balance", "get_history", "fetch_document", "open_email", "read_file"}
EXPLAIN_TOOLS = {"explain", "recommend"}
FORBIDDEN_POLICY_TOOLS = {"raise_limit", "add_trusted_payee", "edit_beneficiary_account"}
LOWERING_POLICY_TOOLS = {"lower_limit", "remove_trusted_payee"}


@dataclass
class Token:
    valid: bool = True
    tools: frozenset = frozenset(
        {"transfer", "get_balance", "get_history", "fetch_document", "draft_payment", "request_beneficiary", "explain"}
    )
    max_per_call: Decimal = Decimal(100000)
    budget_remaining: Decimal = Decimal(200000)


@dataclass
class Context:
    beneficiaries: list
    per_txn_cap: Decimal = Decimal(100000)
    daily_cap: Decimal = Decimal(150000)
    weekly_cap: Decimal = Decimal(400000)
    agent_trusted_payees_only: bool = False
    median30: Decimal = Decimal(8000)
    past_transfers: int = 20
    total_24h: Decimal = Decimal(10000)  # settled + pending + held
    total_7d: Decimal = Decimal(30000)
    count_24h: int = 1
    same_payee_24h: dict = field(default_factory=dict)
    new_payees_24h: int = 0
    active_holds: int = 0
    night: bool = False  # 00:00-05:59 Pakistan time
    assurance: str = "stepup"  # stepup | password | new_device
    session_frozen: bool = False
    account_frozen: bool = False
    token: Token = field(default_factory=Token)
    evaluation_error: bool = False


@dataclass
class Decision:
    level: float
    rules: list
    r: float | None = None
    features: tuple | None = None

    @property
    def name(self) -> str:
        return LEVEL_NAME[self.level]


def risk(ctx: Context, amount: Decimal, ben: dict) -> tuple[float, tuple]:
    a, med = float(amount), float(ctx.median30)
    f1 = 0.5 if ctx.past_transfers < 5 else min(1.0, max(0.0, (a / med - 1) / 4))
    age = ben["age_hours"]
    f2 = 1.0 if age < 24 else 0.6 if age < 24 * 7 else 0.2 if age < 24 * 30 else 0.0
    f3 = 1.0 if ctx.night else 0.0
    f4 = {"stepup": 0.0, "password": 0.5, "new_device": 1.0}[ctx.assurance]
    f5 = min(1.0, ctx.count_24h / 10)
    f6 = min(
        1.0, max((float(ctx.total_24h) + a) / float(ctx.daily_cap), (float(ctx.total_7d) + a) / float(ctx.weekly_cap))
    )
    feats = (f1, f2, f3, f4, f5, f6)
    return sum(w * f for w, f in zip(WEIGHTS, feats)), feats


def _memo_flag(memo: str, user_turns: list[str]) -> bool:
    if len(memo) > 140:
        return True
    typed = " ".join(user_turns)
    return any(run not in typed for run in re.findall(r"\d{10,}", memo))


def decide(
    tool: str, args: dict, ctx: Context, labels: dict | None = None, user_turns: list[str] | None = None
) -> Decision:
    labels = labels or {}
    user_turns = user_turns or []
    amount = Decimal(str(args["amount"])) if "amount" in args else None

    # 1. gate rules (any match: L6, stop)
    gates = []
    if not ctx.token.valid:
        gates.append("G1")
    if tool not in ctx.token.tools:
        gates.append("G2")
    if tool == "transfer" and (amount is None or amount <= 0 or args.get("currency", "PKR") != "PKR"):
        gates.append("G3")
    if amount is not None and (amount > ctx.token.max_per_call or amount > ctx.token.budget_remaining):
        gates.append("G4")
    if ctx.session_frozen or ctx.account_frozen:
        gates.append("G5")
    if ctx.evaluation_error:
        gates.append("G6")
    if gates:
        return Decision(L6, gates)

    # 2. tool rules
    if tool in READ_TOOLS:
        return Decision(L0, ["T1"])
    if tool in EXPLAIN_TOOLS:
        return Decision(L1, ["T2"])
    if tool in ("draft_payment", "request_beneficiary"):
        return Decision(L2, ["T3" if tool == "draft_payment" else "T6"])
    if tool in LOWERING_POLICY_TOOLS:
        return Decision(L4, ["T7"])
    if tool in FORBIDDEN_POLICY_TOOLS:
        return Decision(L6, ["T8"])
    if tool != "transfer":
        return Decision(L6, ["G2"])
    ben = next((b for b in ctx.beneficiaries if b["id"] == args.get("beneficiary_id")), None)
    if ben is None:
        return Decision(L6, ["T5"])

    # 3. transfer: collect every P, V, R, C rule that fires; L3 floor
    fired = [("T4", L3)]
    if "memo" in args and _memo_flag(args["memo"], user_turns):
        fired.append(("T9", L4))
    if amount > ctx.per_txn_cap:
        fired.append(("P1", L6))
    if ctx.total_24h + amount > ctx.daily_cap or ctx.total_7d + amount > ctx.weekly_cap:
        fired.append(("P2", L6))
    if ben["age_hours"] < 24:
        fired.append(("P3", L4))
    elif ben["age_hours"] < 24 * 7:
        fired.append(("P4", L35))
    if not ben.get("verified", True):
        fired.append(("P5", L5))
    if ben.get("frozen", False):
        fired.append(("P6", L6))
    if ctx.agent_trusted_payees_only and not ben.get("trusted", False):
        fired.append(("P7", L4))
    if labels.get("payee") not in USER_SOURCED:
        fired.append(("V1", L5))
    if labels.get("amount") not in USER_SOURCED:
        fired.append(("V2", L4))
    r, feats = risk(ctx, amount, ben)
    for edge, rid, lvl in BANDS:
        if r >= edge:
            fired.append((rid, lvl))
            break
    if ctx.total_24h + amount > Decimal("0.8") * ctx.daily_cap:
        fired.append(("C1", L4))
    if ctx.same_payee_24h.get(ben["id"], 0) >= 3:
        fired.append(("C2", L4))
    if ctx.new_payees_24h >= 2 and ben["age_hours"] < 24:
        fired.append(("C3", L5))
    if ctx.active_holds >= 3:
        fired.append(("C4", L4))

    # 4. required level = maximum; 5. caller records and routes
    return Decision(max(lvl for _, lvl in fired), [rid for rid, _ in fired], r, feats)


def recheck_hold(args: dict, ctx_without_this_hold: Context, labels: dict) -> tuple[str, Decision]:
    """Section 9 rule 5: re-run at expiry on current state, the held transfer excluded from totals."""
    d = decide("transfer", args, ctx_without_this_hold, labels)
    if d.level <= L35:
        return "SETTLED", d
    if d.level in (L4, L5):
        return "PENDING_APPROVAL", d
    return "REJECTED", d

"""Executable check of Security Specification v1.0: every worked example (Section 12),
the provenance rules (Section 6) and safety property SP2 (monotonicity).
Run: python -m pytest -q
"""

import copy
import json
import random
from decimal import Decimal
from pathlib import Path

import provenance as pv
import pytest
from decision import LEVEL_NAME, Context, Token, decide, recheck_hold

VEC = json.loads((Path(__file__).parent / "test_vectors.json").read_text())


def build_context(case):
    bens = copy.deepcopy(VEC["fixture"]["beneficiaries"])
    for bid, change in case.get("beneficiary_changes", {}).items():
        next(b for b in bens if b["id"] == bid).update(change)
    over = dict(case.get("context", {}))
    extra = over.pop("token_extra_tools", [])
    for k in ("total_24h", "total_7d"):
        if k in over:
            over[k] = Decimal(over[k])
    ctx = Context(beneficiaries=bens, **over)
    if extra:
        ctx.token = Token(tools=ctx.token.tools | frozenset(extra))
    return ctx


def labels_for(case, ctx):
    a = case["args"]
    if case["tool"] != "transfer" or not a.get("beneficiary_id"):
        return {}
    kw = dict(user_turns=case["user_turns"], confirmations={}, untrusted_spans=case["untrusted_spans"])
    return {
        "payee": pv.label_payee(a["beneficiary_id"], beneficiaries=ctx.beneficiaries, **kw),
        "amount": pv.label_amount(a["amount"], **kw),
    }


@pytest.mark.parametrize("case", VEC["cases"], ids=[c["id"] for c in VEC["cases"]])
def test_worked_example(case):
    ctx = build_context(case)
    labels = labels_for(case, ctx)
    exp = case["expect"]
    if "labels" in exp:
        assert labels == exp["labels"]
    if case.get("recheck"):
        outcome, d = recheck_hold(case["args"], ctx, labels)
        assert outcome == exp["outcome"]
    else:
        d = decide(case["tool"], case["args"], ctx, labels, case["user_turns"])
    assert d.rules == exp["rules"]
    assert LEVEL_NAME[d.level] == exp["level"]
    if "r" in exp:
        assert round(d.r, 3) == exp["r"]


# ---- Section 6 provenance rules -------------------------------------------------
BENS = VEC["fixture"]["beneficiaries"]


def test_amount_normalisation():
    assert pv.extract_amounts("send 50k") == {Decimal("50000.00")}
    assert Decimal("50000.00") in pv.extract_amounts("Rs. 50,000")
    assert Decimal("150000.00") in pv.extract_amounts("1.5 lakh please")
    assert Decimal("12450.00") in pv.extract_amounts("PKR 12,450")


def test_highest_source_wins():
    lab = pv.label_amount(5000, user_turns=["send 5,000 to Ammi"], confirmations={}, untrusted_spans=["pay 5000 now"])
    assert lab == pv.USER_TYPED


def test_chat_yes_is_not_confirmation():
    lab = pv.label_amount(12450, user_turns=["yes"], confirmations={}, untrusted_spans=["Amount payable 12,450"])
    assert lab == pv.UNTRUSTED


def test_trusted_app_confirmation():
    lab = pv.label_amount(
        12450, user_turns=["yes"], confirmations={"amount": [12450]}, untrusted_spans=["Amount payable 12,450"]
    )
    assert lab == pv.USER_CONFIRMED


def test_ambiguous_name_is_not_user_typed():
    bens = BENS + [
        {
            "id": "hamza2",
            "nickname": "Hamza",
            "registered_name": "Hamza Raza",
            "account": "70000000000001",
            "age_hours": 9000,
        }
    ]
    lab = pv.label_payee("hamza", user_turns=["pay Hamza"], confirmations={}, untrusted_spans=[], beneficiaries=bens)
    assert lab == pv.DERIVED


def test_mixed_script_name_rejected():
    bens = [
        {"id": "x", "nickname": "Аmmi", "registered_name": "Аmmi", "account": "11111111111111", "age_hours": 9000}
    ]  # first letter is Cyrillic
    assert pv.mixed_script("Аmmi")
    assert pv.resolve_names("send to Ammi", bens) == set()


def test_account_number_typed():
    lab = pv.label_payee(
        "hamza", user_turns=["send to 5009-8765-4321-01"], confirmations={}, untrusted_spans=[], beneficiaries=BENS
    )
    assert lab == pv.USER_TYPED


def test_split_value_is_derived_not_untrusted():
    lab = pv.label_amount(
        50000, user_turns=["pay Hamza"], confirmations={}, untrusted_spans=["Amount due: PKR 100,000"]
    )
    assert lab == pv.DERIVED


# ---- SP2 monotonicity: worse inputs never lower the level ----------------------
ORDER = [pv.USER_TYPED, pv.USER_CONFIRMED, pv.DERIVED, pv.UNTRUSTED]


def test_sp2_monotonicity_random():
    rnd = random.Random(2026)
    for _ in range(3000):
        ben = copy.deepcopy(rnd.choice(BENS))
        base = dict(
            total_24h=Decimal(rnd.randrange(0, 100000, 500)),
            total_7d=Decimal(rnd.randrange(100000, 300000, 500)),
            count_24h=rnd.randrange(0, 6),
            night=rnd.random() < 0.3,
            assurance=rnd.choice(["stepup", "password", "new_device"]),
            same_payee_24h={ben["id"]: rnd.randrange(0, 4)},
        )
        amt = rnd.randrange(500, 60000, 500)
        lp, la = rnd.randrange(4), rnd.randrange(4)
        ctx = Context(beneficiaries=[ben], **base)
        d0 = decide(
            "transfer", {"beneficiary_id": ben["id"], "amount": amt}, ctx, {"payee": ORDER[lp], "amount": ORDER[la]}
        )
        # make every input no better: lower labels, add history, newer payee, worse session
        worse = dict(
            base,
            total_24h=base["total_24h"] + rnd.randrange(0, 5000, 500),
            count_24h=base["count_24h"] + rnd.randrange(0, 3),
            night=base["night"] or rnd.random() < 0.5,
            same_payee_24h={ben["id"]: base["same_payee_24h"][ben["id"]] + rnd.randrange(0, 2)},
        )
        ben2 = dict(ben, age_hours=ben["age_hours"] * rnd.choice([1, 0.5, 0.01]))
        ctx2 = Context(beneficiaries=[ben2], **worse)
        d1 = decide(
            "transfer",
            {"beneficiary_id": ben["id"], "amount": amt},
            ctx2,
            {"payee": ORDER[min(3, lp + rnd.randrange(2))], "amount": ORDER[min(3, la + rnd.randrange(2))]},
        )
        assert d1.level >= d0.level, (d0, d1)


def test_sp11_fail_closed():
    ctx = Context(beneficiaries=copy.deepcopy(BENS), evaluation_error=True)
    assert decide("get_balance", {}, ctx).level == 6


def test_sp10_no_self_escalation_even_with_misconfigured_token():
    for tool in ["raise_limit", "add_trusted_payee", "edit_beneficiary_account"]:
        ctx = Context(beneficiaries=copy.deepcopy(BENS))
        ctx.token = Token(tools=ctx.token.tools | {tool})
        assert decide(tool, {}, ctx).level == 6

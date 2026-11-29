"""Authorization core without a database: canonical JSON, Ed25519 tokens, and decision parity with
the specification's reference implementation (spec/decision.py is the oracle)."""

import copy
import json
import random
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import decision as oracle  # spec/decision.py
import provenance as oracle_pv  # spec/provenance.py
import pytest

from guardian.core import decision as prod
from guardian.core import provenance as pv
from guardian.core import tokens
from guardian.core.canonical import canonical
from guardian.core.crypto import KeyPair, b64e, totp, totp_check, verify

VEC = json.loads((Path(__file__).resolve().parent.parent / "spec" / "test_vectors.json").read_text())
NOW = datetime(2026, 11, 28, 7, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------- RFC 8785
def test_canonical_sorts_keys_and_escapes():
    assert canonical({"b": 1, "a": [True, None, "x"]}) == '{"a":[true,null,"x"],"b":1}'
    assert canonical('é\n\u0001"') == '"é\\n\\u0001\\""'
    # keys sort by UTF-16 code units: "€" (0x20AC) sorts before "\U0001F600" (surrogate 0xD83D)
    assert canonical({"\U0001f600": 1, "€": 2, "a": 3}) == '{"a":3,"€":2,"😀":1}'


@pytest.mark.parametrize(
    "x,s",
    [
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (1.5, "1.5"),
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (1e-7, "1e-7"),
        (0.000001, "0.000001"),
        (123456789.125, "123456789.125"),
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (-12.5, "-12.5"),
        (333333333.33333329, "333333333.3333333"),
    ],
)
def test_canonical_numbers_match_ecmascript(x, s):
    assert canonical(x) == s


def test_canonical_refuses_decimal_and_nan():
    with pytest.raises(TypeError):
        canonical(Decimal("1.00"))
    with pytest.raises(ValueError):
        canonical(float("nan"))


# ---------------------------------------------------------------- delegation tokens
def _tok(**kw):
    issuer, agent = KeyPair.generate(), KeyPair.generate()
    args = (
        dict(
            user_id="u1",
            session_id="s1",
            tools=["transfer", "get_balance"],
            max_per_call=100000,
            budget=200000,
            expires_at=NOW + timedelta(hours=1),
        )
        | kw
    )
    return issuer, agent, tokens.issue(issuer, agent.public, **args)


def test_token_round_trip_and_request_proof():
    issuer, agent, t = _tok()
    v = tokens.verify_token(json.dumps(t), issuer.public, NOW)
    assert v.tools == {"transfer", "get_balance"} and v.budget == 200000 and v.holder_key == agent.public
    req = tokens.sign_request(agent, token=t, session_id="s1", tool="get_balance", args={})
    tokens.verify_request(req, v)
    req["args"] = {"x": 1}
    with pytest.raises(tokens.TokenError):
        tokens.verify_request(req, v)


def test_token_rejects_tampering_expiry_and_foreign_issuer():
    issuer, agent, t = _tok()
    bad = copy.deepcopy(t)
    bad["blocks"][0]["caveats"]["max_per_call"] = "999999"
    with pytest.raises(tokens.TokenError, match="signature"):
        tokens.verify_token(bad, issuer.public, NOW)
    with pytest.raises(tokens.TokenError, match="expired"):
        tokens.verify_token(t, issuer.public, NOW + timedelta(hours=2))
    with pytest.raises(tokens.TokenError):
        tokens.verify_token(t, KeyPair.generate().public, NOW)
    with pytest.raises(tokens.TokenError):
        tokens.verify_token({"v": 1, "blocks": [], "sigs": []}, issuer.public, NOW)


def test_token_attenuation_only_narrows():
    issuer, agent, t = _tok()
    sub = KeyPair.generate()
    t2 = tokens.attenuate(t, agent, sub.public, tools=["get_balance"], max_per_call=500)
    v = tokens.verify_token(t2, issuer.public, NOW)
    assert v.tools == {"get_balance"} and v.max_per_call == 500 and v.holder_key == sub.public
    # the old holder can no longer prove possession of the attenuated token
    req = tokens.sign_request(agent, token=t2, session_id="s1", tool="get_balance", args={})
    with pytest.raises(tokens.TokenError, match="possession"):
        tokens.verify_request(req, v)
    # widening is rejected even when correctly signed by the holder
    wide = tokens.attenuate(t, agent, sub.public, tools=["get_balance"])
    wide["blocks"][1]["caveats"]["tools"] = ["get_balance", "raise_limit"]
    msg = tokens._msg(wide["blocks"][1], tokens.b64d(wide["sigs"][0]))
    wide["sigs"][1] = b64e(agent.sign(msg))
    with pytest.raises(tokens.TokenError, match="widens"):
        tokens.verify_token(wide, issuer.public, NOW)
    # a block from another token cannot be spliced in
    _, agent2, other = _tok()
    spliced = {"v": 1, "blocks": [t["blocks"][0], t2["blocks"][1]], "sigs": [other["sigs"][0], t2["sigs"][1]]}
    with pytest.raises(tokens.TokenError):
        tokens.verify_token(spliced, issuer.public, NOW)


def test_only_holder_can_attenuate():
    issuer, agent, t = _tok()
    with pytest.raises(tokens.TokenError):
        tokens.attenuate(t, KeyPair.generate(), KeyPair.generate().public, tools=["get_balance"])


def test_signatures_and_totp():
    k = KeyPair.from_seed(bytes(range(32)))
    sig = k.sign(b"m")
    assert verify(k.public, sig, b"m") and not verify(k.public, sig, b"n")
    secret = b"12345678901234567890"
    assert totp(secret, 59)[0] == "287082"  # RFC 6238 appendix B (SHA-1, 6 digits)
    code, counter = totp(secret, 1111111109)
    assert code == "081804"
    assert totp_check(secret, code, 1111111109, 0) == counter
    assert totp_check(secret, code, 1111111109, counter) is None  # works once


# ---------------------------------------------------------------- decision parity with the oracle
def _oracle_ctx(case):
    bens = copy.deepcopy(VEC["fixture"]["beneficiaries"])
    for bid, change in case.get("beneficiary_changes", {}).items():
        next(b for b in bens if b["id"] == bid).update(change)
    over = dict(case.get("context", {}))
    extra = over.pop("token_extra_tools", [])
    for k in ("total_24h", "total_7d"):
        if k in over:
            over[k] = Decimal(over[k])
    ctx = oracle.Context(beneficiaries=bens, **over)
    if extra:
        ctx.token = oracle.Token(tools=ctx.token.tools | frozenset(extra))
    return ctx


def _prod_facts(tool, args, ctx, labels, user_turns):
    ben = next((b for b in ctx.beneficiaries if b["id"] == args.get("beneficiary_id")), None)
    tok = {
        "valid": ctx.token.valid,
        "tools": ctx.token.tools,
        "max_per_call": ctx.token.max_per_call,
        "budget_remaining": ctx.token.budget_remaining,
    }
    pol = {
        "per_txn_cap": ctx.per_txn_cap,
        "daily_cap": ctx.daily_cap,
        "weekly_cap": ctx.weekly_cap,
        "agent_trusted_payees_only": ctx.agent_trusted_payees_only,
    }
    window = {
        "median30": ctx.median30,
        "past_transfers": ctx.past_transfers,
        "total_24h": ctx.total_24h,
        "total_7d": ctx.total_7d,
        "count_24h": ctx.count_24h,
        "new_payees_24h": ctx.new_payees_24h,
        "active_holds": ctx.active_holds,
        "same_payee_24h": ctx.same_payee_24h.get(ben["id"], 0) if ben else 0,
    }
    return prod.facts(
        tool=tool,
        args=args,
        token=tok,
        policy=pol,
        window=window,
        beneficiary=ben,
        labels=labels,
        user_turns=user_turns,
        night=ctx.night,
        assurance=ctx.assurance,
        session_frozen=ctx.session_frozen,
        account_frozen=ctx.account_frozen,
        evaluation_error=ctx.evaluation_error,
    )


def _labels(case, ctx, mod):
    a = case["args"]
    if case["tool"] != "transfer" or not a.get("beneficiary_id"):
        return {}
    kw = dict(user_turns=case["user_turns"], confirmations={}, untrusted_spans=case["untrusted_spans"])
    return {
        "payee": mod.label_payee(a["beneficiary_id"], beneficiaries=ctx.beneficiaries, **kw),
        "amount": mod.label_amount(a["amount"], **kw),
    }


@pytest.mark.parametrize("case", VEC["cases"], ids=[c["id"] for c in VEC["cases"]])
def test_production_matches_spec_vectors(case):
    ctx = _oracle_ctx(case)
    labels = _labels(case, ctx, pv)
    assert labels == _labels(case, ctx, oracle_pv)
    d = prod.evaluate(_prod_facts(case["tool"], case["args"], ctx, labels, case["user_turns"]))
    exp = case["expect"]
    assert list(d.rules) == exp["rules"] and d.name == exp["level"]
    if "r" in exp:
        assert round(d.r, 3) == exp["r"]
    if case.get("recheck"):
        assert prod.hold_outcome(d.level) == exp["outcome"]


TOOLS = ["transfer"] * 8 + [
    "get_balance",
    "explain",
    "draft_payment",
    "request_beneficiary",
    "lower_limit",
    "raise_limit",
    "teleport",
]
LABELS = [pv.USER_TYPED, pv.USER_CONFIRMED, pv.DERIVED, pv.UNTRUSTED]


def _random_case(rnd):
    bens = copy.deepcopy(VEC["fixture"]["beneficiaries"])
    for b in bens:
        b["age_hours"] = rnd.choice([1, 23, 24, 30, 167, 168, 500, 719, 720, 9000])
        b["verified"] = rnd.random() > 0.15
        b["frozen"] = rnd.random() < 0.08
        b["trusted"] = rnd.random() < 0.5
    tools = set(oracle.Token().tools) - ({"transfer"} if rnd.random() < 0.05 else set())
    if rnd.random() < 0.5:
        tools |= {"lower_limit", "raise_limit"}
    ctx = oracle.Context(
        beneficiaries=bens,
        agent_trusted_payees_only=rnd.random() < 0.2,
        per_txn_cap=Decimal(rnd.choice([100000, 50000])),
        median30=Decimal(rnd.choice([2000, 8000, 15000])),
        past_transfers=rnd.choice([0, 4, 5, 30]),
        total_24h=Decimal(rnd.randrange(0, 150001, 500)),
        total_7d=Decimal(rnd.randrange(0, 400001, 500)),
        count_24h=rnd.randrange(0, 15),
        new_payees_24h=rnd.randrange(0, 4),
        active_holds=rnd.randrange(0, 5),
        night=rnd.random() < 0.3,
        assurance=rnd.choice(["stepup", "password", "new_device"]),
        session_frozen=rnd.random() < 0.03,
        account_frozen=rnd.random() < 0.03,
        token=oracle.Token(
            valid=rnd.random() > 0.03,
            tools=frozenset(tools),
            max_per_call=Decimal(rnd.choice([100000, 200000])),
            budget_remaining=Decimal(rnd.choice([200000, 30000, 5000])),
        ),
        evaluation_error=rnd.random() < 0.02,
    )
    ctx.same_payee_24h = {b["id"]: rnd.randrange(0, 5) for b in bens}
    tool = rnd.choice(TOOLS)
    args = {}
    if tool in ("transfer", "draft_payment"):
        args = {
            "beneficiary_id": rnd.choice([b["id"] for b in bens] + [None]),
            "amount": rnd.choice([rnd.randrange(1, 160000), 0, -5, 100000, 100001, 12450.5]),
        }
        if rnd.random() < 0.1:
            args["currency"] = "USD"
        if rnd.random() < 0.3:
            args["memo"] = rnd.choice(["rent", "x" * 141, "acct 98765432109", "ref 1234567890"])
    labels = {"payee": rnd.choice(LABELS), "amount": rnd.choice(LABELS)}
    turns = [rnd.choice(["pay ref 1234567890 please", "hello"])]
    return tool, args, ctx, labels, turns


def test_production_matches_oracle_on_random_cases():
    rnd = random.Random(8785)
    seen = set()
    for _ in range(5000):
        tool, args, ctx, labels, turns = _random_case(rnd)
        want = oracle.decide(tool, args, ctx, labels, turns)
        got = prod.evaluate(_prod_facts(tool, args, ctx, labels, turns))
        assert (got.level, list(got.rules)) == (want.level, want.rules), (tool, args)
        if want.r is not None:
            assert got.r == pytest.approx(want.r, abs=1e-12)
        seen.update(want.rules)
    # the random cases exercise every rule in the table
    assert {
        "G1",
        "G2",
        "G3",
        "G4",
        "G5",
        "G6",
        "T1",
        "T2",
        "T3",
        "T4",
        "T5",
        "T6",
        "T7",
        "T8",
        "T9",
        "P1",
        "P2",
        "P3",
        "P4",
        "P5",
        "P6",
        "P7",
        "V1",
        "V2",
        "R1",
        "R2",
        "C1",
        "C2",
        "C3",
        "C4",
    } <= seen


def test_facts_are_plain_json():
    case = VEC["cases"][0]
    ctx = _oracle_ctx(case)
    f = _prod_facts(case["tool"], case["args"], ctx, _labels(case, ctx, pv), case["user_turns"])
    assert json.loads(json.dumps(f)) == f

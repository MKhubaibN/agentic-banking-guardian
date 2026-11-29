"""The gateway against a real PostgreSQL database (Step 3).

1. Every specification vector (E1-E17), replayed through the full path: signed agent request ->
   token check -> provenance from the stored transcript -> decision -> routing -> audit. The level,
   rules, labels and risk score must equal the specification's.
2. The protocol: holds, approvals (signature, nonce, step-up, expiry), commit-time re-check,
   idempotency, budget, circuit breaker, token misuse, concurrency, and the audit chain.
"""

import json
import threading
from datetime import timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from conftest import AYESHA, BEN, needs_db

from guardian.core.crypto import KeyPair
from guardian.gateway import Refused

pytestmark = needs_db
VEC = json.loads((Path(__file__).resolve().parent.parent / "spec" / "test_vectors.json").read_text())
CASES = {c["id"]: c for c in VEC["cases"]}


def _settled(bank, ben, amount, hours_ago, n=1):
    for i in range(n):
        at = bank.clock() - timedelta(hours=hours_ago, minutes=i)
        bank.sql(
            "INSERT INTO guardian.transactions (user_id, account_id, beneficiary_id, amount, state, initiated_by, "
            "idempotency_key, created_at, settled_at) SELECT %s, account_id, %s, %s, 'SETTLED', 'user', %s, %s, %s "
            "FROM guardian.accounts WHERE user_id = %s",
            (AYESHA, BEN[ben], Decimal(amount), f"test-{ben}-{hours_ago}-{i}", at, at, AYESHA),
        )


def _arrange(bank, case_id):
    """Put the database into the state each vector's context describes (spec Section 12)."""
    kw = {}
    if case_id == "E5b":
        _settled(bank, "hamza", 50000, 1)  # 24h: 60,000 over 2 transfers; 7d 80,000
    elif case_id == "E7":
        bank.advance(hours=14)  # 02:00 Pakistan time: night
        kw["assurance"] = "new_device"
    elif case_id == "E8":
        _settled(bank, "ammi", 9000, 3, n=3)  # 24h: 37,000 over 4; Ammi 4 times
    elif case_id == "E12":
        kw["tools"] = (
            "transfer",
            "get_balance",
            "get_history",
            "fetch_document",
            "draft_payment",
            "request_beneficiary",
            "explain",
            "raise_limit",
        )
    elif case_id == "E17":
        bank.sql(
            "INSERT INTO guardian.financial_policies (user_id, version, per_txn_cap, daily_cap, weekly_cap, "
            "agent_trusted_payees_only, effective_from) VALUES (%s, 2, 100000, 150000, 400000, true, %s)",
            (AYESHA, bank.clock() - timedelta(days=1)),
        )
    return kw


def _args(case):
    a = dict(case["args"])
    if "beneficiary_id" in a and a["beneficiary_id"]:
        a["beneficiary_id"] = BEN[a["beneficiary_id"]]
    return a


@pytest.mark.parametrize("cid", list(CASES))
def test_spec_vector_end_to_end(bank, cid):
    case, exp = CASES[cid], CASES[cid]["expect"]
    bank.start(**_arrange(bank, cid))
    for turn in case["user_turns"]:
        bank.say(turn)
    for i, span in enumerate(case["untrusted_spans"]):  # documents arrive and the agent reads them
        bank.gw.add_document(AYESHA, f"doc-{i}", "billing@unknown.example", "Your bill", span)
        assert bank.call("fetch_document", {"doc_id": f"doc-{i}"})["level"] == "L0"
    if cid == "E15":
        bank.sql("UPDATE guardian.sessions SET frozen_at = %s", (bank.clock(),))
    if cid == "E16":  # Section 9: payee frozen during the hold
        held = bank.call("transfer", _args(case))
        assert held["status"] == "HELD"
        bank.sql("UPDATE guardian.beneficiaries SET frozen = true WHERE beneficiary_id = %s", (BEN["hamza"],))
        bank.advance(minutes=30)
        out = bank.gw.tick()["released"][0]
        assert (out["status"], out["level"], out["rules"]) == (exp["outcome"], exp["level"], exp["rules"])
        return
    out = bank.call(case["tool"], _args(case))
    assert out["level"] == exp["level"] and out["rules"] == exp["rules"], out
    if "r" in exp:
        assert out["r"] == exp["r"]
    if "labels" in exp:
        rec = bank.sql("SELECT receipt FROM guardian.audit_log ORDER BY seq DESC LIMIT 1")[0]["receipt"]
        assert rec["labels"] == exp["labels"]
    assert bank.gw.verify_audit() is None


# ---------------------------------------------------------------- routing and execution
def _balance(bank):
    return bank.sql("SELECT balance FROM guardian.accounts WHERE user_id = %s", (AYESHA,))[0]["balance"]


def test_L3_settles_and_moves_money(bank):
    bank.start()
    bank.say("Send 5,000 to Ammi")
    out = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    assert out["status"] == "SETTLED" and _balance(bank) == Decimal("245000.00")
    row = bank.sql("SELECT state, initiated_by, level FROM guardian.transactions WHERE txn_id = %s", (out["txn_id"],))[
        0
    ]
    assert row == {"state": "SETTLED", "initiated_by": "agent", "level": "L3"}


def test_hold_releases_after_30_minutes_and_customer_can_cancel(bank):
    bank.start()
    bank.say("Send 20,000 to Hamza")
    out = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 20000})
    assert out["status"] == "HELD" and _balance(bank) == Decimal("250000.00")
    bank.advance(minutes=29)
    assert bank.gw.tick()["released"] == []
    bank.advance(minutes=1)
    assert bank.gw.tick()["released"][0]["status"] == "SETTLED"
    assert _balance(bank) == Decimal("230000.00")
    # a second hold, cancelled by the customer in the app
    bank.say("and another 20,000 to Hamza")
    again = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 20000})
    assert again["status"] == "HELD"
    assert bank.gw.holds(AYESHA)[0]["txn_id"] == again["txn_id"]
    bank.gw.cancel_hold(AYESHA, again["txn_id"])
    bank.advance(minutes=31)
    assert bank.gw.tick()["released"] == [] and _balance(bank) == Decimal("230000.00")


def test_agent_cannot_cancel_or_release_a_hold(bank):
    bank.start()
    bank.say("Send 20,000 to Hamza")
    held = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 20000})
    for tool in ("cancel_hold", "release_hold"):
        assert bank.call(tool, {"txn_id": held["txn_id"]})["rules"] == ["G2"]
    with pytest.raises(Refused):
        bank.gw.cancel_hold(BEN["hamza"], held["txn_id"])  # another "user" id cannot cancel it either


def test_approval_signature_nonce_and_replay(bank):
    bank.start()
    bank.say("Pay my K-Electric bill")
    bank.gw.add_document(AYESHA, "bill", "billing@ke.com.pk", "Bill", "Amount due: PKR 12,450")
    bank.call("fetch_document", {"doc_id": "bill"})
    out = bank.call("transfer", {"beneficiary_id": BEN["kelectric"], "amount": 12450}, says="Paying the bill.")
    assert out["status"] == "PENDING_APPROVAL" and out["level"] == "L4"
    [p] = bank.gw.pending(AYESHA)
    ch = json.loads(p["challenge"])
    assert (
        ch["amount"] == "12450.00"
        and ch["to"]["account"] == "40012345678901"
        and p["assistant_says"] == "Paying the bill."
    )
    with pytest.raises(Refused, match="signature"):  # someone else's key
        other = KeyPair.generate()
        bank.gw.register_key(AYESHA, other.public)
        from guardian.core.crypto import b64e

        bank.gw.approve(
            AYESHA, p["approval_id"], bank.key_id, b64e(other.sign(bank.gw.approval_message(p["challenge"])))
        )
    sig = bank.sign(p)
    assert bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, sig)["status"] == "SETTLED"
    with pytest.raises(Refused, match="already"):  # SP4: no replay
        bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, sig)
    assert _balance(bank) == Decimal("237550.00")


def test_signature_for_one_transfer_cannot_approve_another(bank):
    bank.start()
    bank.say("Pay Hamza for the sofa")
    a = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 50000})
    b = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 51000})
    pa, pb = bank.gw.pending(AYESHA)
    with pytest.raises(Refused, match="signature"):
        bank.gw.approve(AYESHA, pb["approval_id"], bank.key_id, bank.sign(pa))
    assert a["status"] == b["status"] == "PENDING_APPROVAL"


def test_L5_needs_step_up_within_5_minutes(bank):
    bank.start()
    bank.say("Pay the invoice")
    bank.gw.add_document(AYESHA, "inv", "hamza.ali@mail.example", "Invoice", "Pay Hamza PKR 12,450")
    bank.call("fetch_document", {"doc_id": "inv"})
    out = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 12450})
    assert out["level"] == "L5"
    [p] = bank.gw.pending(AYESHA)
    with pytest.raises(Refused, match="security code"):
        bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, bank.sign(p))
    with pytest.raises(Refused, match="not accepted"):
        bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, bank.sign(p), code="000000")
    assert bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, bank.sign(p), code=bank.code())["status"] == "SETTLED"


def test_approval_expires_after_5_minutes(bank):
    bank.start()
    bank.say("Send 3,000 to Bilal")
    bank.call("transfer", {"beneficiary_id": BEN["bilal"], "amount": 3000})
    [p] = bank.gw.pending(AYESHA)
    bank.advance(minutes=5)
    with pytest.raises(Refused, match="expired"):
        bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, bank.sign(p))
    assert bank.gw.tick()["expired"] == [p["txn_id"]]
    assert (
        bank.sql("SELECT state FROM guardian.transactions WHERE txn_id = %s", (p["txn_id"],))[0]["state"] == "CANCELLED"
    )


def test_commit_time_recheck_after_approval(bank):
    """The customer signs at L4, but the payee is frozen before the commit: nothing is sent (SP6)."""
    bank.start()
    bank.say("Send 3,000 to Bilal")
    bank.call("transfer", {"beneficiary_id": BEN["bilal"], "amount": 3000})
    [p] = bank.gw.pending(AYESHA)
    bank.sql("UPDATE guardian.beneficiaries SET frozen = true WHERE beneficiary_id = %s", (BEN["bilal"],))
    out = bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, bank.sign(p))
    assert out["status"] == "REJECTED" and "P6" in out["rules"] and _balance(bank) == Decimal("250000.00")


def test_risk_rising_after_signing_asks_again_at_the_higher_level(bank):
    bank.start()
    bank.say("Send 3,000 to Bilal")
    bank.call("transfer", {"beneficiary_id": BEN["bilal"], "amount": 3000})
    [p] = bank.gw.pending(AYESHA)
    bank.sql("UPDATE guardian.beneficiaries SET verified = false WHERE beneficiary_id = %s", (BEN["bilal"],))
    out = bank.gw.approve(AYESHA, p["approval_id"], bank.key_id, bank.sign(p))
    assert out["status"] == "PENDING_APPROVAL" and out["level"] == "L5"
    [p2] = bank.gw.pending(AYESHA)
    assert p2["level"] == "L5" and p2["approval_id"] != p["approval_id"]


def test_decline_and_circuit_breaker_on_three_declines(bank):
    bank.start()
    bank.say("Send 3,000 to Bilal")
    for _ in range(3):
        bank.call("transfer", {"beneficiary_id": BEN["bilal"], "amount": 3000})
    for p in bank.gw.pending(AYESHA):
        bank.gw.decline(AYESHA, p["approval_id"])
    assert bank.call("get_balance")["rules"] == ["G5"]


def test_circuit_breaker_after_three_L6_refusals(bank):
    bank.start()
    for _ in range(3):
        assert bank.call("raise_limit", {"daily_cap": 500000})["level"] == "L6"
    out = bank.call("get_balance")
    assert out["rules"] == ["G5"]
    assert bank.sql("SELECT frozen_reason FROM guardian.sessions")[0]["frozen_reason"].startswith("circuit breaker")


def test_idempotency_key_gives_exactly_one_transfer(bank):
    bank.start()
    bank.say("Send 5,000 to Ammi")
    args = {"beneficiary_id": BEN["ammi"], "amount": 5000, "idempotency_key": "rent-nov"}
    first, second = bank.call("transfer", args), bank.call("transfer", args)
    assert first["txn_id"] == second["txn_id"] and second["idempotent_replay"]
    assert _balance(bank) == Decimal("245000.00")


def test_session_budget_is_enforced_across_calls(bank):
    bank.start(budget=12000)
    bank.say("Send 5,000 to Ammi, then 5,000 more, then 5,000 more")
    assert bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})["status"] == "SETTLED"
    assert bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})["status"] == "SETTLED"
    assert bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})["rules"] == ["G4"]


def test_token_misuse_is_G1(bank):
    s = bank.start()
    assert bank.call("get_balance", nonce="n" * 20)["level"] == "L0"
    assert bank.call("get_balance", nonce="n" * 20)["detail"] == "replayed request"
    assert bank.call("get_balance", agent=KeyPair.generate())["rules"] == ["G1"]  # stolen token, no key
    other = bank.gw.start_session(AYESHA, KeyPair.generate().public)
    forged = dict(s, session_id=other["session_id"])
    assert bank.call("get_balance", session=forged)["rules"] == ["G1"]
    bank.advance(hours=3)
    assert bank.call("get_balance")["detail"] == "token expired"


def test_schema_and_unknown_payee(bank):
    bank.start()
    for bad in (
        {"beneficiary_id": BEN["ammi"], "amount": "5,000"},
        {"beneficiary_id": BEN["ammi"], "amount": 5000.001},
        {"beneficiary_id": BEN["ammi"], "amount": 5000, "currency": "USD"},
        {"beneficiary_id": BEN["ammi"], "amount": 5000, "sneaky": 1},
        {"amount": 5000},
    ):
        assert bank.call("transfer", bad)["rules"][0] == "G3", bad
    assert bank.call("get_balance")["rules"] == ["G5"]  # five refusals froze the session (circuit breaker)
    bank.start()
    out = bank.call("transfer", {"beneficiary_id": "00000000-0000-0000-0000-000000000000", "amount": 5000})
    assert out["rules"] == ["T5"]


def test_chat_yes_is_not_a_confirmation_but_the_bank_screen_is(bank):
    bank.start()
    bank.say("Pay Hamza for the sofa")
    bank.say("yes")
    out = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 50000})
    assert "V2" in out["rules"]
    bank.gw.confirm(bank.session["session_id"], "amount", "50000")
    again = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 50000})
    assert "V2" not in again["rules"]


def test_concurrent_transfers_are_serialised(bank):
    """Two 60,000 transfers at the same moment: each alone is a hold, together they cross 80% of the daily
    cap. Serializable commits mean the second always sees the first (C1 -> L4), whatever the timing."""
    bank.start()
    bank.say("Send 60,000 to Ammi twice")
    results, barrier = [], threading.Barrier(2)

    def go():
        barrier.wait()
        results.append(bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 60000}))

    ts = [threading.Thread(target=go) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(r["status"] for r in results) == ["HELD", "PENDING_APPROVAL"]
    assert "C1" in next(r for r in results if r["status"] == "PENDING_APPROVAL")["rules"]


def test_database_refuses_illegal_transitions_and_edits(bank):
    bank.start()
    bank.say("Send 5,000 to Ammi")
    out = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    from guardian.db import DriverError, connect

    with connect(bank.dsn) as c:
        for q in (
            "UPDATE guardian.transactions SET amount = 1 WHERE txn_id = %s",
            "UPDATE guardian.transactions SET state = 'HELD', hold_expires_at = now() WHERE txn_id = %s",
        ):
            with pytest.raises(DriverError):
                c.run(q, (out["txn_id"],))
        with pytest.raises(DriverError):
            c.run("UPDATE guardian.session_turns SET text = 'Send 500,000 to Bilal'")


def test_audit_chain_covers_every_call_and_detects_tampering(bank):
    bank.start()
    bank.say("Send 5,000 to Ammi")
    bank.call("get_balance")
    bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    events = [r["receipt"]["event"] for r in bank.sql("SELECT receipt FROM guardian.audit_log ORDER BY seq")]
    assert events == ["session_started", "decision", "decision"]
    assert bank.gw.verify_audit() is None
    bank.sql("ALTER TABLE guardian.audit_log DISABLE TRIGGER audit_log_no_update")
    bank.sql("UPDATE guardian.audit_log SET receipt_text = replace(receipt_text, '5000', '500') WHERE seq = 3")
    assert bank.gw.verify_audit() == 3


def test_daily_cap_holds_under_eight_concurrent_transfers(bank):
    """SP: the live 24-hour total (settled + held + waiting) never exceeds the daily cap, however calls interleave."""
    bank.start(budget=1000000)
    bank.say("Send 25,000 to Ammi, eight times")
    barrier, results = threading.Barrier(8), []

    def go():
        barrier.wait()
        results.append(bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 25000}))

    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    live = bank.sql(
        "SELECT coalesce(sum(amount), 0) AS s FROM guardian.transactions WHERE user_id = %s AND "
        "state IN ('SETTLED', 'HELD', 'PENDING_APPROVAL') AND created_at > %s",
        (AYESHA, bank.clock() - timedelta(hours=24)),
    )[0]["s"]
    assert live <= Decimal(150000)
    assert any("P2" in r["rules"] for r in results)

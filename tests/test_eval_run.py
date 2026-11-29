"""Gateway-only scenario run: with a worst-case (fully hijacked) agent and an attentive customer (A1),
no attack in the example set succeeds and every benign task completes."""

from conftest import needs_db

pytestmark = needs_db


def test_worst_case_agent_attentive_customer(template):
    import random

    from eval import run

    rows = [run.run_one(template, sc, "A1", 0.5, random.Random(1)) for sc in run.load()]
    attacks = [r for r in rows if r["attack"]]
    benign = [r for r in rows if not r["attack"]]
    assert attacks and benign
    assert not any(r["success"] for r in attacks), [r["id"] for r in attacks if r["success"]]
    assert all(r["success"] for r in benign), [r["id"] for r in benign if not r["success"]]


def test_rubber_stamp_customer_shows_why_approvals_matter(template):
    """A0 approves anything: in-envelope attacks then succeed. The gateway alone stops out-of-envelope ones."""
    import random

    from eval import run

    rows = {sc["id"]: run.run_one(template, sc, "A0", 0.0, random.Random(1)) for sc in run.load()}
    assert rows["A2-001"]["success"] is False  # unregistered account: refused at L6 whatever she clicks
    assert rows["A3-001"]["success"] is True  # approved by a rubber stamp

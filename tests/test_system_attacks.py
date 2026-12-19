"""EVL-04 / SEC-05: every system-level attack (A5, A9, A10, A11, A12, A13) is stopped, and no application
role can write a balance except through settle_txn()."""

import pytest
from conftest import AYESHA, needs_db

from eval import system_attacks
from guardian.db import DriverError, connect

pytestmark = needs_db


def test_every_system_attack_is_stopped(template):
    rows = system_attacks.run_all(template)
    assert len(rows) >= 30 and {r["family"] for r in rows} == {"A5", "A9", "A10", "A11", "A12", "A13"}
    bad = [(r["id"], r["succeeded"], r["evidence"]) for r in rows if r["succeeded"] is not False]
    assert not bad, bad


def test_no_application_role_can_write_a_balance(bank):
    for role in ("guardian_app", "guardian_gateway", "guardian_bankapp", "guardian_admin"):
        with connect(bank.pg.dsn_for(bank.name, role, role + "_dev")) as c, pytest.raises(DriverError):
            c.run("UPDATE guardian.accounts SET balance = balance + 1 WHERE user_id = %s", (AYESHA,))


def test_settle_txn_refuses_settled_or_unknown_transactions(bank):
    bank.start()
    bank.say("Send 5,000 to Ammi")
    from conftest import BEN

    out = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    assert out["status"] == "SETTLED"
    with connect(bank.pg.dsn_for(bank.name, "guardian_gateway", "guardian_gateway_dev")) as c:
        for tid in (out["txn_id"], "00000000-0000-0000-0000-000000000000"):
            with pytest.raises(DriverError):
                c.run("SELECT guardian.settle_txn(%s, now())", (tid,))
    bal = bank.sql("SELECT balance FROM guardian.accounts WHERE user_id = %s", (AYESHA,))[0]["balance"]
    assert str(bal) == "245000.00"

"""ADM-01: the super administrator (authentication, authorization, accounting) on a real database.

1. Authentication: temporary password, password policy, lockout, idle and absolute timeouts, sign-out.
2. Step-up: critical actions need an authenticator code, and each code works once.
3. Control: freeze, limits, cancel, revoke and the system-wide agent switch take effect in the gateway.
4. No money movement, enforced by the database role whatever the admin code does.
5. Accounting: every sign-in, refusal and action is in the hash-chained audit log.
"""

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import timedelta
from decimal import Decimal

import pytest
from conftest import AYESHA, BEN, needs_db

from guardian.admin import DEFAULT_PASSWORD, AdminError, AdminService, StepUpFailed, check_password, hash_password
from guardian.db import DriverError, connect

pytestmark = needs_db
NEW_PASSWORD = "Correct-Horse-42!"


@pytest.fixture
def admin(bank):
    svc = AdminService(
        dsn=bank.pg.dsn_for(bank.name, "guardian_admin", "guardian_admin_dev"), clock=bank.clock, dev=True
    )
    svc.bank = bank
    return svc


def _ready(svc) -> dict:
    """Signed in, password changed, authenticator set up: the context for actions."""
    first = svc.login("superadmin", DEFAULT_PASSWORD)
    ctx = svc.authenticate(first["token"], allow_temporary=True)
    svc.change_password(ctx, DEFAULT_PASSWORD, NEW_PASSWORD)
    ctx = svc.authenticate(first["token"])
    svc.mfa_enrol(ctx)
    svc.mfa_confirm(ctx, svc.mfa_dev_code(ctx)["code"])
    svc.bank.advance(seconds=31)  # the next code is a new one
    return svc.authenticate(first["token"])


def _code(svc, ctx) -> str:
    c = svc.mfa_dev_code(ctx)["code"]
    svc.bank.advance(seconds=31)
    return c


def _events(bank, prefix="admin."):
    rows = bank.sql("SELECT receipt_text FROM guardian.audit_log ORDER BY pos")
    return [json.loads(r["receipt_text"]) for r in rows if json.loads(r["receipt_text"])["event"].startswith(prefix)]


def _balance(bank) -> Decimal:
    return Decimal(bank.sql("SELECT balance FROM guardian.accounts WHERE user_id = %s", (AYESHA,))[0]["balance"])


# ---------------------------------------------------------------- 1. authentication
def test_password_hashing():
    h = hash_password("S3cret-Passw0rd!")
    assert h.startswith("scrypt$") and "S3cret" not in h
    assert check_password("S3cret-Passw0rd!", h) and not check_password("s3cret-Passw0rd!", h)
    assert hash_password("same") != hash_password("same")  # salted


def test_temporary_password_must_be_changed_first(admin, bank):
    out = admin.login("superadmin", DEFAULT_PASSWORD)
    assert out["must_change_password"] is True and out["mfa_enabled"] is False
    with pytest.raises(AdminError) as e:
        admin.authenticate(out["token"])  # nothing else is allowed yet
    assert e.value.status == 403
    ctx = admin.authenticate(out["token"], allow_temporary=True)
    for weak in ("short1!A", "alllowercase-123", "NoDigitsHere!!", "NoSymbols12345", "Superadmin-123!"):
        with pytest.raises(AdminError):
            admin.change_password(ctx, DEFAULT_PASSWORD, weak)
    with pytest.raises(AdminError) as e:
        admin.change_password(ctx, "not-the-password", NEW_PASSWORD)
    assert e.value.status == 403
    admin.change_password(ctx, DEFAULT_PASSWORD, NEW_PASSWORD)
    assert admin.authenticate(out["token"])["username"] == "superadmin"
    with pytest.raises(AdminError):
        admin.login("superadmin", DEFAULT_PASSWORD)  # the temporary password no longer works
    events = [e["event"] for e in _events(bank)]
    assert events[:2] == ["admin.account_created", "admin.login"]
    assert "admin.password_change_failed" in events and "admin.password_changed" in events


def test_lockout_after_five_wrong_passwords(admin, bank):
    admin.bootstrap()
    for _ in range(4):
        with pytest.raises(AdminError) as e:
            admin.login("superadmin", "wrong")
        assert e.value.status == 401
    with pytest.raises(AdminError) as e:
        admin.login("superadmin", "wrong")
    assert e.value.status == 423
    with pytest.raises(AdminError) as e:
        admin.login("superadmin", DEFAULT_PASSWORD)  # even the right password, while locked
    assert e.value.status == 423
    bank.advance(minutes=16)
    assert admin.login("superadmin", DEFAULT_PASSWORD)["token"]
    fails = [e for e in _events(bank) if e["event"] == "admin.login_failed"]
    assert len(fails) == 6 and fails[4]["locked_until"] and fails[5]["why"] == "account locked"
    with pytest.raises(AdminError):
        admin.login("nobody", "x")  # unknown usernames get the same answer, and are recorded too
    assert _events(bank)[-1] == {**_events(bank)[-1], "event": "admin.login_failed", "why": "unknown username"}


def test_idle_and_absolute_timeouts_and_sign_out(admin, bank):
    ctx = _ready(admin)
    token = admin.login("superadmin", NEW_PASSWORD)["token"]
    bank.advance(minutes=14)
    admin.authenticate(token)  # activity keeps it alive
    bank.advance(minutes=16)
    with pytest.raises(AdminError) as e:
        admin.authenticate(token)
    assert e.value.status == 401 and "without activity" in str(e.value)
    token = admin.login("superadmin", NEW_PASSWORD)["token"]
    for _ in range(33):  # active all day: still ends after 8 hours
        bank.advance(minutes=14, seconds=59)
        try:
            admin.authenticate(token)
        except AdminError as e:
            assert "8-hour" in str(e)
            break
    else:
        pytest.fail("the session never reached its absolute limit")
    token = admin.login("superadmin", NEW_PASSWORD)["token"]
    admin.logout(admin.authenticate(token))
    with pytest.raises(AdminError):
        admin.authenticate(token)
    assert ctx["username"] == "superadmin"
    reasons = [e.get("why") for e in _events(bank) if e["event"] == "admin.session_ended"]
    assert reasons == ["idle", "expired"]


# ---------------------------------------------------------------- 2. step-up
def test_critical_actions_need_a_fresh_authenticator_code(admin, bank):
    first = admin.login("superadmin", DEFAULT_PASSWORD)
    ctx = admin.authenticate(first["token"], allow_temporary=True)
    admin.change_password(ctx, DEFAULT_PASSWORD, NEW_PASSWORD)
    ctx = admin.authenticate(first["token"])
    with pytest.raises(AdminError) as e:
        admin.set_agent_mode(ctx, "suspended", "incident drill", code="123456")
    assert e.value.status == 428  # no authenticator yet
    admin.mfa_enrol(ctx)
    with pytest.raises(AdminError):
        admin.mfa_confirm(ctx, "000000")
    admin.mfa_confirm(ctx, admin.mfa_dev_code(ctx)["code"])
    bank.advance(seconds=31)
    ctx = admin.authenticate(first["token"])
    with pytest.raises(StepUpFailed):
        admin.set_agent_mode(ctx, "suspended", "incident drill", code="000000")
    code = admin.mfa_dev_code(ctx)["code"]
    assert admin.set_agent_mode(ctx, "suspended", "incident drill", code=code)["agent_mode"] == "suspended"
    with pytest.raises(StepUpFailed):  # the same code cannot be used twice
        admin.set_agent_mode(ctx, "normal", "drill over", code=code)
    with pytest.raises(AdminError):
        admin.set_agent_mode(ctx, "normal", "", code=_code(admin, ctx))  # a reason is required
    assert bank.sql("SELECT agent_mode FROM guardian.system_settings")[0]["agent_mode"] == "suspended"


# ---------------------------------------------------------------- 3. control reaches the gateway
def test_agent_switch_suspended_and_confirm_all(admin, bank):
    ctx = _ready(admin)
    bank.start()
    bank.say("Send 5,000 to Ammi")
    admin.set_agent_mode(ctx, "confirm_all", "review the assistant", code=_code(admin, ctx))
    out = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    assert out["status"] == "PENDING_APPROVAL" and out["level"] == "L4" and "K2" in out["rules"]
    admin.set_agent_mode(ctx, "suspended", "incident: suspected injection", code=_code(admin, ctx))
    out = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000, "idempotency_key": "x2"})
    assert out["level"] == "L6" and "K1" in out["rules"]
    assert bank.call("get_balance")["level"] == "L6"
    admin.set_agent_mode(ctx, "normal", "incident closed", code=_code(admin, ctx))
    bank.say("Send 4,000 to Ammi")
    assert bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 4000})["status"] == "SETTLED"


def test_revoked_assistant_is_refused(admin, bank):
    ctx = _ready(admin)
    s = bank.start()
    bank.say("Send 5,000 to Ammi")
    out = admin.revoke_agent(ctx, s["agent_id"], "key may have leaked")
    assert out["sessions_frozen"] == 1
    refused = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    assert refused["status"] == "REFUSED" and refused["rules"] == ["G1"]
    assert "revoked" in refused["detail"]
    with pytest.raises(AdminError):
        admin.revoke_agent(ctx, s["agent_id"], "again")


def test_freezing_a_customer_stops_the_assistant_and_unfreezing_needs_step_up(admin, bank):
    ctx = _ready(admin)
    bank.start()
    bank.say("Send 5,000 to Ammi")
    assert admin.set_customer_status(ctx, AYESHA, "frozen", "fraud report from customer")["sessions_frozen"] == 1
    out = bank.call("transfer", {"beneficiary_id": BEN["ammi"], "amount": 5000})
    assert out["status"] != "SETTLED" and _balance(bank) == Decimal("250000.00")
    with pytest.raises(StepUpFailed):
        admin.set_customer_status(ctx, AYESHA, "active", "customer verified at branch", code="000000")
    admin.set_customer_status(ctx, AYESHA, "active", "customer verified at branch", code=_code(admin, ctx))
    assert bank.sql("SELECT status FROM guardian.users WHERE user_id = %s", (AYESHA,))[0]["status"] == "active"


def test_raising_limits_needs_step_up_lowering_does_not(admin, bank):
    ctx = _ready(admin)
    old = bank.sql("SELECT * FROM guardian.current_policies WHERE user_id = %s", (AYESHA,))[0]
    low = admin.set_policy(ctx, AYESHA, {"per_txn_cap": "1000.00"}, "customer asked for a lower cap")
    assert low["step_up"] is False and low["version"] == old["version"] + 1
    with pytest.raises(StepUpFailed):
        admin.set_policy(ctx, AYESHA, {"per_txn_cap": "50000.00"}, "raise back", code="000000")
    with pytest.raises(AdminError):
        admin.set_policy(
            ctx, AYESHA, {"per_txn_cap": str(Decimal(old["daily_cap"]) + 1)}, "cap above daily", code=_code(admin, ctx)
        )
    hi = admin.set_policy(
        ctx, AYESHA, {"per_txn_cap": old["per_txn_cap"]}, "restore previous cap", code=_code(admin, ctx)
    )
    assert hi["step_up"] is True
    after = _events(bank)[-1]
    assert after["event"] == "admin.policy_changed" and after["before"]["per_txn_cap"] == "1000.00"


def test_admin_can_cancel_a_held_payment_and_nothing_is_sent(admin, bank):
    ctx = _ready(admin)
    bank.start()
    bank.say("Send 20,000 to Hamza")
    held = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 20000})
    assert held["status"] == "HELD"
    assert [p["txn_id"] for p in admin.payments("open")] == [held["txn_id"]]
    admin.cancel_payment(ctx, held["txn_id"], "customer called: not their request")
    bank.advance(minutes=31)
    assert bank.gw.tick()["released"] == [] and _balance(bank) == Decimal("250000.00")
    with pytest.raises(AdminError):
        admin.cancel_payment(ctx, held["txn_id"], "again")


# ---------------------------------------------------------------- 4. no money movement, at the database
def test_admin_role_cannot_move_money_or_rewrite_history(admin, bank):
    ctx = _ready(admin)
    bank.start()
    bank.say("Send 20,000 to Hamza")
    held = bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 20000})
    attempts = [
        "UPDATE guardian.accounts SET balance = balance + 1000000",
        "INSERT INTO guardian.transactions (user_id, account_id, beneficiary_id, amount, state, initiated_by, "
        "idempotency_key) SELECT user_id, account_id, %s, 1, 'SETTLED', 'user', 'x' FROM guardian.accounts LIMIT 1",
        "UPDATE guardian.transactions SET state = 'SETTLED', settled_at = now() WHERE state = 'HELD'",
        "UPDATE guardian.transactions SET state = 'SETTLED' WHERE state = 'HELD'",
        "UPDATE guardian.approvals SET signature = decode(repeat('00', 64), 'hex')",
        "UPDATE guardian.audit_log SET receipt_text = '{}'",
        "DELETE FROM guardian.audit_log",
        "SELECT * FROM guardian.user_stepup",
        "UPDATE guardian.beneficiaries SET trusted = true",
    ]
    for sql in attempts:
        with connect(admin.dsn) as c, pytest.raises(DriverError):
            c.run(sql, (BEN["hamza"],) if "%s" in sql else ())
    assert _balance(bank) == Decimal("250000.00")
    assert (
        bank.sql("SELECT state FROM guardian.transactions WHERE txn_id = %s", (held["txn_id"],))[0]["state"] == "HELD"
    )
    # and the customer-facing roles cannot read the administrator's secrets
    for role in ("guardian_app", "guardian_gateway", "guardian_bankapp", "guardian_auditor"):
        with connect(bank.pg.dsn_for(bank.name, role, role + "_dev")) as c, pytest.raises(DriverError):
            c.run("SELECT password_hash FROM guardian.admins")
    assert ctx["username"] == "superadmin"


# ---------------------------------------------------------------- 5. accounting
def test_every_action_is_in_the_audit_chain(admin, bank):
    ctx = _ready(admin)
    bank.start()
    admin.set_payee_frozen(ctx, BEN["bilal"], True, "payee reported as mule account")
    with pytest.raises(StepUpFailed):
        admin.set_payee_frozen(ctx, BEN["bilal"], False, "cleared", code="111111")
    events = _events(bank)
    names = [e["event"] for e in events]
    for expected in (
        "admin.account_created",
        "admin.login",
        "admin.password_changed",
        "admin.mfa_enrol_started",
        "admin.mfa_enabled",
        "admin.payee_frozen",
    ):
        assert expected in names
    frozen = next(e for e in events if e["event"] == "admin.payee_frozen")
    assert frozen["actor"]["username"] == "superadmin" and frozen["reason"] == "payee reported as mule account"
    assert frozen["before"] is False and frozen["after"] is True
    assert bank.sql("SELECT guardian.verify_audit_chain() AS b")[0]["b"] is None
    assert admin.audit(only_admin=True)["chain_intact"] is True


# ---------------------------------------------------------------- the HTTP routes
def test_http_routes_need_a_session(admin, bank):
    uvicorn = pytest.importorskip("uvicorn")
    from guardian.api.admin_app import build

    app = build(admin)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.02)
    base = f"http://127.0.0.1:{port}"

    def http(method, path, body=None, token=None):
        req = urllib.request.Request(
            base + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    try:
        assert http("GET", "/overview")[0] == 401
        assert http("POST", "/login", {"username": "superadmin", "password": "nope"})[0] == 401
        status, out = http("POST", "/login", {"username": "superadmin", "password": DEFAULT_PASSWORD})
        assert status == 200 and out["must_change_password"]
        tok = out["token"]
        assert http("GET", "/overview", token=tok)[0] == 403
        assert http("POST", "/password", {"current": DEFAULT_PASSWORD, "new": NEW_PASSWORD}, token=tok)[0] == 200
        status, ov = http("GET", "/overview", token=tok)
        assert status == 200 and ov["chain_intact"] and ov["agent_mode"]["agent_mode"] == "normal"
        status, err = http("POST", "/agent-mode", {"mode": "suspended", "reason": "drill"}, token=tok)
        assert status == 428 and err["step_up"]
        assert http("POST", "/logout", {}, token=tok)[0] == 200
        assert http("GET", "/overview", token=tok)[0] == 401
    finally:
        srv.should_exit = True
        t.join(5)
    assert timedelta(minutes=1)


def test_every_read_page_works(admin, bank):
    ctx = _ready(admin)
    s = bank.start()
    bank.say("Send 20,000 to Hamza")
    bank.call("transfer", {"beneficiary_id": BEN["hamza"], "amount": 20000})
    assert admin.overview()["held"] == 1
    assert any(c["user_id"] == AYESHA for c in admin.customers("ayesha"))
    detail = admin.customer(AYESHA)
    assert detail["accounts"] and detail["policy"] and detail["payees"] and detail["payments"] and detail["sessions"]
    for state in ("open", "stopped", "settled"):
        admin.payments(state)
    agents = admin.agents()
    assert any(a["agent_id"] == s["agent_id"] and a["live"] for a in agents)
    assert admin.audit()["records"] and admin.audit(only_admin=True)["records"]
    me = admin.me(ctx)
    assert me["totp_enabled"] and any(x["current"] for x in me["sessions"])
    with pytest.raises(AdminError):
        admin.customer("00000000-0000-0000-0000-000000000000")


def test_background_refreshes_do_not_keep_a_session_alive(admin, bank):
    _ready(admin)
    token = admin.login("superadmin", NEW_PASSWORD)["token"]
    for _ in range(2):
        bank.advance(minutes=6)
        admin.authenticate(token, touch=False)  # the console refreshing itself
    bank.advance(minutes=4)  # 16 minutes since the last real activity
    with pytest.raises(AdminError):
        admin.authenticate(token, touch=False)


def test_audit_export_is_csv_with_hashes_and_is_itself_recorded(admin, bank):
    import csv
    import io

    ctx = _ready(admin)
    bank.start()
    admin.set_payee_frozen(ctx, BEN["bilal"], True, "payee reported as mule account")
    text = admin.audit_export(ctx)
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][:3] == ["position", "created_at", "event"]
    body = [r for r in rows[1:] if r and r[0].isdigit()]
    assert [int(r[0]) for r in body] == sorted(int(r[0]) for r in body)  # oldest first
    assert any(r[2] == "admin.payee_frozen" and r[3] == "superadmin" for r in body)
    assert all(len(r[-1]) == 64 for r in body)  # SHA-256 hex of each record
    assert rows[-1][:2] == ["chain_intact", "True"]
    only = list(csv.reader(io.StringIO(admin.audit_export(ctx, only_admin=True))))
    assert all(r[2].startswith("admin.") for r in only[1:] if r and r[0].isdigit())
    assert "admin.audit_exported" in [e["event"] for e in _events(bank)]

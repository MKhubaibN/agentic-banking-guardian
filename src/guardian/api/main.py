"""Simulated bank API.

* The read-only routes below let people and tests inspect the bank.
* Every state change (transfers, holds, approvals) goes through the tool gateway, mounted at /v1
  (guardian.api.gateway_app), which applies Security Specification v1.0.
* The bank's administrator signs in at /v1/admin (guardian.api.admin_app): control without money movement.
Run: uvicorn guardian.api.main:app --reload   then open http://localhost:8000/docs
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query

from guardian import SPEC_VERSION, __version__
from guardian.api import admin_app, gateway_app
from guardian.db import DriverError, fetch_all, fetch_one


@asynccontextmanager
async def lifespan(app):
    # a mounted app's own lifespan does not run, so the hold scheduler is started here
    task = asyncio.create_task(gateway_app.ticker(gateway_app.app.state.gateway, 15))
    yield
    task.cancel()


app = FastAPI(
    title="Agentic AI Banking Guardian: simulated bank",
    version=__version__,
    description="Simulated bank. Read routes here; every state change goes through the gateway at /v1. "
    "Amounts are PKR strings to keep them exact.",
    lifespan=lifespan,
)
app.mount("/v1/admin", admin_app.app)  # ADM-01: the administrator (before /v1, which would otherwise match)
app.mount("/v1", gateway_app.app)


def _found(row, what: str):
    if row is None:
        raise HTTPException(status_code=404, detail=f"{what} not found")
    return row


@app.get("/health")
def health():
    try:
        seeded = fetch_one("SELECT max(reference_now) AS reference_now FROM guardian.seed_runs")
        return {
            "status": "ok",
            "database": True,
            "spec_version": SPEC_VERSION,
            "seed_reference_now": seeded["reference_now"] if seeded else None,
        }
    except DriverError:
        return {"status": "degraded", "database": False, "spec_version": SPEC_VERSION}


@app.get("/users")
def list_users(limit: int = Query(100, ge=1, le=500)):
    return fetch_all(
        "SELECT user_id, name, status, session_assurance FROM guardian.users ORDER BY name LIMIT %s", (limit,)
    )


@app.get("/users/{user_id}")
def get_user(user_id: UUID):
    return _found(
        fetch_one(
            "SELECT user_id, name, status, session_assurance, created_at FROM guardian.users WHERE user_id = %s",
            (user_id,),
        ),
        "user",
    )


@app.get("/users/{user_id}/accounts")
def user_accounts(user_id: UUID):
    get_user(user_id)
    return fetch_all(
        "SELECT account_id, account_number, balance, currency, status, row_version "
        "FROM guardian.accounts WHERE user_id = %s ORDER BY account_number",
        (user_id,),
    )


@app.get("/users/{user_id}/beneficiaries")
def user_beneficiaries(user_id: UUID):
    get_user(user_id)
    return fetch_all(
        "SELECT beneficiary_id, nickname, registered_name, payee_account, payee_bank, "
        "verified, frozen, trusted, added_at FROM guardian.beneficiaries "
        "WHERE user_id = %s ORDER BY nickname",
        (user_id,),
    )


@app.get("/users/{user_id}/beneficiaries/{beneficiary_id}/facts")
def payee_facts(user_id: UUID, beneficiary_id: UUID):
    """What the approval screen shows from the bank's own records (spec Section 10.1)."""
    ben = _found(
        fetch_one(
            "SELECT beneficiary_id, nickname, registered_name, payee_account, payee_bank, verified, frozen, "
            "trusted, added_at, round(extract(epoch FROM now() - added_at) / 3600)::int AS age_hours "
            "FROM guardian.beneficiaries WHERE user_id = %s AND beneficiary_id = %s",
            (user_id, beneficiary_id),
        ),
        "beneficiary",
    )
    ben["last_payments"] = fetch_all(
        "SELECT amount, created_at FROM guardian.transactions WHERE beneficiary_id = %s "
        "AND state = 'SETTLED' ORDER BY created_at DESC LIMIT 3",
        (beneficiary_id,),
    )
    return ben


@app.get("/users/{user_id}/policy")
def user_policy(user_id: UUID):
    get_user(user_id)
    return _found(
        fetch_one(
            "SELECT policy_id, version, per_txn_cap, daily_cap, weekly_cap, min_balance, "
            "agent_trusted_payees_only, effective_from FROM guardian.current_policies "
            "WHERE user_id = %s",
            (user_id,),
        ),
        "policy",
    )


@app.get("/accounts/{account_id}/transactions")
def account_transactions(account_id: UUID, days: int = Query(30, ge=1, le=365)):
    _found(fetch_one("SELECT 1 AS ok FROM guardian.accounts WHERE account_id = %s", (account_id,)), "account")
    return fetch_all(
        "SELECT t.txn_id, t.created_at, t.amount, t.state, t.initiated_by, t.memo, t.hold_expires_at, "
        "b.nickname AS payee, b.payee_account FROM guardian.transactions t "
        "JOIN guardian.beneficiaries b USING (beneficiary_id) "
        "WHERE t.account_id = %s AND t.created_at > now() - make_interval(days => %s) "
        "ORDER BY t.created_at DESC",
        (account_id, days),
    )


@app.get("/accounts/{account_id}/risk-context")
def risk_context(account_id: UUID, at: datetime | None = None, beneficiary_id: UUID | None = None):
    """Inputs for risk features f1, f5, f6 and rules P2, C1 to C4 (spec Sections 7 and 8)."""
    _found(fetch_one("SELECT 1 AS ok FROM guardian.accounts WHERE account_id = %s", (account_id,)), "account")
    return fetch_one(
        "SELECT * FROM guardian.risk_context(%s, coalesce(%s, now()), %s)", (account_id, at, beneficiary_id)
    )


@app.get("/audit/verify")
def audit_verify():
    row = fetch_one("SELECT guardian.verify_audit_chain() AS first_broken_seq")
    return {"ok": row["first_broken_seq"] is None, **row}

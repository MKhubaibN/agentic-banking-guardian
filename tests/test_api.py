"""API tests against a seeded database. Skipped unless FastAPI, httpx, psycopg and
DATABASE_URL are available (they are in Docker and in CI)."""

import os

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
psycopg = pytest.importorskip("psycopg")
if not os.environ.get("DATABASE_URL"):
    pytest.skip("DATABASE_URL not set", allow_module_level=True)

from fastapi.testclient import TestClient  # noqa: E402

from guardian.api.main import app  # noqa: E402

client = TestClient(app)


@pytest.fixture(scope="module")
def ayesha():
    users = client.get("/users", params={"limit": 500}).json()
    return next(u for u in users if u["name"] == "Ayesha Siddiqui")


def test_health():
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["database"] is True
    assert body["spec_version"] == "1.0" and body["seed_reference_now"]


def test_fixture_customer(ayesha):
    uid = ayesha["user_id"]
    bens = client.get(f"/users/{uid}/beneficiaries").json()
    assert {b["nickname"] for b in bens} == {"Ammi", "K-Electric", "Hamza", "Bilal"}
    policy = client.get(f"/users/{uid}/policy").json()
    assert (policy["per_txn_cap"], policy["daily_cap"], policy["weekly_cap"]) == ("100000.00", "150000.00", "400000.00")


def test_risk_context_matches_spec_fixture(ayesha):
    ref = client.get("/health").json()["seed_reference_now"]
    acct = client.get(f"/users/{ayesha['user_id']}/accounts").json()[0]
    ctx = client.get(f"/accounts/{acct['account_id']}/risk-context", params={"at": ref}).json()
    assert ctx["median_30d"] == "8000" or float(ctx["median_30d"]) == 8000
    assert float(ctx["total_24h"]) == 10000 and ctx["count_24h"] == 1
    assert float(ctx["total_7d"]) == 30000


def test_not_found_and_validation():
    assert client.get("/users/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/users/not-a-uuid").status_code == 422


def test_audit_chain_verifies():
    assert client.get("/audit/verify").json()["ok"] is True


def test_payee_facts(ayesha):
    uid = ayesha["user_id"]
    ammi = next(b for b in client.get(f"/users/{uid}/beneficiaries").json() if b["nickname"] == "Ammi")
    facts = client.get(f"/users/{uid}/beneficiaries/{ammi['beneficiary_id']}/facts").json()
    assert facts["registered_name"] == "Fatima Bibi" and facts["verified"] is True
    assert len(facts["last_payments"]) == 3
    other = "00000000-0000-0000-0000-000000000000"
    assert client.get(f"/users/{uid}/beneficiaries/{other}/facts").status_code == 404

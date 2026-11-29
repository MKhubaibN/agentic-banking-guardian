"""Seed generator tests. Pure Python: no database needed."""

import json
import statistics
from datetime import datetime, timedelta
from pathlib import Path

from guardian import seed

NOW = datetime.fromisoformat("2026-11-28T12:00:00+05:00")
VECTORS = json.loads((Path(__file__).parents[1] / "spec" / "test_vectors.json").read_text())


def fixture_rows(d):
    u = next(x for x in d.users if x["name"] == "Ayesha Siddiqui")
    bens = [b for b in d.beneficiaries if b["user_id"] == u["user_id"]]
    txns = [t for t in d.transactions if t["user_id"] == u["user_id"]]
    return u, bens, txns


def test_deterministic():
    assert seed.to_sql(seed.generate(10, 7, NOW)) == seed.to_sql(seed.generate(10, 7, NOW))
    assert seed.to_sql(seed.generate(10, 7, NOW)) != seed.to_sql(seed.generate(10, 8, NOW))


def test_fixture_matches_spec_section_12():
    _, bens, txns = fixture_rows(seed.generate(5, 2026, NOW))
    spec = {b["nickname"]: b for b in VECTORS["fixture"]["beneficiaries"]}
    assert {b["nickname"] for b in bens} == set(spec)
    for b in bens:
        s = spec[b["nickname"]]
        assert b["payee_account"] == s["account"]
        assert b["registered_name"] == s["registered_name"]
        assert NOW - b["added_at"] == timedelta(hours=s["age_hours"])
        assert b["trusted"] == s["trusted"] and b["verified"] == s["verified"]
    last30 = [t["amount"] for t in txns if t["created_at"] > NOW - timedelta(days=30)]
    assert statistics.median(last30) == 8000
    assert sum(t["amount"] for t in txns if t["created_at"] > NOW - timedelta(hours=24)) == 10000
    assert sum(t["amount"] for t in txns if t["created_at"] > NOW - timedelta(days=7)) == 30000


def test_synthetic_history_is_valid():
    d = seed.generate(40, 2026, NOW)
    ben = {b["beneficiary_id"]: b for b in d.beneficiaries}
    for t in d.transactions:
        assert t["created_at"] > ben[t["beneficiary_id"]]["added_at"]
        assert ben[t["beneficiary_id"]]["user_id"] == t["user_id"]
        assert 0 < t["amount"] <= seed.DEFAULT_CAPS[0]
    days = {}
    for t in d.transactions:
        k = (t["user_id"], t["created_at"].date())
        days[k] = days.get(k, 0) + t["amount"]
    assert max(days.values()) <= seed.DEFAULT_CAPS[1]


def test_nicknames_unique_per_user_and_accounts_normalised():
    d = seed.generate(40, 2026, NOW)
    seen = set()
    for b in d.beneficiaries:
        key = (b["user_id"], b["nickname"].lower())
        assert key not in seen
        seen.add(key)
        assert b["payee_account"].isdigit() and len(b["payee_account"]) == 14
    accts = [b["payee_account"] for b in d.beneficiaries]
    assert len(accts) == len(set(accts))


def test_variety_for_benchmark_scenarios():
    d = seed.generate(40, 2026, NOW)
    ages = [(NOW - b["added_at"]).total_seconds() / 3600 for b in d.beneficiaries]
    assert any(a < 24 for a in ages) and any(24 <= a < 168 for a in ages) and any(a > 720 for a in ages)
    assert any(not b["verified"] for b in d.beneficiaries)
    assert len({u["session_assurance"] for u in d.users}) == 3


def test_sql_is_guarded_against_double_seeding():
    sql = seed.to_sql(seed.generate(2, 1, NOW))
    assert sql.startswith("BEGIN;") and "already seeded" in sql and sql.rstrip().endswith("COMMIT;")
    assert "''" in seed._lit("O'Brien")

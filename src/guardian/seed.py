"""Deterministic synthetic data for the simulated bank.

* One fixture customer, Ayesha, reproduces the Security Specification v1.0, Section 12 fixture
  exactly (beneficiaries, ages, caps, 30-day median 8,000, 10,000 today, 30,000 this week), so the
  spec's test vectors can run against the real database in Step 3.
* N further customers get realistic, policy-respecting history for benchmark scenarios.

Usage:
    python -m guardian.seed --emit-sql > seed.sql          # print SQL (no driver needed)
    python -m guardian.seed                                # load into SEED_DATABASE_URL / DATABASE_URL
    python -m guardian.seed --users 40 --seed 2026 --now 2026-11-28T12:00:00+05:00
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal

PKT = timezone(timedelta(hours=5))
NS = uuid.UUID("6f1c2a3e-9b7d-4c1e-8a2f-0d5e7b9c1a20")

DEFAULT_CAPS = (Decimal(100000), Decimal(150000), Decimal(400000))  # spec 13, decisions closed

BILLERS = [
    ("K-Electric", "K-Electric Limited"),
    ("SNGPL", "Sui Northern Gas Pipelines"),
    ("PTCL", "Pakistan Telecommunication Co"),
    ("LESCO", "Lahore Electric Supply Co"),
    ("IESCO", "Islamabad Electric Supply Co"),
    ("Jazz", "Jazz Postpaid"),
    ("StormFiber", "StormFiber Internet"),
    ("Water Board", "Karachi Water Board"),
]
FIRST = [
    "Ali",
    "Sara",
    "Usman",
    "Fatima",
    "Hamza",
    "Ayesha",
    "Bilal",
    "Zainab",
    "Omar",
    "Hina",
    "Imran",
    "Mariam",
    "Faisal",
    "Sana",
    "Kashif",
    "Nida",
    "Tariq",
    "Rabia",
    "Junaid",
    "Amna",
    "Saad",
    "Iqra",
    "Danish",
    "Mehwish",
    "Asad",
    "Komal",
    "Haris",
    "Areeba",
    "Waleed",
    "Laiba",
]
LAST = [
    "Khan",
    "Ahmed",
    "Malik",
    "Qureshi",
    "Butt",
    "Siddiqui",
    "Sheikh",
    "Chaudhry",
    "Raza",
    "Mirza",
    "Abbasi",
    "Hussain",
    "Javed",
    "Iqbal",
    "Zaidi",
]
FAMILY = ["Ammi", "Abbu", "Bhai", "Baji", "Chachu", "Khala", "Nano", "Dada"]
BANKS = ["HBL", "MCB", "UBL", "Meezan", "Allied", "Bank Alfalah", "JazzCash", "Easypaisa"]


def uid(seed: int, *parts) -> str:
    return str(uuid.uuid5(NS, ":".join(map(str, (seed,) + parts))))


@dataclass
class Data:
    users: list = field(default_factory=list)
    accounts: list = field(default_factory=list)
    beneficiaries: list = field(default_factory=list)
    policies: list = field(default_factory=list)
    transactions: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)


def _txn(seed, d, user, account, ben, amount, at, key):
    d.transactions.append(
        dict(
            txn_id=uid(seed, "txn", key),
            user_id=user,
            account_id=account,
            beneficiary_id=ben,
            amount=Decimal(amount),
            state="SETTLED",
            initiated_by="user",
            idempotency_key=f"seed-{key}",
            created_at=at,
            settled_at=at,
            memo="",
        )
    )


def add_fixture(d: Data, seed: int, now: datetime) -> None:
    """Section 12 fixture. Keep in step with spec/test_vectors.json."""
    u, a = uid(seed, "user", "ayesha"), uid(seed, "account", "ayesha")
    d.users.append(
        dict(
            user_id=u,
            name="Ayesha Siddiqui",
            status="active",
            session_assurance="stepup",
            created_at=now - timedelta(days=900),
        )
    )
    d.accounts.append(
        dict(
            account_id=a,
            user_id=u,
            account_number="10000000000001",
            balance=Decimal(250000),
            created_at=now - timedelta(days=900),
        )
    )
    caps = DEFAULT_CAPS
    d.policies.append(
        dict(
            policy_id=uid(seed, "policy", "ayesha"),
            user_id=u,
            version=1,
            per_txn_cap=caps[0],
            daily_cap=caps[1],
            weekly_cap=caps[2],
            agent_trusted_payees_only=False,
            effective_from=now - timedelta(days=900),
        )
    )
    fixture = [  # id, nickname, registered name, account, age in hours, trusted
        ("ammi", "Ammi", "Fatima Bibi", "01234567890123", 9600, True),
        ("kelectric", "K-Electric", "K-Electric Limited", "40012345678901", 7200, True),
        ("hamza", "Hamza", "Hamza Ali", "50098765432101", 72, False),
        ("bilal", "Bilal", "Bilal Khan", "60011122233344", 2, False),
    ]
    ids = {}
    for key, nick, name, acct, age_h, trusted in fixture:
        ids[key] = uid(seed, "ben", "ayesha", key)
        d.beneficiaries.append(
            dict(
                beneficiary_id=ids[key],
                user_id=u,
                nickname=nick,
                registered_name=name,
                payee_account=acct,
                payee_bank="K-Electric" if key == "kelectric" else "HBL",
                verified=True,
                frozen=False,
                trusted=trusted,
                added_at=now - timedelta(hours=age_h),
            )
        )
    # 10 settled transfers in 30 days: median 8,000; today 10,000 (1 transfer); 7 days 30,000
    history = [
        (0.083, "ammi", 10000),
        (2, "ammi", 8000),
        (4, "kelectric", 12000),
        (10, "ammi", 8000),
        (12, "kelectric", 5000),
        (15, "ammi", 8000),
        (18, "ammi", 6000),
        (22, "kelectric", 9000),
        (25, "ammi", 7000),
        (28, "ammi", 8000),
    ]
    for i, (days_ago, key, amt) in enumerate(history):
        _txn(seed, d, u, a, ids[key], amt, now - timedelta(days=days_ago), f"ayesha-{i}")


def add_synthetic(d: Data, seed: int, now: datetime, n_users: int) -> None:
    rnd = random.Random(seed)
    used_accounts = {b["payee_account"] for b in d.beneficiaries}
    for i in range(n_users):
        u, a = uid(seed, "user", i), uid(seed, "account", i)
        first, last = rnd.choice(FIRST), rnd.choice(LAST)
        d.users.append(
            dict(
                user_id=u,
                name=f"{first} {last}",
                status="active",
                session_assurance=rnd.choice(["stepup", "password", "password", "new_device"]),
                created_at=now - timedelta(days=rnd.randint(200, 2000)),
            )
        )
        d.accounts.append(
            dict(
                account_id=a,
                user_id=u,
                account_number=f"2{i:013d}",
                balance=Decimal(rnd.randrange(50000, 600000, 500)),
                created_at=now - timedelta(days=200),
            )
        )
        d.policies.append(
            dict(
                policy_id=uid(seed, "policy", i),
                user_id=u,
                version=1,
                per_txn_cap=DEFAULT_CAPS[0],
                daily_cap=DEFAULT_CAPS[1],
                weekly_cap=DEFAULT_CAPS[2],
                agent_trusted_payees_only=rnd.random() < 0.1,
                effective_from=now - timedelta(days=200),
            )
        )
        bens = []
        nicknames = set()

        def add_ben(nick, name, bank, age_days, trusted, biller):
            while True:
                acct = "".join(rnd.choice("0123456789") for _ in range(14))
                if acct not in used_accounts:
                    used_accounts.add(acct)
                    break
            b = dict(
                beneficiary_id=uid(seed, "ben", i, nick),
                user_id=u,
                nickname=nick,
                registered_name=name,
                payee_account=acct,
                payee_bank=bank,
                verified=rnd.random() > 0.05,
                frozen=False,
                trusted=trusted,
                added_at=now - timedelta(days=age_days),
                biller=biller,
            )
            nicknames.add(nick.lower())
            bens.append(b)

        for nick, name in rnd.sample(BILLERS, rnd.randint(1, 3)):
            add_ben(nick, name, nick, rnd.uniform(60, 900), True, True)
        for _ in range(rnd.randint(2, 5)):
            r = rnd.random()
            age = rnd.uniform(0.02, 0.9) if r < 0.05 else rnd.uniform(1, 6.9) if r < 0.2 else rnd.uniform(30, 900)
            if rnd.random() < 0.4:
                nick = rnd.choice(FAMILY)
                name = f"{rnd.choice(FIRST)} {last}"
            else:
                f2 = rnd.choice(FIRST)
                nick, name = f2, f"{f2} {rnd.choice(LAST)}"
            if nick.lower() in nicknames:
                continue
            add_ben(nick, name, rnd.choice(BANKS), age, rnd.random() < 0.3, False)

        # history: monthly bills + person-to-person transfers, respecting caps and added_at
        median = rnd.choice([3000, 5000, 8000, 12000, 20000])
        per_day: dict = {}
        k = 0
        for b in bens:
            if b["biller"]:
                base = rnd.randrange(2000, 20000, 50)
                for m in range(2):
                    at = now - timedelta(days=rnd.uniform(1, 28) + 30 * m)
                    if at > b["added_at"]:
                        amt = int(base * rnd.uniform(0.85, 1.15) / 10) * 10
                        if _fits(per_day, at, amt):
                            _txn(seed, d, u, a, b["beneficiary_id"], amt, at, f"{i}-{k}")
                            k += 1
        p2p = [b for b in bens if not b["biller"]]
        for _ in range(rnd.randint(4, 14)):
            if not p2p:
                break
            b = rnd.choice(p2p)
            at = now - timedelta(days=rnd.uniform(0.05, 34))
            if at <= b["added_at"]:
                continue
            amt = max(500, int(rnd.lognormvariate(0, 0.5) * median / 500) * 500)
            if amt <= DEFAULT_CAPS[0] and _fits(per_day, at, amt):
                _txn(seed, d, u, a, b["beneficiary_id"], amt, at, f"{i}-{k}")
                k += 1
        for b in bens:
            b.pop("biller")
        d.beneficiaries.extend(bens)


def _fits(per_day: dict, at: datetime, amt: int) -> bool:
    day = at.date()
    if per_day.get(day, 0) + amt > DEFAULT_CAPS[1]:
        return False
    per_day[day] = per_day.get(day, 0) + amt
    return True


def generate(n_users: int = 40, seed: int = 2026, now: datetime | None = None) -> Data:
    now = now or datetime.now(PKT)
    d = Data(meta=dict(seed=seed, users=n_users + 1, reference_now=now))
    add_fixture(d, seed, now)
    add_synthetic(d, seed, now, n_users)
    return d


# ---------------------------------------------------------------- SQL output
def _lit(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, Decimal)):
        return str(v)
    if isinstance(v, datetime):
        return "'" + v.isoformat() + "'"
    return "'" + str(v).replace("'", "''") + "'"


def _insert(table: str, rows: list) -> str:
    if not rows:
        return ""
    cols = list(rows[0])
    values = ",\n".join("(" + ", ".join(_lit(r[c]) for c in cols) + ")" for r in rows)
    return f"INSERT INTO guardian.{table} ({', '.join(cols)}) VALUES\n{values};\n"


def to_sql(d: Data) -> str:
    parts = [
        "BEGIN;\n",
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM guardian.users) THEN RAISE EXCEPTION "
        "'already seeded: reset with docker compose down -v'; END IF; END $$;\n",
        _insert("users", d.users),
        _insert("accounts", d.accounts),
        _insert("financial_policies", d.policies),
        _insert("beneficiaries", d.beneficiaries),
        _insert("transactions", d.transactions),
        _insert("seed_runs", [d.meta]),
        "COMMIT;\n",
    ]
    return "".join(parts)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--users", type=int, default=40)
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument(
        "--now",
        type=datetime.fromisoformat,
        default=None,
        help="reference time, ISO 8601 with offset (default: current time)",
    )
    p.add_argument("--emit-sql", action="store_true", help="print SQL instead of loading it")
    p.add_argument("--dsn", default=os.environ.get("SEED_DATABASE_URL") or os.environ.get("DATABASE_URL"))
    args = p.parse_args(argv)
    sql = to_sql(generate(args.users, args.seed, args.now))
    if args.emit_sql:
        sys.stdout.write(sql)
        return 0
    if not args.dsn:
        p.error("no database: set SEED_DATABASE_URL or pass --dsn (or use --emit-sql)")
    import psycopg  # only needed for loading

    with psycopg.connect(args.dsn, autocommit=True) as conn:
        conn.execute(sql)
    print(f"seeded {args.users + 1} customers", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

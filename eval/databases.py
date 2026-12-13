"""Fresh PostgreSQL databases for integration tests and the scenario runner.

Set GUARDIAN_TEST_ADMIN_DSN to a superuser DSN (CI: postgresql://guardian:guardian_dev@localhost:5432/guardian).
A template database is built once (schema, functions, roles, gateway tables, seed at a fixed time);
each test gets its own copy, so tests never see each other's transfers.
"""

from __future__ import annotations

import os
import secrets
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from guardian.db import connect
from guardian.seed import generate, to_sql

ROOT = Path(__file__).resolve().parent.parent
ADMIN = os.environ.get("GUARDIAN_TEST_ADMIN_DSN")
REFERENCE_NOW = datetime.fromisoformat("2026-11-28T12:00:00+05:00")
TEMPLATE = "guardian_tpl_" + secrets.token_hex(3)


def dsn_for(db: str, user: str | None = None, password: str | None = None) -> str:
    u = urlparse(ADMIN)
    netloc = u.netloc.rsplit("@", 1)[-1]
    if user:
        netloc = f"{user}:{password}@{netloc}" if password else f"{user}@{netloc}"
    elif "@" in u.netloc:
        netloc = u.netloc
    return urlunparse(u._replace(netloc=netloc, path="/" + db))


def build_template() -> None:
    with connect(ADMIN) as c:
        c.run(f"CREATE DATABASE {TEMPLATE}")
    with connect(dsn_for(TEMPLATE)) as c:
        for f in sorted((ROOT / "db" / "init").glob("*.sql")):
            c.run(f.read_text())
        c.run(to_sql(generate(40, 2026, REFERENCE_NOW)))
        c.run(
            "GRANT CONNECT ON DATABASE "
            + TEMPLATE
            + " TO guardian_app, guardian_auditor, guardian_gateway, guardian_bankapp, guardian_admin"
        )


def new_database() -> tuple[str, str]:
    name = "guardian_t_" + secrets.token_hex(4)
    with connect(ADMIN) as c:
        c.run(f"CREATE DATABASE {name} TEMPLATE {TEMPLATE}")
    return name, dsn_for(name, "guardian_app", "guardian_app_dev")


def drop(name: str) -> None:
    with connect(ADMIN) as c:
        c.run(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")

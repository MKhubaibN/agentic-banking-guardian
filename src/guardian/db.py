"""Database access. Connects as the least-privilege role guardian_app.

Uses psycopg when it is installed (Docker, CI) and falls back to the bundled pure-Python client
(guardian.pgwire) otherwise. Rows come back as dicts; UUIDs as strings; money as Decimal inside the
gateway, and as strings at the API edge (never floats).
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from decimal import Decimal
from uuid import UUID

try:  # pragma: no cover - depends on the environment
    import psycopg
    from psycopg.rows import dict_row

    DriverError: type[Exception] = psycopg.Error
    DRIVER = "psycopg"
except ImportError:  # pragma: no cover
    psycopg = None
    from guardian import pgwire

    DriverError = pgwire.Error
    DRIVER = "pgwire"

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://guardian_app:guardian_app_dev@localhost:5432/guardian")


def sqlstate(exc: Exception) -> str | None:
    return getattr(exc, "sqlstate", None)


def _norm(v):
    return str(v) if isinstance(v, UUID) else v


class Conn:
    """A thin wrapper so both drivers look the same to the gateway."""

    def __init__(self, raw):
        self.raw = raw

    def all(self, sql: str, params: tuple = ()) -> list[dict]:
        cur = self.raw.execute(sql, params or None)
        try:
            rows = cur.fetchall()
        except Exception:  # statement without a result (psycopg raises ProgrammingError)
            return []
        return [{k: _norm(v) for k, v in r.items()} for r in rows]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self.all(sql, params)
        return rows[0] if rows else None

    def run(self, sql: str, params: tuple = ()) -> None:
        self.raw.execute(sql, params or None)

    @contextmanager
    def transaction(self, serializable: bool = True, retries: int = 5):
        """BEGIN ... COMMIT, rolled back on any exception. Wrap the caller in retrying() for 40001."""
        self.run("BEGIN ISOLATION LEVEL SERIALIZABLE" if serializable else "BEGIN")
        try:
            yield self
        except BaseException:
            self.run("ROLLBACK")
            raise
        else:
            self.run("COMMIT")


def retrying(fn, attempts: int = 8):
    """Run fn() again when the database reports a serialization failure or deadlock."""
    for i in range(attempts):
        try:
            return fn()
        except DriverError as e:
            if sqlstate(e) not in ("40001", "40P01") or i == attempts - 1:
                raise
            time.sleep(0.01 * (2**i))


@contextmanager
def connect(dsn: str | None = None):
    dsn = dsn or os.environ.get("DATABASE_URL", DATABASE_URL)
    if DRIVER == "psycopg":
        with psycopg.connect(dsn, row_factory=dict_row, connect_timeout=5, autocommit=True) as raw:
            yield Conn(raw)
    else:
        with pgwire.connect(dsn) as raw:
            yield Conn(raw)


def _clean(row: dict) -> dict:
    # money stays exact at the API edge: Decimal -> string, never float
    return {k: (str(v) if isinstance(v, Decimal) else v) for k, v in row.items()}


def fetch_all(sql: str, params: tuple = ()) -> list[dict]:
    with connect() as conn:
        return [_clean(r) for r in conn.all(sql, params)]


def fetch_one(sql: str, params: tuple = ()) -> dict | None:
    rows = fetch_all(sql, params)
    return rows[0] if rows else None

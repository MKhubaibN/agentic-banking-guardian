"""Shared fixtures. Integration tests need GUARDIAN_TEST_ADMIN_DSN (a PostgreSQL superuser DSN)."""

from __future__ import annotations

import os

import pytest

from eval.harness import AYESHA, BEN, Bank

ADMIN = os.environ.get("GUARDIAN_TEST_ADMIN_DSN")
needs_db = pytest.mark.skipif(not ADMIN, reason="set GUARDIAN_TEST_ADMIN_DSN to run database integration tests")


@pytest.fixture(scope="session")
def template():
    if not ADMIN:
        pytest.skip("no database")
    from eval import databases as pg

    pg.build_template()
    yield pg
    pg.drop(pg.TEMPLATE)


@pytest.fixture
def bank(template):
    b = Bank(template)
    yield b
    b.close()


__all__ = ["needs_db", "AYESHA", "BEN", "Bank"]

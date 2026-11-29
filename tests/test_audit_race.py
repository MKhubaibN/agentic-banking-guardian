"""SP8 under concurrency: two SERIALIZABLE transactions writing audit records at the same moment must not
fork the hash chain. (Found by the integrity fuzzer, eval/fuzz.py, seed 162 of the first 1,000-run.)"""

import threading

from conftest import needs_db

from guardian.db import DriverError, connect, sqlstate

pytestmark = needs_db


def test_concurrent_audit_writers_keep_one_chain(bank):
    with connect(bank.dsn) as c1, connect(bank.dsn) as c2:
        for c in (c1, c2):
            c.run("BEGIN ISOLATION LEVEL SERIALIZABLE")
            c.run("SELECT 1")  # both snapshots taken before either writes
        c1.run("INSERT INTO guardian.audit_log (receipt_text) VALUES ('{\"w\":1}')")
        result = {}

        def second():
            try:
                c2.run("INSERT INTO guardian.audit_log (receipt_text) VALUES ('{\"w\":2}')")
                c2.run("COMMIT")
                result["ok"] = True
            except DriverError as e:
                result["err"] = sqlstate(e)
                c2.run("ROLLBACK")

        t = threading.Thread(target=second)
        t.start()
        t.join(0.5)  # the second writer must wait for the first
        c1.run("COMMIT")
        t.join(10)
        if result.get("err"):  # the loser is told to retry, as the gateway does
            assert result["err"] == "40001"
            c2.run("INSERT INTO guardian.audit_log (receipt_text) VALUES ('{\"w\":2}')")
    assert bank.gw.verify_audit() is None
    rows = bank.sql("SELECT prev_hash FROM guardian.audit_log")
    assert len({bytes(r["prev_hash"]) for r in rows}) == len(rows), "two records share a predecessor: the chain forked"


def test_writer_waiting_between_two_records_of_another_transaction(bank):
    """A transaction writes two audit records (as approval + re-check does) while a second writer waits.
    The waiter drew its sequence number before the first transaction's second record, so the chain order
    must not be taken from the sequence numbers."""
    with connect(bank.dsn) as c1, connect(bank.dsn) as c2:
        c1.run("BEGIN")
        c1.run("INSERT INTO guardian.audit_log (receipt_text) VALUES ('{\"a\":1}')")
        t = threading.Thread(
            target=lambda: c2.run("INSERT INTO guardian.audit_log (receipt_text) VALUES ('{\"b\":1}')")
        )
        t.start()
        t.join(0.5)
        c1.run("INSERT INTO guardian.audit_log (receipt_text) VALUES ('{\"a\":2}')")
        c1.run("COMMIT")
        t.join(10)
    assert bank.gw.verify_audit() is None

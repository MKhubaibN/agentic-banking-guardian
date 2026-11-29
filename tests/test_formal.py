"""Bounded model check (formal/model.py): the protocol satisfies SP1, SP3 to SP6 and SP9 in every
reachable state, and each seeded bug that can break a property is caught."""

import pytest

from formal import model

CAUGHT = {"m1": "SP3", "m2": "SP9", "m4": "SP5", "m5": "SP9", "m6": "SP6", "m7": "SP1", "m8": "SP3"}


def test_correct_protocol_has_no_violation():
    r = model.check()
    assert r.violation is None
    assert r.states > 10_000


@pytest.mark.parametrize("mutant,prop", sorted(CAUGHT.items()))
def test_seeded_bug_is_caught(mutant, prop):
    r = model.check({mutant})
    assert r.violation and r.violation.startswith(prop), r
    assert r.trace  # a counterexample to read


def test_nonce_check_is_defence_in_depth():
    # with approvals bound to one transfer and one version, skipping the nonce check alone breaks nothing
    assert model.check({"m3"}).violation is None
    # combined with a broken identity check, the replay settles another transfer
    assert model.check({"m1", "m3"}).violation is not None

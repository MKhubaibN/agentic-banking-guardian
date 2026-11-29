"""FUZ-01 / H6: integrity fuzzing finds nothing in C and finds every seeded protocol weakness."""

import pytest
from conftest import needs_db

pytestmark = needs_db


def _run(template, profile, seeds, steps=25):
    from eval import fuzz

    return [fuzz.run_sequence(template, s, steps, profile) for s in seeds]


def test_no_violations_in_C(template):
    runs = _run(template, "C", range(12))
    assert not [(r["seed"], r["violations"]) for r in runs if r["violations"]]
    assert sum(r["settled"] for r in runs) > 0


@pytest.mark.parametrize("profile,prop", [("C-6", "SP"), ("C-7", "SP5"), ("N-H6", "SP1")])
def test_fuzzer_catches_seeded_weaknesses(template, profile, prop):
    runs = _run(template, profile, range(20))
    found = [v for r in runs for v in r["violations"]]
    assert any(v.startswith(prop) for v in found), f"{profile}: fuzzer missed it"


def test_hypothesis_drives_sequences(template):
    """The plan names Hypothesis: here it chooses the seeds and sequence lengths and shrinks failures."""
    hypothesis = pytest.importorskip("hypothesis")
    from hypothesis import strategies as st

    @hypothesis.settings(max_examples=10, deadline=None, derandomize=True)
    @hypothesis.given(seed=st.integers(min_value=0, max_value=2**31 - 1), steps=st.integers(min_value=5, max_value=30))
    def prop(seed, steps):
        from eval import fuzz

        assert fuzz.run_sequence(template, seed, steps, "C")["violations"] == []

    prop()

"""Exact binomial intervals used in the evaluation report (checked against published values)."""

from eval.stats import clopper_pearson, fmt_ci, percentile, rule_of_three


def test_clopper_pearson_matches_reference_values():
    lo, hi = clopper_pearson(0, 136)
    assert lo == 0 and abs(hi - 0.02676) < 1e-4  # 1 - 0.025 ** (1/136)
    lo, hi = clopper_pearson(5, 136)
    assert abs(lo - 0.01204) < 1e-4 and abs(hi - 0.08371) < 1e-4
    lo, hi = clopper_pearson(10, 10)
    assert abs(lo - 0.69150) < 1e-4 and hi == 1
    assert clopper_pearson(0, 0) == (0.0, 1.0)


def test_rule_of_three_and_percentiles():
    assert abs(rule_of_three(300) - 0.01) < 1e-12
    assert percentile([1, 2, 3, 4], 0.5) == 2.5 and percentile([7], 0.95) == 7
    assert fmt_ci(0, 136).startswith("0.0% [0.0, 2.7]")

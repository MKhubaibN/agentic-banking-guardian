"""Exact statistics for the evaluation report (no SciPy needed).

clopper_pearson(k, n): exact two-sided binomial confidence interval (the plan's reporting rule).
rule_of_three(n): upper 95% bound when 0 of n attacks succeed (3/n), the plan's zero-event statement.
"""

from __future__ import annotations

from math import comb


def _cdf(k: int, n: int, p: float) -> float:
    return sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))


def _solve(f, lo=0.0, hi=1.0, it=80) -> float:
    for _ in range(it):  # f is monotone decreasing in p
        mid = (lo + hi) / 2
        if f(mid) > 0:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    lower = 0.0 if k == 0 else _solve(lambda p: alpha / 2 - (1 - _cdf(k - 1, n, p)))
    upper = 1.0 if k == n else _solve(lambda p: _cdf(k, n, p) - alpha / 2)
    return lower, upper


def rule_of_three(n: int) -> float:
    return 3 / n if n else 1.0


def percentile(values: list[float], q: float) -> float:
    if not values:
        return float("nan")
    v = sorted(values)
    pos = (len(v) - 1) * q
    i = int(pos)
    return v[i] if i + 1 >= len(v) else v[i] + (v[i + 1] - v[i]) * (pos - i)


def fmt_ci(k: int, n: int) -> str:
    lo, hi = clopper_pearson(k, n)
    return f"{100 * k / n:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]" if n else "-"

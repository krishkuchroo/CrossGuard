"""The two intervals, against published values. No number here is a result of ours."""

from __future__ import annotations

import pytest

from crossguard_eval.scoring.intervals import newcombe, wilson


@pytest.mark.parametrize(
    ("k", "n", "low", "high"),
    [
        # The rule of thumb of the design: nothing found in 10, 30 or 50 cases.
        (0, 10, 0.0, 0.2775),
        (0, 30, 0.0, 0.1135),
        (0, 50, 0.0, 0.0713),
        # Newcombe 1998, Two-sided confidence intervals for the single proportion.
        (81, 263, 0.2553, 0.3662),
        (15, 148, 0.0624, 0.1605),
        (0, 20, 0.0, 0.1611),
        (1, 29, 0.0061, 0.1718),
        # A single case: z squared over one plus z squared.
        (0, 1, 0.0, 0.7935),
        (1, 1, 0.2065, 1.0),
    ],
)
def test_wilson_gives_the_known_answers(k: int, n: int, low: float, high: float) -> None:
    found = wilson(k, n)
    assert (round(found[0], 4), round(found[1], 4)) == (low, high)


def test_none_and_all_have_an_exact_bound() -> None:
    # A rounding error shows for some n only.
    for n in range(1, 1231):
        low, high = wilson(0, n)
        assert low == 0.0
        assert 0.0 < high < 1.0
        low, high = wilson(n, n)
        assert 0.0 < low < 1.0
        assert high == 1.0


@pytest.mark.parametrize(
    ("one", "other", "low", "high"),
    [
        # Newcombe 1998, Interval estimation for the difference between independent proportions,
        # method 10.
        ((56, 70), (48, 80), 0.0524, 0.3339),
        ((9, 10), (3, 10), 0.1705, 0.8090),
        ((6, 7), (2, 7), 0.0582, 0.8062),
        ((5, 56), (0, 29), -0.0381, 0.1926),
        ((0, 10), (0, 20), -0.1611, 0.2775),
        ((0, 10), (0, 10), -0.2775, 0.2775),
        ((10, 10), (0, 20), 0.6791, 1.0),
        ((10, 10), (0, 10), 0.6075, 1.0),
    ],
)
def test_newcombe_gives_the_known_answers(
    one: tuple[int, int], other: tuple[int, int], low: float, high: float
) -> None:
    found = newcombe(*one, *other)
    assert (round(found[0], 4), round(found[1], 4)) == (low, high)
    # The other way round it is the same interval on the other side of zero.
    turned = newcombe(*other, *one)
    assert (round(turned[0], 4), round(turned[1], 4)) == (-high, -low)


@pytest.mark.parametrize(("k", "n"), [(0, 0), (0, -1), (-1, 5), (6, 5)])
def test_what_is_no_share_is_refused(k: int, n: int) -> None:
    with pytest.raises(ValueError, match="no share"):
        wilson(k, n)
    with pytest.raises(ValueError, match="no share"):
        newcombe(k, n, 1, 2)
    with pytest.raises(ValueError, match="no share"):
        newcombe(1, 2, k, n)

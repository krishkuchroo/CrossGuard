"""95% intervals for a share and for the difference of two shares.

``wilson`` is the score interval of Wilson 1927. ``newcombe`` is method 10 of Newcombe 1998
(Interval estimation for the difference between independent proportions), which is built from the
two Wilson intervals. ``newcombe_paired`` is method 10 of the other paper of Newcombe 1998 (Improved
confidence intervals for the difference between binomial proportions based on paired data).
"""

from __future__ import annotations

from math import hypot, sqrt
from typing import Final

# The 97.5% point of the normal distribution.
Z: Final = 1.959963984540054


def wilson(k: int, n: int) -> tuple[float, float]:
    """The interval of the share k of n."""
    if n < 1 or not 0 <= k <= n:
        raise ValueError(f"{k} of {n} is no share")
    share = k / n
    weight = Z * Z / n
    centre = (share + weight / 2) / (1 + weight)
    half = sqrt(share * (1 - share) * weight + weight * weight / 4) / (1 + weight)
    # By the formula these two bounds are exact. The computation can miss them by a rounding error.
    low = 0.0 if k == 0 else centre - half
    high = 1.0 if k == n else centre + half
    return low, high


def newcombe(k1: int, n1: int, k2: int, n2: int) -> tuple[float, float]:
    """The interval of k1/n1 - k2/n2, for shares of two groups that have no member in common."""
    low1, high1 = wilson(k1, n1)
    low2, high2 = wilson(k2, n2)
    share1, share2 = k1 / n1, k2 / n2
    difference = share1 - share2
    return (
        difference - hypot(share1 - low1, high2 - share2),
        difference + hypot(high1 - share1, share2 - low2),
    )


def newcombe_paired(both: int, first: int, second: int, neither: int) -> tuple[float, float]:
    """The interval of the difference of two shares over the same members.

    ``first`` and ``second`` are how many members count for that share alone.
    """
    n = both + first + second + neither
    k1, k2 = both + first, both + second
    low1, high1 = wilson(k1, n)
    low2, high2 = wilson(k2, n)
    share1, share2 = k1 / n, k2 / n
    difference = share1 - share2
    margins = k1 * (n - k1) * k2 * (n - k2)
    above = both * neither - first * second
    if above > 0:
        above = max(above - n / 2, 0)
    phi = 0.0 if margins == 0 else above / sqrt(margins)

    def half(one: float, other: float) -> float:
        # Never below zero but for a rounding error.
        return sqrt(max(one * one - 2 * phi * one * other + other * other, 0.0))

    return (
        difference - half(share1 - low1, high2 - share2),
        difference + half(high1 - share1, share2 - low2),
    )

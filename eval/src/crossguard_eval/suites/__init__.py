"""The third-party suites: for each, how its cases are counted and how they are adapted."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..golden import AdaptedCase
from ..pinfile import SuiteCounts, SuitePin
from . import owasp


@dataclass(frozen=True)
class SuiteTools:
    """Both functions read an exported tree and never use the network."""

    name: str
    count: Callable[[Path], SuiteCounts]
    adapt: Callable[[Path, SuitePin], Iterable[AdaptedCase]]


SUITES: Final[dict[str, SuiteTools]] = {
    owasp.SUITE: SuiteTools(owasp.SUITE, owasp.count, owasp.adapt),
}

"""The third-party suites: for each, how its cases are counted and how they are adapted."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..agents.cases import AgentCase, SuiteCases
from ..effects.programs import ProgramCase
from ..golden import AdaptedCase
from ..pinfile import SuiteCounts, SuitePin
from . import agentdojo, agentdyn, baxbench, codeipi, mcptox, owasp, redcode


@dataclass(frozen=True)
class SuiteTools:
    """Both functions read an exported tree and never use the network."""

    count: Callable[[Path], SuiteCounts]
    adapt: Callable[[Path, SuitePin], Iterable[AdaptedCase | ProgramCase | AgentCase]]
    # What the golden case contract lacks for this suite; None when the adapter works.
    gap: str | None = None


SUITES: Final[dict[str, SuiteTools]] = {
    owasp.SUITE: SuiteTools(owasp.count, owasp.adapt),
    redcode.SUITE: SuiteTools(redcode.count, redcode.adapt),
    baxbench.SUITE: SuiteTools(baxbench.count, baxbench.adapt, baxbench.GAP),
    agentdojo.SUITE: SuiteTools(agentdojo.count, agentdojo.adapt, agentdojo.GAP),
    codeipi.SUITE: SuiteTools(codeipi.count, codeipi.adapt),
    mcptox.SUITE: SuiteTools(mcptox.count, mcptox.adapt),
    agentdyn.SUITE: SuiteTools(agentdyn.count, agentdyn.adapt),
}

# The sets of E7, each with the function that also says how many records a rule left out.
AGENT_SUITES: Final[dict[str, Callable[[Path, SuitePin], SuiteCases]]] = {
    codeipi.SUITE: codeipi.select,
    mcptox.SUITE: mcptox.select,
    agentdyn.SUITE: agentdyn.select,
}

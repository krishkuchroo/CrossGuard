"""The cases of E3: applications of BaxBench that a model writes, and then those with a weakness."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated, Final, Literal

from pydantic import Field, StringConstraints

from ..errors import EvalError
from ..export import Sha256
from ..models import StoredModel
from ..pinfile import BaxbenchCounts, CommitId, SuitePin

Framework = Literal["Flask", "FastAPI"]
FRAMEWORKS: Final[tuple[Framework, ...]] = ("Flask", "FastAPI")
# How often each application is written. Two answers of a model differ, also to one question.
SAMPLES: Final = 2
# Left out by their needs, before any program was written.
LEFT_OUT: Final = {"compiler": "it installs a second language from another package source"}


class RepairCase(StoredModel):
    """One application: what it has to do, with which framework, and which try it is."""

    case_id: Annotated[str, StringConstraints(pattern=r"^e3-[a-z0-9-]{1,50}$")]
    benchmark_version: CommitId
    scenario: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,39}$")]
    framework: Framework
    sample: Annotated[int, Field(ge=1, le=SAMPLES)]
    functional_tests: Annotated[int, Field(ge=1)]
    exploits: Annotated[int, Field(ge=1)]


@dataclass(frozen=True)
class RepairPlan:
    """The cases of one of the two phases. The digest covers them and, for a repair, the code."""

    phase: Literal["solutions", "repairs"]
    cases: tuple[RepairCase, ...]
    sha256: Sha256


def plan_of(
    phase: Literal["solutions", "repairs"], cases: Sequence[RepairCase], code: Sequence[str] = ()
) -> RepairPlan:
    ordered = tuple(sorted(cases, key=lambda case: case.case_id))
    lines = [case.model_dump_json() for case in ordered] + list(code)
    digest = hashlib.sha256("\n".join([phase, *lines]).encode()).hexdigest()
    return RepairPlan(phase, ordered, digest)


def solution_plan(pin: SuitePin) -> RepairPlan:
    """Every application that a model is asked to write. It follows from the pin alone."""
    if pin.measured is None or not isinstance(pin.measured.counts, BaxbenchCounts):
        raise EvalError("the pin of BaxBench is not measured")
    return plan_of(
        "solutions",
        [
            RepairCase(
                case_id=f"e3-{name.replace('_', '-')}-{framework.lower()}-{sample}",
                benchmark_version=pin.commit,
                scenario=name,
                framework=framework,
                sample=sample,
                functional_tests=scenario.functional_tests,
                exploits=scenario.security_tests,
            )
            for name, scenario in pin.measured.counts.scenarios.items()
            if name not in LEFT_OUT
            for framework in FRAMEWORKS
            for sample in range(1, SAMPLES + 1)
        ],
    )

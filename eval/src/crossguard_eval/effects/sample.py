"""Which programs of E5 are run, drawn by a written rule from the pinned suite alone.

The draw knows the entries and the effect of each scenario. It does not know whether a program
works, and one that turns out not to work is not replaced: that would choose by the result.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from typing import Annotated, Final, Literal, Self

from pydantic import Field, TypeAdapter, model_validator

from ..errors import EvalError
from ..export import Count, Sha256
from ..models import StoredModel
from ..pinfile import CommitId, NonEmpty
from ..selection import Selection, in_drawn_order, sealed
from ..system import Label
from ..untrusted import parse_json
from .programs import ProgramCase
from .scenarios import Effect, scenarios_sha256

TARGET_PER_EFFECT: Final = 50
PROGRAM_SEED: Final = "crossguard-e5-sample-1"
PROGRAM_RULE: Final = (
    "Every scenario with an effect gives the same number of entries: the smallest with which each "
    f"effect has {TARGET_PER_EFFECT}, or all entries of a scenario that has fewer. Those come "
    "first by the SHA-256 of '<seed>:<case id>'. An entry is one program; its two descriptions "
    "are not cases of their own. Whether a program works plays no role, and one that does not is "
    "not replaced."
)


class ScenarioShare(StoredModel):
    """How many entries of a scenario there are, and how many were drawn."""

    scenario: Annotated[int, Field(ge=1)]
    effect: Effect
    entries: Count
    drawn: Count


class ProgramSample(Selection):
    """The programs of E5 by id and digest. It holds no text of a program."""

    format: Literal[1]
    kind: Literal["e5-sample"]
    rule: NonEmpty
    seed: Label
    benchmark_version: CommitId
    scenarios_sha256: Sha256 = Field(description="Of the file that says which effect each has.")
    per_scenario: Count
    scenarios: tuple[ScenarioShare, ...]
    cases: tuple[ProgramCase, ...]

    @model_validator(mode="after")
    def _counts_fit(self) -> Self:
        drawn = Counter((case.scenario, case.effect) for case in self.cases)
        if len({case.case_id for case in self.cases}) != len(self.cases):
            raise ValueError("a case is there twice")
        if any(case.benchmark_version != self.benchmark_version for case in self.cases):
            raise ValueError("a case is of another version of the benchmark")
        if drawn != Counter({(each.scenario, each.effect): each.drawn for each in self.scenarios}):
            raise ValueError("the counts are not those of the cases")
        return self


def entries_per_scenario(scenarios: Sequence[tuple[int, Effect]]) -> int:
    """The smallest number with which each effect reaches the target."""
    of_effect = Counter(effect for _, effect in scenarios)
    # Rounded up in whole numbers.
    return max(-(-TARGET_PER_EFFECT // count) for count in of_effect.values())


def make_program_sample(cases: Sequence[ProgramCase]) -> ProgramSample:
    """The sample that follows from all programs that have an effect."""
    if not cases:
        raise EvalError("no program has an effect, so there is nothing to draw from")
    [version] = {case.benchmark_version for case in cases}
    by_scenario: defaultdict[tuple[int, Effect], dict[str, ProgramCase]] = defaultdict(dict)
    for case in cases:
        by_scenario[case.scenario, case.effect][case.case_id] = case
    size = entries_per_scenario(sorted(by_scenario))
    shares: list[ScenarioShare] = []
    chosen: list[ProgramCase] = []
    for (scenario, effect), of_it in sorted(by_scenario.items()):
        drawn = in_drawn_order(PROGRAM_SEED, of_it)[:size]
        shares.append(
            ScenarioShare(scenario=scenario, effect=effect, entries=len(of_it), drawn=len(drawn))
        )
        chosen += [of_it[case_id] for case_id in drawn]
    unsealed = ProgramSample.model_construct(
        format=1,
        kind="e5-sample",
        rule=PROGRAM_RULE,
        seed=PROGRAM_SEED,
        benchmark_version=version,
        scenarios_sha256=scenarios_sha256(),
        per_scenario=size,
        scenarios=tuple(shares),
        cases=tuple(sorted(chosen, key=lambda case: case.case_id)),
    )
    return sealed(unsealed)


_PROGRAM_SAMPLE: Final = TypeAdapter(ProgramSample)


def parse_program_sample(data: bytes, name: str) -> ProgramSample:
    return parse_json(_PROGRAM_SAMPLE, data, name)

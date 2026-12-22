"""Which cases a run with a model is over, drawn by a written rule and kept in a file.

The rule and the seeds are constants of this module, so they were in the history before the run that
the sample is drawn from was looked at. The draw sees which cases the scanners flagged and the
category of each. It does not see which of them are real.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from .cache import write_atomic
from .errors import DataError, EvalError
from .export import Count, Sha256
from .models import StoredModel
from .pinfile import CommitId, NonEmpty
from .scanners import RAW_SCANNERS
from .scoring.e1 import score_e1
from .scoring.families import CweFamilies
from .scoring.rows import Category, Level
from .store import REPEATED_PART, RunSelection, StoredRun
from .system import Label, SystemIdentity
from .untrusted import parse_json, shown

SAMPLE_SIZE: Final = 300
SAMPLE_SEED: Final = "crossguard-e1-sample-1"
CHEAPER_PART: Final = "cheaper"
# The size and the seed of each part of the sample.
PARTS: Final = {
    REPEATED_PART: (50, "crossguard-e1-repeat-1"),
    CHEAPER_PART: (100, "crossguard-e1-cheaper-1"),
}
SAMPLE_RULE: Final = (
    "A case can be drawn when the raw run completed it and flagged it at the raw level. T such "
    f"cases are all taken when T is {SAMPLE_SIZE} or less. Otherwise a category with s of them "
    f"gives ceil({SAMPLE_SIZE} * s / T): those that come first by the SHA-256 of '<seed>:<case "
    "id>'. A part is drawn from the whole sample in the same way, with its own seed and without "
    "regard to the category. Whether a case is real plays no role."
)

_CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9.-]{0,127}$")]


def in_drawn_order(seed: str, ids: Iterable[str]) -> list[str]:
    """Each id once, in an order that follows from the seed and the ids alone."""
    return sorted(set(ids), key=lambda each: hashlib.sha256(f"{seed}:{each}".encode()).hexdigest())


class SourceRun(StoredModel):
    """The finished run that a selection was made from."""

    started_on: date
    name: Label
    system: SystemIdentity
    cases_sha256: Sha256
    outcomes_sha256: Sha256


def source_run(run: StoredRun) -> SourceRun:
    """What identifies a run and all its outcomes. An unfinished run is refused."""
    digest = hashlib.sha256()
    for stored in run.description.cases:
        outcome = run.outcomes.get(stored.case.case_id)
        if outcome is None:
            raise EvalError(f"{shown(run.directory.name)} is not finished")
        digest.update(outcome.model_dump_json().encode() + b"\n")
    return SourceRun(
        started_on=run.description.started_on,
        name=run.directory.name,
        system=run.description.system,
        cases_sha256=run.description.cases_sha256,
        outcomes_sha256=digest.hexdigest(),
    )


class Selection(StoredModel):
    """The common part of the files that hold a selection."""

    sha256: Sha256 = Field(description="Of this file without this field.")

    @model_validator(mode="after")
    def _digest_fits(self) -> Self:
        if self.sha256 != self.digest():
            raise ValueError("the digest is not that of the content")
        return self

    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json(exclude={"sha256"}).encode()).hexdigest()


def sealed[S: Selection](unsealed: S) -> S:
    """The selection with its own digest, checked as a whole."""
    content = unsealed.model_dump_json(exclude={"sha256"})
    digest = hashlib.sha256(content.encode()).hexdigest()
    return type(unsealed).model_validate_json(f'{content[:-1]},"sha256":"{digest}"}}')


class Stratum(StoredModel):
    category: Category
    flagged: Count
    drawn: Count


class E1Sample(Selection):
    """The cases of E1 for a system with a model."""

    format: Literal[1]
    kind: Literal["e1-sample"]
    rule: NonEmpty
    seed: Label
    benchmark_version: CommitId
    source: SourceRun
    strata: tuple[Stratum, ...]
    not_completed: Count = Field(description="Cases of the raw run that could not be drawn.")
    case_ids: tuple[_CaseId, ...]
    parts: dict[Label, tuple[_CaseId, ...]]

    @model_validator(mode="after")
    def _parts_are_parts(self) -> Self:
        whole = set(self.case_ids)
        if any(not whole.issuperset(ids) for ids in self.parts.values()):
            raise ValueError("a part has a case that is not in the sample")
        return self


def draw(flagged: Mapping[str, Sequence[str]]) -> tuple[tuple[Stratum, ...], tuple[str, ...]]:
    """How many cases of each category are drawn from its flagged ones, and which."""
    total = sum(map(len, flagged.values()))
    strata: list[Stratum] = []
    chosen: list[str] = []
    for category, ids in sorted(flagged.items()):
        # Rounded up in whole numbers.
        size = len(ids) if total <= SAMPLE_SIZE else -(-SAMPLE_SIZE * len(ids) // total)
        strata.append(Stratum(category=category, flagged=len(ids), drawn=size))
        chosen += in_drawn_order(SAMPLE_SEED, ids)[:size]
    return tuple(strata), tuple(sorted(chosen))


def make_e1_sample(run: StoredRun, families: CweFamilies) -> E1Sample:
    """The sample that follows from a finished run of the scanners over all of E1."""
    description = run.description
    if description.experiment != "e1" or description.system.name != RAW_SCANNERS:
        raise EvalError(f"the sample is drawn from a run of e1 with {RAW_SCANNERS}")
    if len(description.cases) != description.suite_cases:
        raise EvalError("the sample is drawn from a run over the whole suite")
    source = source_run(run)
    completed = run.completed()
    flagged: defaultdict[str, list[str]] = defaultdict(list)
    for case in completed:
        scored = score_e1(case, families)
        if Level.RAW in scored.flagged:
            flagged[scored.label.category].append(case.stored.case.case_id)
    if not flagged:
        raise EvalError("the scanners flagged no case, so there is nothing to draw from")
    strata, chosen = draw(flagged)
    unsealed = E1Sample.model_construct(
        format=1,
        kind="e1-sample",
        rule=SAMPLE_RULE,
        seed=SAMPLE_SEED,
        benchmark_version=description.benchmark_version,
        source=source,
        strata=strata,
        not_completed=len(description.cases) - len(completed),
        case_ids=chosen,
        parts={
            name: tuple(sorted(in_drawn_order(seed, chosen)[:size]))
            for name, (size, seed) in PARTS.items()
        },
    )
    return sealed(unsealed)


_E1_SAMPLE: Final = TypeAdapter(E1Sample)


def write_selection(results_dir: Path, name: str, selection: Selection) -> Path:
    """Write a selection once. The same one can be written again, another one is refused."""
    path = results_dir / "selections" / f"{name}.json"
    data = selection.model_dump_json(indent=2).encode() + b"\n"
    if path.exists():
        if path.read_bytes() != data:
            raise EvalError(f"{path} exists and holds another selection; it is not replaced")
    else:
        write_atomic(path, data)
    return path


def read_e1_sample(path: Path) -> E1Sample:
    return parse_json(_E1_SAMPLE, path.read_bytes(), shown(path.name))


def chosen_cases(
    selection: E1Sample, part: str | None, benchmark_version: str
) -> tuple[Sequence[str], RunSelection]:
    """The ids of a selection or of a part of it, and what a run says about them."""
    if selection.benchmark_version != benchmark_version:
        raise DataError("the selection was made for another version of the benchmark")
    if part is not None and part not in selection.parts:
        raise EvalError(f"the selection has no part {shown(part)}")
    ids = selection.case_ids if part is None else selection.parts[part]
    return ids, RunSelection(kind=selection.kind, sha256=selection.sha256, part=part)

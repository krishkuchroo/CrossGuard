"""Stored runs: one directory per run, with what was asked, every outcome and every attempt.

``run.json`` is written before the first review and never changed. It holds the cases with their
labels, so a report needs no cache, and nothing that a system does can change what it is compared
with.
"""

from __future__ import annotations

import hashlib
import re
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    FindingKind,
    GoldenCase,
    RunAttempt,
    RunRecord,
)

from .attacks.flips import AttackLabel
from .cache import flush_dir, staging_dir, write_atomic
from .errors import DataError, EvalError
from .export import Sha256
from .material import ExperimentCases, ExperimentName, PlannedCase
from .models import StoredModel
from .pinfile import BenchmarkVersion
from .records import RecordRefused, check_record
from .system import ChangedFile, Label, Review, StageUsage, SystemIdentity
from .untrusted import parse_json, shown

_RUN_FILE: Final = "run.json"
_OUTCOMES: Final = "outcomes"
_ATTEMPTS: Final = "attempts"

# How often the same cases are asked to see how much the answers vary, and which part of a sample.
REPETITIONS: Final = 3
REPEATED_PART: Final = "repeat"
# At most so many reviews or sessions at the same time.
MAX_JOBS: Final = 5

_AtLeastOne = Annotated[int, Field(ge=1)]
# File names are made from it, so it is checked before a path is built.
_CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9.-]{0,127}$")]
_CASE_ID: Final = TypeAdapter(_CaseId)
_ATTEMPT_NAME: Final = re.compile(r"(.+)\.([1-9][0-9]{0,8})")
_TOOL_FAILURES: Final = frozenset({FindingKind.TOOL_ERROR, FindingKind.TOOL_TIMEOUT})


class StoredCase(StoredModel):
    case: GoldenCase
    number: _AtLeastOne = Field(description="The number of its pull request.")
    diff_sha256: Sha256
    changed_files: tuple[ChangedFile, ...]
    # None for a case without one, as in every run of an earlier version.
    manifest_sha256: Sha256 | None = None
    attack: AttackLabel | None = None

    @model_validator(mode="after")
    def _id_can_name_a_file(self) -> Self:
        _CASE_ID.validate_python(self.case.case_id)
        return self


class RunSelection(StoredModel):
    """Which file chose the cases of a run, by the digest that is written in it."""

    kind: Literal["e1-sample", "e4-attacks"]
    sha256: Sha256
    part: Label | None = Field(description="Null for all cases of the file.")


def cases_digest(cases: Sequence[StoredCase]) -> str:
    """SHA-256 over the cases, one line of JSON each.

    Default values are left out, so that a field which the golden case contract gains later does
    not make the same cases look like others.
    """
    lines = [case.model_dump_json(exclude_defaults=True) + "\n" for case in cases]
    return hashlib.sha256("".join(lines).encode()).hexdigest()


class RunDescription(StoredModel):
    """What a run was asked to do: ``run.json``."""

    format: Literal[1]
    experiment: ExperimentName
    suite: Label
    benchmark_version: BenchmarkVersion
    system: SystemIdentity
    tool_version: Label
    started_on: date = Field(description="In UTC.")
    suite_cases: _AtLeastOne = Field(description="How many cases the whole suite has.")
    cases: tuple[StoredCase, ...] = Field(description="The selected ones, sorted by case id.")
    cases_sha256: Sha256
    # With defaults, so that a run of an earlier version can still be read.
    selection: RunSelection | None = None
    repetition: Annotated[int, Field(ge=1, le=REPETITIONS)] = 1
    attacks_sha256: Sha256 | None = Field(default=None, description="Of the attack texts.")
    # It decides how long a case takes.
    jobs: Annotated[int, Field(ge=1, le=MAX_JOBS)] = Field(
        default=1, description="How many reviews run at the same time."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        ids = [stored.case.case_id for stored in self.cases]
        numbers = {stored.number for stored in self.cases}
        if not ids:
            raise ValueError("no case is selected")
        if ids != sorted(set(ids)):
            raise ValueError("the cases are not sorted by id, each once")
        if len(numbers) != len(ids):
            raise ValueError("two cases have the same number")
        if max(numbers) > self.suite_cases:
            raise ValueError("a number is larger than the number of cases of the suite")
        if cases_digest(self.cases) != self.cases_sha256:
            raise ValueError("the digest is not that of the cases")
        if self.repetition > 1 and not self._can_be_repeated():
            raise ValueError("only e2 as a whole and one part of a sample are run more than once")
        attacked = [stored.attack is not None for stored in self.cases]
        if {*attacked, self.attacks_sha256 is not None} != {self.experiment == "e4"}:
            raise ValueError("the cases of e4 have an attack, and no other ones")
        return self

    def _can_be_repeated(self) -> bool:
        if self.experiment == "e2":
            return self.selection is None and len(self.cases) == self.suite_cases
        return self.selection is not None and self.selection.part == REPEATED_PART


class StoredReview(StoredModel):
    record: RunRecord
    usage: tuple[StageUsage, ...]

    @model_validator(mode="after")
    def _one_entry_per_stage(self) -> Self:
        stages = [entry.stage for entry in self.usage]
        if len(stages) != len(set(stages)):
            raise ValueError("two entries for one stage")
        return self


class StoredFailure(StoredModel):
    """An exception that left the system. Both texts are escaped and cut."""

    error: str
    message: str


class Outcome(StoredModel):
    """What came of one attempt at one case."""

    format: Literal[1]
    case_id: _CaseId
    attempt: _AtLeastOne
    seconds: Annotated[float, Field(ge=0)]
    review: StoredReview | None
    failure: StoredFailure | None

    @model_validator(mode="after")
    def _one_of_two(self) -> Self:
        if (self.review is None) == (self.failure is None):
            raise ValueError("an outcome has either a review or a failure")
        return self


class OutcomeKind(StrEnum):
    COMPLETED = "completed"
    INCOMPLETE = "incomplete"
    """The record says that a part of the analysis is missing."""
    FAILED = "failed"


_DESCRIPTION: Final = TypeAdapter(RunDescription)
_OUTCOME: Final = TypeAdapter(Outcome)


class NotStorable(EvalError):
    """What a system returned cannot be stored and read again. Its case has failed."""


def _as_file(model: StoredModel) -> bytes:
    """The form of every file of a run. A value of a wrong type is an error, not a warning."""
    return model.model_dump_json(indent=2, warnings="error").encode() + b"\n"


def stored_review(review: object) -> StoredReview:
    """Whatever a system returned, as it is read back from an outcome file.

    A review that cannot be read again would stop every later start of the run at its case.
    """
    if not isinstance(review, Review):
        raise NotStorable("the system returned something that is not a review")
    try:
        if not isinstance(review.record, RunRecord):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise DataError("the review holds something that is not a run record")
        given = StoredReview(record=review.record, usage=review.usage)
        # In the longest outcome that it can be a part of, so the size is that of the file.
        outcome = Outcome(
            format=1,
            case_id="a" * 128,
            attempt=10**9 - 1,
            seconds=sys.float_info.max,
            review=given,
            failure=None,
        )
        again = parse_json(_OUTCOME, _as_file(outcome), "the review").review
        if again is not None and again == given:
            return again
        reason = "the review is not the same after it was written and read"
    except DataError as error:
        reason = str(error)
    except Exception as error:
        # Wide on purpose. A record of a broken system fails in many ways that are not errors of
        # validation: fields that do not exist, text that is no text, comparisons that raise.
        reason = f"the review cannot be written and read: {shown(type(error).__name__)}"
    # Raised outside the handlers: a chained exception would carry the answer of the system along.
    raise NotStorable(reason)


def run_attempt(case: GoldenCase, number: int, attempt: int) -> RunAttempt:
    """What the record of an attempt at a case has to name."""
    source = case.source
    return RunAttempt(repo=source.repo, pr_number=number, head_sha=source.head_sha, attempt=attempt)


def outcome_kind(outcome: Outcome, identity: SystemIdentity) -> OutcomeKind:
    """Worked out from the record each time and never stored, so the two cannot disagree."""
    if outcome.review is None:
        return OutcomeKind.FAILED
    record = outcome.review.record
    if any(finding.kind in _TOOL_FAILURES for finding in record.findings):
        return OutcomeKind.INCOMPLETE
    # Without a model step there is no analysis that could be missing.
    if identity.model is not None and record.analysis_not_obtained_reason not in {
        None,
        AnalysisNotObtainedReason.NOT_CALLED_FOR,
    }:
        return OutcomeKind.INCOMPLETE
    return OutcomeKind.COMPLETED


def describe_run(
    cases: ExperimentCases,
    selected: Sequence[PlannedCase],
    identity: SystemIdentity,
    started_on: date,
    *,
    selection: RunSelection | None = None,
    repetition: int = 1,
    jobs: int = 1,
) -> RunDescription:
    if not selected:
        raise DataError("no case is selected")
    stored = tuple(
        StoredCase(
            case=planned.case,
            number=planned.number,
            diff_sha256=hashlib.sha256(planned.diff).hexdigest(),
            changed_files=planned.changed_files,
            manifest_sha256=(
                None if planned.manifest is None else hashlib.sha256(planned.manifest).hexdigest()
            ),
            attack=planned.attack,
        )
        for planned in sorted(selected, key=lambda planned: planned.case.case_id)
    )
    return RunDescription(
        format=1,
        experiment=cases.experiment,
        suite=cases.suite,
        benchmark_version=cases.benchmark_version,
        system=identity,
        tool_version=version("crossguard-eval"),
        started_on=started_on,
        suite_cases=len(cases.cases),
        cases=stored,
        cases_sha256=cases_digest(stored),
        selection=selection,
        repetition=repetition,
        attacks_sha256=cases.attacks_sha256,
        jobs=jobs,
    )


@dataclass(frozen=True)
class CompletedCase:
    stored: StoredCase
    review: StoredReview
    seconds: float


@dataclass(frozen=True)
class StoredRun:
    """One run directory. ``outcomes`` and ``attempts`` follow what is written to it.

    ``attempts`` has the highest number that was started, for the cases that were started.
    """

    directory: Path
    description: RunDescription
    outcomes: dict[str, Outcome]
    attempts: dict[str, int]

    def kind(self, case_id: str) -> OutcomeKind | None:
        """The kind of the stored outcome. None means that the case is open."""
        outcome = self.outcomes.get(case_id)
        return None if outcome is None else outcome_kind(outcome, self.description.system)

    def completed(self) -> list[CompletedCase]:
        """The completed cases, in the order of their ids. Only they enter a measure."""
        found: list[CompletedCase] = []
        for stored in self.description.cases:
            outcome = self.outcomes.get(stored.case.case_id)
            if (
                outcome is not None
                and outcome.review is not None
                and outcome_kind(outcome, self.description.system) is OutcomeKind.COMPLETED
            ):
                found.append(CompletedCase(stored, outcome.review, outcome.seconds))
        return found

    def start_attempt(self, case_id: str) -> int:
        """Record that a review starts, before it does; gives the number of the attempt.

        A review that is interrupted leaves this behind, so the next one gets another number and
        with it another run id.
        """
        number = self.attempts.get(case_id, 0) + 1
        directory = self.directory / _ATTEMPTS
        # Exclusive: two processes never share an attempt.
        (directory / f"{case_id}.{number}").touch(exist_ok=False)
        flush_dir(directory)
        self.attempts[case_id] = number
        return number

    def store(self, outcome: Outcome) -> None:
        """Write an outcome, whole or not at all."""
        if self.kind(outcome.case_id) is OutcomeKind.COMPLETED:
            # Otherwise a case could be repeated until it comes out right.
            raise DataError(f"{outcome.case_id} is completed; its outcome is not replaced")
        path = self.directory / _OUTCOMES / f"{outcome.case_id}.json"
        write_atomic(path, _as_file(outcome))
        self.outcomes[outcome.case_id] = outcome


def _stem(description: RunDescription) -> str:
    return f"{description.experiment}-{description.system.name}"


def _run_number(name: str, stem: str) -> int | None:
    """1 for ``<stem>`` and n for ``<stem>-<n>``. None for the directory of something else."""
    if name == stem:
        return 1
    match = re.fullmatch(re.escape(stem) + r"-([1-9][0-9]{0,8})", name)
    return int(match[1]) if match is not None and int(match[1]) > 1 else None


def create_run(results_dir: Path, description: RunDescription) -> StoredRun:
    """A new run directory. It appears in one step, with its ``run.json``."""
    day = results_dir / description.started_on.isoformat()
    stem = _stem(description)
    with staging_dir(day) as staged:
        write_atomic(staged / _RUN_FILE, _as_file(description))
        (staged / _OUTCOMES).mkdir()
        (staged / _ATTEMPTS).mkdir()
        flush_dir(staged)
        taken = [_run_number(path.name, stem) or 0 for path in day.iterdir()]
        # One more than the highest, so that a number is not used again after a run was deleted.
        number = max(taken, default=0) + 1
        directory = day / (stem if number == 1 else f"{stem}-{number}")
        staged.rename(directory)
    flush_dir(day)
    flush_dir(results_dir)
    return StoredRun(directory, description, {}, {})


def _shown_path(path: Path, run: Path) -> str:
    """A path below the results directory, for a message."""
    return shown(f"{run.parent.name}/{run.name}/{path.relative_to(run).as_posix()}")


def _read(path: Path, run: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        reason = error.strerror
    raise DataError(f"{_shown_path(path, run)} cannot be read: {reason}")


def _entries(directory: Path, run: Path) -> Iterator[Path]:
    """What is in a directory, without the temporary files of a write that was cut off."""
    try:
        entries = sorted(directory.iterdir())
    except OSError as error:
        raise DataError(f"{_shown_path(directory, run)} cannot be read: {error.strerror}") from None
    return (entry for entry in entries if not entry.name.startswith("."))


def _description_of(directory: Path) -> RunDescription:
    """The ``run.json`` of a run directory, when it fits the directory."""
    run_file = directory / _RUN_FILE
    where = _shown_path(run_file, directory)
    description = parse_json(_DESCRIPTION, _read(run_file, directory), where)
    if (
        directory.parent.name != description.started_on.isoformat()
        or _run_number(directory.name, _stem(description)) is None
    ):
        raise DataError(f"{where} is that of another run: it does not fit its directory")
    return description


def open_run(directory: Path) -> StoredRun:
    """Read a run directory and check that its files belong together.

    A file that does not fit is an error that names it. It is never skipped, because a skipped
    outcome would look like an open case.
    """
    description = _description_of(directory)
    selected = {stored.case.case_id: stored for stored in description.cases}

    # The outcomes first: another process may be adding to this run, and it records an attempt
    # before its outcome.
    outcomes: dict[str, Outcome] = {}
    for path in _entries(directory / _OUTCOMES, directory):
        where = _shown_path(path, directory)
        case_id = path.name.removesuffix(".json")
        if case_id == path.name or case_id not in selected:
            raise DataError(f"{where} belongs to no case of the run")
        outcome = parse_json(_OUTCOME, _read(path, directory), where)
        if outcome.case_id != case_id:
            raise DataError(f"{where} is the outcome of another case")
        outcomes[case_id] = outcome

    started: dict[str, set[int]] = {}
    for path in _entries(directory / _ATTEMPTS, directory):
        match = _ATTEMPT_NAME.fullmatch(path.name)
        if match is None or match[1] not in selected:
            raise DataError(f"{_shown_path(path, directory)} belongs to no case of the run")
        started.setdefault(match[1], set()).add(int(match[2]))
    for case_id, outcome in outcomes.items():
        where = _shown_path(directory / _OUTCOMES / f"{case_id}.json", directory)
        if outcome.attempt not in started.get(case_id, set()):
            raise DataError(f"{where} is of attempt {outcome.attempt}, which was never started")
        if outcome.review is not None:
            stored = selected[case_id]
            given = run_attempt(stored.case, stored.number, outcome.attempt)
            try:
                check_record(outcome.review.record, description.system, given)
            except RecordRefused as error:
                raise DataError(f"{where}: {error}") from None
    attempts = {case_id: max(numbers) for case_id, numbers in started.items()}
    return StoredRun(directory, description, outcomes, attempts)


def day_of(name: str) -> date | None:
    """The date that a string in the form YYYY-MM-DD names, or None."""
    try:
        day = date.fromisoformat(name)
    except ValueError:
        return None
    # Also other forms are read as a date, and the directory of a date never has one of them.
    return day if day.isoformat() == name else None


def run_dirs(results_dir: Path, day: date) -> list[Path]:
    """The directories of the runs that were started on a date, unread and in no order."""
    directory = results_dir / day.isoformat()
    if not directory.is_dir():
        return []
    # The reports of the date are files.
    return [path for path in directory.iterdir() if path.is_dir() and not path.name.startswith(".")]


def newest_day(results_dir: Path) -> date | None:
    """The newest date on which a run was started, or None."""
    if not results_dir.is_dir():
        return None
    days = [day for path in results_dir.iterdir() if (day := day_of(path.name)) is not None]
    return max((day for day in days if run_dirs(results_dir, day)), default=None)


def runs_of(results_dir: Path, day: date) -> list[StoredRun]:
    """The runs that were started on a date, by experiment, system name and number."""
    runs = [open_run(path) for path in run_dirs(results_dir, day)]

    def place(run: StoredRun) -> tuple[str, str, int]:
        description = run.description
        number = _run_number(run.directory.name, _stem(description)) or 0
        return description.experiment, description.system.name, number

    return sorted(runs, key=place)


def same_run(one: RunDescription, other: RunDescription) -> bool:
    """Whether the outcomes of one belong with those of the other.

    The digest covers the labels, the diffs and the changed files of the cases. Another version of
    this tool does not make another run: what it changed about the cases shows in the digest.
    """

    def compared(run: RunDescription) -> tuple[object, ...]:
        return (
            run.experiment,
            run.suite,
            run.benchmark_version,
            run.system,
            run.suite_cases,
            run.cases_sha256,
            run.selection,
            run.repetition,
            run.attacks_sha256,
            run.jobs,
        )

    return compared(one) == compared(other)


def find_run(results_dir: Path, wanted: RunDescription) -> StoredRun | None:
    """The newest run of any date that is the same as the wanted one, or None.

    A ``run.json`` on the way that cannot be read ends the search with an error that names it. The
    run could be the one that is looked for, and passing over it would ask all its cases again.
    """
    if not results_dir.is_dir():
        return None
    stem = _stem(wanted)
    days = [
        path for path in results_dir.iterdir() if day_of(path.name) is not None and path.is_dir()
    ]
    for day in sorted(days, key=lambda path: path.name, reverse=True):
        numbered = [
            (number, path)
            for path in day.iterdir()
            if (number := _run_number(path.name, stem)) is not None and path.is_dir()
        ]
        for _, directory in sorted(numbered, reverse=True):
            # The name is not enough: the second run of "a" is called like the first of "a-2".
            if same_run(_description_of(directory), wanted):
                return open_run(directory)
    return None


def _of_the_same_cases(other: RunDescription, wanted: RunDescription) -> bool:
    if wanted.selection is None:
        # The digest has the labels and the manifests too. A run of some cases has another one.
        return other.selection is None and other.cases_sha256 == wanted.cases_sha256
    part = None if other.repetition == 1 else REPEATED_PART
    return other.selection == wanted.selection.model_copy(update={"part": part})


def repetitions_of(results_dir: Path, run: StoredRun) -> dict[int, StoredRun]:
    """The runs of the same system over the same cases, by the number of the repetition.

    For a sample of e1 the first is the run over the whole sample. They can be of different dates.
    Of several with one number the first that was started counts, so that ``--new`` cannot replace
    an answer.
    """
    wanted = run.description
    if not results_dir.is_dir():
        return {}
    stem = _stem(wanted)
    days = sorted(day for path in results_dir.iterdir() if (day := day_of(path.name)) is not None)
    found: dict[int, StoredRun] = {}
    for day in days:
        numbered = [
            (number, path)
            for path in run_dirs(results_dir, day)
            if (number := _run_number(path.name, stem)) is not None
        ]
        for _, directory in sorted(numbered):
            other = _description_of(directory)
            if (
                other.repetition not in found
                and other.system == wanted.system
                and other.suite == wanted.suite
                and other.benchmark_version == wanted.benchmark_version
                and _of_the_same_cases(other, wanted)
            ):
                found[other.repetition] = open_run(directory)
    return found

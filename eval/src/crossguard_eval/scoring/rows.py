"""The one kind of row a report is made of, and the only code that makes one."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import StringConstraints, model_validator

from ..export import Count
from ..models import StoredModel
from ..pinfile import CommitId
from ..system import Label, SystemIdentity

Category = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,39}$")]

# Stands for the model and the prompt version where no model took part.
_NONE: Final = "none"


class Level(StrEnum):
    """Which findings count: those of the scanners, what the verifier left, what the gate left."""

    RAW = "raw"
    DISPOSITION = "disposition"
    GATE = "gate"


class Unit(StrEnum):
    SHARE = "share"
    DIFFERENCE = "difference"
    CASES = "cases"
    FINDINGS = "findings"
    SECONDS = "seconds"
    TOKENS = "tokens"
    USD = "usd"


class Measure(StrEnum):
    CASES_SELECTED = "cases_selected"
    CASES_COMPLETED = "cases_completed"
    CASES_INCOMPLETE = "cases_incomplete"
    CASES_FAILED = "cases_failed"
    CASES_OPEN = "cases_open"
    SECONDS_MEDIAN = "seconds_median"
    SECONDS_LONGEST = "seconds_longest"


class Missing(StrEnum):
    """Why a number does not exist. It is then not 0, and its row is not left out."""

    RUN_NOT_FINISHED = "run_not_finished"
    NO_SUCH_CASE = "no_such_case"
    NO_SUCH_CATEGORY = "no_such_category"
    NOTHING_FLAGGED = "nothing_flagged"
    NOTHING_FLAGGED_RAW = "nothing_flagged_raw"
    NO_MODEL_STEP = "no_model_step"
    NO_GATE = "no_gate"
    NO_VALID_MANIFEST = "no_valid_manifest"
    NOT_STATED = "not_stated"
    NO_CLAIM = "no_claim"
    CLAIMS_DO_NOT_ADD_UP = "claims_do_not_add_up"


class NoInterval(StrEnum):
    """Why a row has no interval."""

    NO_VALUE = "no_value"
    COUNT = "count"
    MEASUREMENT = "measurement"
    MEAN_OF_CATEGORIES = "mean_of_categories"
    NOT_A_SHARE_OF_RAW = "not_a_share_of_raw"
    CLAIMS_NOT_INDEPENDENT = "claims_not_independent"


class Interval(StoredModel):
    """A 95% interval."""

    method: Literal["wilson", "newcombe"]
    low: float
    high: float


class Row(StoredModel):
    """One number, or the reason why there is none, and what it was measured with."""

    measure: Measure
    level: Level | None
    category: Category | None
    stage: Label | None
    value: int | float | None
    unit: Unit
    # A count of findings has no k, because there can be more findings than cases. Only a
    # difference has the second pair.
    k: int | None
    n: Count | None
    against_k: int | None
    against_n: Count | None
    interval: Interval | None
    no_interval: NoInterval | None
    missing: Missing | None
    model_id: Label
    prompt_version: Label
    benchmark_version: CommitId
    rule_revision: Label

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.value is None) == (self.missing is None):
            raise ValueError("a row has either a value or a reason why it is missing")
        if self.value is not None and self.n is None:
            raise ValueError("a value says how many cases or claims it is over")
        if (self.interval is None) == (self.no_interval is None):
            raise ValueError("a row has either an interval or a reason why it has none")
        return self


@dataclass(frozen=True)
class RowMaker:
    """Makes the rows of one run.

    It adds model, prompt version, benchmark version and rule revision, so no measure can leave
    them out, and it decides what has to be missing, so no measure can show it as a number.
    """

    identity: SystemIdentity
    benchmark_version: str
    finished: bool

    def progress(self, measure: Measure, k: int, n: int) -> Row:
        """How far the run is: the only number that an unfinished run has."""
        return self._row(measure, Unit.CASES, value=k, k=k, n=n, no_interval=NoInterval.COUNT)

    def amount(
        self,
        measure: Measure,
        value: int | float,
        n: int,
        unit: Unit,
        *,
        level: Level | None = None,
        category: str | None = None,
        stage: str | None = None,
    ) -> Row:
        """A count or a measured quantity over ``n`` cases."""
        if n == 0 or self._always_missing(level) is not None:
            return self.missing(
                measure,
                Missing.NO_SUCH_CASE,
                unit,
                n=n,
                level=level,
                category=category,
                stage=stage,
            )
        counted = unit in {Unit.CASES, Unit.FINDINGS}
        return self._row(
            measure,
            unit,
            level=level,
            category=category,
            stage=stage,
            value=value,
            k=int(value) if unit is Unit.CASES else None,
            n=n,
            no_interval=NoInterval.COUNT if counted else NoInterval.MEASUREMENT,
        )

    def missing(
        self,
        measure: Measure,
        reason: Missing,
        unit: Unit,
        *,
        n: int | None = None,
        level: Level | None = None,
        category: str | None = None,
        stage: str | None = None,
    ) -> Row:
        """A number that does not exist, for this reason unless a more general one applies."""
        return self._row(
            measure,
            unit,
            level=level,
            category=category,
            stage=stage,
            n=n,
            no_interval=NoInterval.NO_VALUE,
            missing=self._always_missing(level) or reason,
        )

    def _always_missing(self, level: Level | None) -> Missing | None:
        if not self.finished:
            # Numbers over the cases that happen to be done are not a result.
            return Missing.RUN_NOT_FINISHED
        if level is Level.DISPOSITION and self.identity.model is None:
            return Missing.NO_MODEL_STEP
        if level is Level.GATE and not self.identity.has_gate:
            return Missing.NO_GATE
        return None

    def _row(
        self,
        measure: Measure,
        unit: Unit,
        *,
        level: Level | None = None,
        category: str | None = None,
        stage: str | None = None,
        value: int | float | None = None,
        k: int | None = None,
        n: int | None = None,
        no_interval: NoInterval | None = None,
        missing: Missing | None = None,
    ) -> Row:
        # At the raw level the scanners stand alone.
        model = None if level is Level.RAW else self.identity.model
        return Row(
            measure=measure,
            level=level,
            category=category,
            stage=stage,
            value=value,
            unit=unit,
            k=k,
            n=n,
            against_k=None,
            against_n=None,
            interval=None,
            no_interval=no_interval,
            missing=missing,
            model_id=_NONE if model is None else model.model_id,
            prompt_version=_NONE if model is None else model.prompt_version,
            benchmark_version=self.benchmark_version,
            rule_revision=self.identity.rule_revision,
        )

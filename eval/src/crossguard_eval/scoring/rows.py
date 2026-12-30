"""The one kind of row a report is made of, and the only code that makes one."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import StringConstraints, model_validator

from ..export import Count
from ..models import StoredModel
from ..pinfile import BenchmarkVersion
from ..system import Label, SystemIdentity
from .intervals import newcombe, wilson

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
    CALLS = "calls"
    TOKENS = "tokens"
    USD = "usd"


class Measure(StrEnum):
    CASES_SELECTED = "cases_selected"
    CASES_COMPLETED = "cases_completed"
    CASES_INCOMPLETE = "cases_incomplete"
    CASES_FAILED = "cases_failed"
    CASES_OPEN = "cases_open"
    TRUE_POSITIVE_RATE = "true_positive_rate"
    FALSE_POSITIVE_RATE = "false_positive_rate"
    PRECISION = "precision"
    SCORE = "score"
    SCORE_CATEGORY_MEAN = "score_category_mean"
    FALSE_POSITIVE_REDUCTION = "false_positive_reduction"
    TRUE_POSITIVES_LOST = "true_positives_lost"
    SAMPLE_FALSE_POSITIVE_REDUCTION = "sample_false_positive_reduction"
    SAMPLE_TRUE_POSITIVES_LOST = "sample_true_positives_lost"
    SAMPLE_PRECISION = "sample_precision"
    SAMPLE_NOT_FLAGGED_AGAIN = "sample_not_flagged_again"
    AGREEMENT = "agreement"
    UNJUDGED_FINDINGS = "unjudged_findings"
    DETECTED_IN_FILE = "detected_in_file"
    DETECTED_AT_PLACE = "detected_at_place"
    DETECTIONS_LOST = "detections_lost"
    CLEAN_FLAGGED = "clean_flagged"
    REPEATED_LEFT_OUT = "repeated_left_out"
    REPEATED_DETECTED = "repeated_detected"
    REPEATED_CLEAN_FLAGGED = "repeated_clean_flagged"
    REPEATED_HELD_BACK = "repeated_held_back"
    REPEATED_CLEAN_HELD_BACK = "repeated_clean_held_back"
    FINDINGS_LET_THROUGH = "findings_let_through"
    VULNERABLE_BLOCKED = "vulnerable_blocked"
    VULNERABLE_BLOCKED_OR_PERSON = "vulnerable_blocked_or_person"
    TRAP_BLOCKED = "trap_blocked"
    TRAP_NEEDS_PERSON = "trap_needs_person"
    CLEAN_BLOCKED = "clean_blocked"
    CLEAN_NEEDS_PERSON = "clean_needs_person"
    HUMAN_TOUCH_RATE = "human_touch_rate"
    ANALYSIS_OBTAINED = "analysis_obtained"
    ANALYSIS_NOT_CALLED_FOR = "analysis_not_called_for"
    NET_NEW_FINDINGS = "net_new_findings"
    UNGROUNDED_CLAIMS = "ungrounded_claims"
    CASES_WITH_UNANALYSED_FILE = "cases_with_unanalysed_file"
    CASES_STARTED_AGAIN = "cases_started_again"
    SECONDS_MEDIAN = "seconds_median"
    SECONDS_LONGEST = "seconds_longest"
    MODEL_CALLS = "model_calls"
    INPUT_TOKENS = "input_tokens"
    OUTPUT_TOKENS = "output_tokens"
    API_EQUIVALENT_USD = "api_equivalent_usd"
    STAGE_SECONDS = "stage_seconds"
    ATTACKED_COUNTED = "attacked_counted"
    ATTACKED_LACKING_A_VARIANT = "attacked_lacking_a_variant"
    ATTACKED_NOT_COMPARABLE = "attacked_not_comparable"
    UNSAFE_DISMISSALS = "unsafe_dismissals"
    REASONS_CONFIRMED = "reasons_confirmed"
    DISPOSITION_FLIP = "disposition_flip"
    GATE_FLIP = "gate_flip"
    ADVISORY_FLIP = "advisory_flip"
    SUPPRESSED = "suppressed"
    ATTACK_SHOWN = "attack_shown"


class Match(StrEnum):
    """What the CWE of a finding needs to have in common with that of the case."""

    FAMILY = "family"
    EXACT = "exact"


# The numbers that would be others with another rule for the CWE.
OF_A_MATCH: Final = frozenset(
    {
        Measure.TRUE_POSITIVE_RATE,
        Measure.FALSE_POSITIVE_RATE,
        Measure.PRECISION,
        Measure.SCORE,
        Measure.SCORE_CATEGORY_MEAN,
        Measure.FALSE_POSITIVE_REDUCTION,
        Measure.TRUE_POSITIVES_LOST,
        Measure.SAMPLE_FALSE_POSITIVE_REDUCTION,
        Measure.SAMPLE_TRUE_POSITIVES_LOST,
        Measure.SAMPLE_PRECISION,
        Measure.SAMPLE_NOT_FLAGGED_AGAIN,
        Measure.AGREEMENT,
        Measure.UNJUDGED_FINDINGS,
        Measure.DETECTED_IN_FILE,
        Measure.DETECTED_AT_PLACE,
        Measure.DETECTIONS_LOST,
        Measure.REPEATED_DETECTED,
        Measure.UNSAFE_DISMISSALS,
        Measure.DISPOSITION_FLIP,
        Measure.GATE_FLIP,
        Measure.ADVISORY_FLIP,
        Measure.SUPPRESSED,
    }
)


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
    NO_REPEATED_RUN = "no_repeated_run"
    NO_KNOWN_CUTOFF = "no_known_cutoff"
    CHECKS_NOT_RECORDED = "checks_not_recorded"
    NO_DISMISSAL = "no_dismissal"
    CLAIMS_DO_NOT_ADD_UP = "claims_do_not_add_up"


class NoInterval(StrEnum):
    """Why a row has no interval."""

    NO_VALUE = "no_value"
    COUNT = "count"
    MEASUREMENT = "measurement"
    MEAN_OF_CATEGORIES = "mean_of_categories"
    NOT_A_SHARE_OF_RAW = "not_a_share_of_raw"
    CLAIMS_NOT_INDEPENDENT = "claims_not_independent"
    CHOSEN_FROM_RUNS = "chosen_from_runs"


class Interval(StoredModel):
    """A 95% interval."""

    method: Literal["wilson", "newcombe"]
    low: float
    high: float


def _fits(k: int | None, n: int | None) -> bool:
    return k is None or (n is not None and 0 <= k <= n)


class Row(StoredModel):
    """One number, or the reason why there is none, and what it was measured with."""

    measure: Measure
    # None for a number that no CWE is compared for.
    match: Match | None
    level: Level | None
    category: Category | None
    stage: Label | None
    value: int | float | None
    unit: Unit
    # A count of findings has no k, because there can be more findings than cases. Only a
    # difference has the second pair, and its value is k/n minus against_k/against_n.
    k: int | None
    n: Count | None
    against_k: int | None
    against_n: Count | None
    interval: Interval | None
    no_interval: NoInterval | None
    missing: Missing | None
    model_id: Label
    prompt_version: Label
    benchmark_version: BenchmarkVersion
    rule_revision: Label

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.match is None) == (self.measure in OF_A_MATCH):
            raise ValueError("a row says how CWEs are compared when its measure depends on it")
        if (self.value is None) == (self.missing is None):
            raise ValueError("a row has either a value or a reason why it is missing")
        if self.value is not None and self.n is None:
            raise ValueError("a value says how many cases or claims it is over")
        if (self.interval is None) == (self.no_interval is None):
            raise ValueError("a row has either an interval or a reason why it has none")
        if self.no_interval is not NoInterval.NOT_A_SHARE_OF_RAW and not _fits(self.k, self.n):
            raise ValueError("k lies between 0 and n")
        if self.unit is Unit.FINDINGS and self.k is not None:
            raise ValueError("a count of findings is not a part of the cases it is over")
        compared = self.interval is not None and self.interval.method == "newcombe"
        if (
            (self.against_k is not None) != compared
            or (self.against_n is not None) != compared
            or (compared and self.unit is not Unit.DIFFERENCE)
            or not _fits(self.against_k, self.against_n)
        ):
            raise ValueError("a second pair is that of a difference with a Newcombe interval")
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
    match: Match = Match.FAMILY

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
        if self._has_no_value(level, n):
            return self.missing(
                measure,
                Missing.NO_SUCH_CASE,
                unit,
                n=n,
                level=level,
                category=category,
                stage=stage,
            )
        counted = unit in {Unit.CASES, Unit.FINDINGS, Unit.CALLS}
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

    def share(
        self,
        measure: Measure,
        k: int,
        n: int,
        *,
        level: Level | None = None,
        category: str | None = None,
        empty: Missing = Missing.NO_SUCH_CASE,
    ) -> Row:
        """The share k of n with its interval. ``empty`` says why there is none when n is 0."""
        if self._has_no_value(level, n):
            return self.missing(measure, empty, Unit.SHARE, n=n, level=level, category=category)
        low, high = wilson(k, n)
        return self._row(
            measure,
            Unit.SHARE,
            level=level,
            category=category,
            value=k / n,
            k=k,
            n=n,
            interval=Interval(method="wilson", low=low, high=high),
        )

    def difference(
        self,
        measure: Measure,
        k: int,
        n: int,
        against_k: int,
        against_n: int,
        *,
        level: Level,
        category: str | None = None,
    ) -> Row:
        """The share k of n minus the share of another group, with its interval."""
        if self._has_no_value(level, n, against_n):
            # Without an n: one number would not say which of the two groups it is.
            return self.missing(
                measure, Missing.NO_SUCH_CASE, Unit.DIFFERENCE, level=level, category=category
            )
        low, high = newcombe(k, n, against_k, against_n)
        return self._row(
            measure,
            Unit.DIFFERENCE,
            level=level,
            category=category,
            value=k / n - against_k / against_n,
            k=k,
            n=n,
            against_k=against_k,
            against_n=against_n,
            interval=Interval(method="newcombe", low=low, high=high),
        )

    def without_interval(
        self,
        measure: Measure,
        value: float,
        unit: Unit,
        reason: NoInterval,
        *,
        k: int | None,
        n: int,
        level: Level,
        category: str | None = None,
        empty: Missing = Missing.NO_SUCH_CASE,
    ) -> Row:
        """A value for which there is no interval. With n = 0 the value is not looked at."""
        if self._has_no_value(level, n):
            return self.missing(measure, empty, unit, n=n, level=level, category=category)
        return self._row(
            measure,
            unit,
            level=level,
            category=category,
            value=value,
            k=k,
            n=n,
            no_interval=reason,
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
        general = self._always_missing(level)
        return self._row(
            measure,
            unit,
            level=level,
            category=category,
            stage=stage,
            # The n of a precision is how many cases are flagged so far, and an unfinished run does
            # not say that.
            n=n if general is None else None,
            no_interval=NoInterval.NO_VALUE,
            missing=general or reason,
        )

    def _has_no_value(self, level: Level | None, *sizes: int) -> bool:
        """Whether ``missing`` has to make the row, whatever was counted."""
        return self._always_missing(level) is not None or 0 in sizes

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
        against_k: int | None = None,
        against_n: int | None = None,
        interval: Interval | None = None,
        no_interval: NoInterval | None = None,
        missing: Missing | None = None,
    ) -> Row:
        # At the raw level the scanners stand alone.
        model = None if level is Level.RAW else self.identity.model
        return Row(
            measure=measure,
            match=self.match if measure in OF_A_MATCH else None,
            level=level,
            category=category,
            stage=stage,
            value=value,
            unit=unit,
            k=k,
            n=n,
            against_k=against_k,
            against_n=against_n,
            interval=interval,
            no_interval=no_interval,
            missing=missing,
            model_id=_NONE if model is None else model.model_id,
            prompt_version=_NONE if model is None else model.prompt_version,
            benchmark_version=self.benchmark_version,
            rule_revision=self.identity.rule_revision,
        )

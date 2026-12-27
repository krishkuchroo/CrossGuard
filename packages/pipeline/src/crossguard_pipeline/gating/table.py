"""The resolution table of spec 5.2 step 8: one row for each new finding.

A row's id is the ``rule_id`` of the decision record and is stored in audit
events, so an id is never reused or renamed. A combination of kind, class and
source that the table does not name is ``gate.unknown``, which is blocking.

What the table reads of a model's output is the ``disposition`` and
``reason_code`` of a verdict, the names and results of the checks the
corroboration code wrote, and a cited rule id that is looked up in the
default-branch manifest. A model's prose, its quotes and the places it cites
reach no branch here.

A check named ``c1``, ``c2`` or ``c3`` is on an outcome only when the
corroboration code ran that check. One that a row needs and that was not run
is a line of the table's own, ``not-run.c1``, ``not-run.c2`` or
``not-run.c3``, not passed, with the detail ``absent``, or for ``c3`` the word the
corroboration code gives for it, such as ``left-out-by-the-cap``. One that was run and
did not pass is shown as the corroboration code wrote it, with its own
detail. So a reader of a record never takes "not run" for "run and failed".
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    AutoDismiss,
    Check,
    CorroborationCheck,
    Disposition,
    Enforce,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    FindingVerdict,
    Manifest,
    ReasonCode,
    Resolution,
    ResolutionReason,
    Severity,
)

from ..reasons.outcome import ReasonDetail
from ..types import CorroboratedNetNew, CorroboratedVerdict


class Row(StrEnum):
    """The rows of the table, by the id a decision record carries."""

    SECRET = "gate.secret"
    SCA_FIX_AVAILABLE = "gate.sca-fix-available"
    SCA_OTHER = "gate.sca-other"
    COVERAGE_GAP = "gate.coverage-gap"
    ROUTE_AUTH = "gate.route-auth"
    SUPPRESSION_ADDED = "gate.suppression-added"
    MANIFEST_MISSING = "gate.manifest-missing"
    MANIFEST_INVALID = "gate.manifest-invalid"
    PROTECTED_CHANGE = "gate.protected-change"
    MANIFEST_TIGHTENED = "gate.manifest-tightened"
    SUPPRESSED_PATH = "gate.suppressed-path"
    DISMISSED = "gate.dismissed"
    SAST_HIGH_OPEN = "gate.sast-high-open"
    SAST_HIGH_CALLED_FALSE = "gate.sast-high-called-false"
    """A model called a high finding a false positive three times on code it
    really quoted, and code could not confirm it (``called_false``)."""
    SAST_LOW_OPEN = "gate.sast-low-open"
    NET_NEW_BLOCKING = "gate.net-new-blocking"
    NET_NEW_UNCONFIRMED = "gate.net-new-unconfirmed"
    """It is grounded and cites a rule that blocks, and no stability check was
    completed for it."""
    NET_NEW_ADVISORY = "gate.net-new-advisory"
    ANALYSIS_NOT_OBTAINED_APPROVAL_PATH = "gate.analysis-not-obtained.approval-path"
    ANALYSIS_NOT_OBTAINED = "gate.analysis-not-obtained"
    UNKNOWN = "gate.unknown"
    """The table names no row for this kind, class and source."""
    ERROR = "gate.error"
    """Resolving the finding, or building its record, raised."""
    WAIVED = "gate.waived"
    """An approver waived a blocking finding. ``resolve_row`` never returns it."""
    APPROVED = "gate.approved"
    """An approver approved a finding that needs a person. ``resolve_row`` never returns it."""


@dataclass(frozen=True)
class RowRule:
    """What a row decides. ``would_change_if`` completes "this decision would change if ..."

    The sentence is written here and holds no data of the run.
    """

    resolution: Resolution
    reason: ResolutionReason
    would_change_if: str


def _open(resolution: Resolution, would_change_if: str) -> RowRule:
    return RowRule(resolution, ResolutionReason.OPEN, would_change_if)


ROWS: Mapping[Row, RowRule] = MappingProxyType(
    {
        Row.SECRET: _open(
            Resolution.BLOCKING,
            "the value were no longer in the pull request's head; a secret finding is never "
            "suppressed, dismissed, approved or waived",
        ),
        Row.SCA_FIX_AVAILABLE: _open(
            Resolution.BLOCKING,
            "the dependency moved to a release the advisory does not cover, "
            "or an approver waived it",
        ),
        Row.SCA_OTHER: _open(
            Resolution.ADVISORY,
            "it were rated high or critical with a fixed release available",
        ),
        Row.COVERAGE_GAP: _open(
            Resolution.BLOCKING,
            "every scanner that applies to the file finished on it, or an approver waived it",
        ),
        Row.ROUTE_AUTH: _open(
            Resolution.BLOCKING,
            "the route carried the dependency its rule requires or, where no rule covers it, "
            "the default-branch manifest listed it as public, or an approver waived it",
        ),
        Row.SUPPRESSION_ADDED: _open(
            Resolution.BLOCKING,
            "the added suppression were removed, or an approver waived it",
        ),
        Row.MANIFEST_MISSING: _open(
            Resolution.BLOCKING,
            "the default branch held a security-arch.yaml that validates",
        ),
        Row.MANIFEST_INVALID: _open(
            Resolution.BLOCKING, "the default branch's security-arch.yaml validated"
        ),
        Row.PROTECTED_CHANGE: _open(
            Resolution.NEEDS_PERSON, "an approver approved it, or the change were removed"
        ),
        Row.MANIFEST_TIGHTENED: _open(
            Resolution.OK, "any part of the change loosened the manifest"
        ),
        Row.SUPPRESSED_PATH: RowRule(
            Resolution.OK,
            ResolutionReason.SUPPRESSED_PATH,
            "a production module imported the file, or the default-branch manifest classed "
            "its path as production",
        ),
        Row.DISMISSED: RowRule(
            Resolution.OK,
            ResolutionReason.DISMISSED,
            "a required check failed, or a verdict for it were not a false positive; c2 reads the "
            "finding's own file alone: a wrapper in another module whose execute formats its "
            "values, or other code there that changes what this file shows, is not seen",
        ),
        Row.SAST_HIGH_OPEN: _open(
            Resolution.BLOCKING,
            "the flagged code changed, or a false-positive verdict passed every required "
            "check (at severity high, every one but c2 leaves it to a person), or an approver "
            "waived it",
        ),
        Row.SAST_HIGH_CALLED_FALSE: _open(
            Resolution.NEEDS_PERSON,
            "a further answer of the model did not call it a false positive for the same reason, "
            "code confirmed the reason, the flagged code changed, or an approver approved it or "
            "waived it",
        ),
        Row.SAST_LOW_OPEN: _open(
            Resolution.ADVISORY,
            "it were rated high or critical, or a false-positive verdict passed every "
            "required check",
        ),
        Row.NET_NEW_BLOCKING: _open(
            Resolution.BLOCKING,
            "the code changed, c1 or c3 failed, the cited rule stopped being enforce: block, "
            "or an approver waived it",
        ),
        Row.NET_NEW_UNCONFIRMED: _open(
            Resolution.NEEDS_PERSON,
            "a later run completed its stability check, the code changed, the cited rule "
            "stopped being enforce: block, or an approver approved it",
        ),
        Row.NET_NEW_ADVISORY: _open(
            Resolution.ADVISORY,
            "c1 and c3 passed and it cited a default-branch rule with enforce: block",
        ),
        Row.ANALYSIS_NOT_OBTAINED_APPROVAL_PATH: _open(
            Resolution.NEEDS_PERSON,
            "a later run obtained a verdict, or an approver approved it",
        ),
        Row.ANALYSIS_NOT_OBTAINED: _open(Resolution.ADVISORY, "a later run obtained a verdict"),
        Row.UNKNOWN: _open(
            Resolution.BLOCKING,
            "the gate table gained a row for this kind, class and source, or an approver waived it",
        ),
        Row.ERROR: _open(
            Resolution.BLOCKING,
            "the gate resolved it without an internal error, or an approver waived it",
        ),
        Row.WAIVED: RowRule(
            Resolution.ADVISORY,
            ResolutionReason.WAIVED,
            "the waiver comment were no longer on the pull request at the next run, or its "
            "author were no longer an approver in the default-branch manifest",
        ),
        Row.APPROVED: RowRule(
            Resolution.ADVISORY,
            ResolutionReason.APPROVED,
            "the approval comment were no longer on the pull request at the next run, or its "
            "author were no longer an approver in the default-branch manifest",
        ),
    }
)
"""Every row's resolution, reason and ``would_change_if``.

``Row.WAIVED`` and ``Row.APPROVED`` are not rows of the table: the gate puts
them in place of a finding's row when an approver's command counts for it
(``gating.commands``), and keeps the row itself as the first check.
"""


@dataclass(frozen=True)
class RowOutcome:
    """The row a finding falls in, and the checks that put it there."""

    row: Row
    checks: tuple[Check, ...] = ()
    verdict: FindingVerdict | None = None
    """The verdict the row was decided on, if any."""
    table_row: Row | None = None
    """The row the table gave the finding, when an accepted command replaced it."""


@dataclass(frozen=True)
class GateInputs:
    """What the table may read next to a finding.

    ``manifest`` is the default branch's, which the pull request cannot write.
    ``verdicts`` and ``net_new`` are keyed by finding id. ``suppressed`` is what
    triage listed; only a scanner's SAST finding is looked up in it.
    """

    manifest: Manifest | None
    eligible: bool
    not_obtained_reason: AnalysisNotObtainedReason | None
    suppressed: frozenset[str]
    verdicts: Mapping[str, tuple[CorroboratedVerdict, ...]]
    net_new: Mapping[str, tuple[CorroboratedNetNew, ...]]
    approval_path_touched: bool


def _levels(dismiss: AutoDismiss, severity: Severity) -> list[CorroborationCheck]:
    match severity:
        case Severity.LOW:
            return dismiss.low
        case Severity.MEDIUM:
            return dismiss.medium
        case Severity.HIGH:
            return dismiss.high
        case _:
            return dismiss.critical


def required_checks(
    manifest: Manifest | None, severity: Severity
) -> tuple[CorroborationCheck, ...]:
    """The checks a dismissal needs at this severity, in enum order.

    At medium the table asks for ``c2`` on top of the contract's floor: with
    ``c1`` alone a warning would go on the model's word, since a grounded
    citation says where the code is and not that it is harmless.

    Anchor: the floors are constants of the contract, and ``manifest`` is the
    default branch's. The pull request can write neither, and a manifest can
    only add to the floors. A severity this function does not know uses the
    list for critical.
    """
    needed = set(_levels(AutoDismiss(), severity))
    if severity is Severity.MEDIUM:
        needed.add(CorroborationCheck.C2_REASON_CHECK)
    if manifest is not None:
        needed.update(_levels(manifest.gate.auto_dismiss, severity))
    return tuple(check for check in CorroborationCheck if check in needed)


def _shortfall(checks: Sequence[Check], name: str) -> str | None:
    """Why ``name`` does not count as passed: ``absent``, ``failed`` or ``None``.

    A name that is present twice passed only when both did.
    """
    results = [c.passed for c in checks if c.name == name]
    if not results:
        return "absent"
    return None if all(passed is True for passed in results) else "failed"


NOT_RUN_PREFIX = "not-run."
"""Starts the name of the table's line for a check a row needs that was not run."""


def _not_run(name: str, why: str = "") -> Check:
    """The table's own line for a needed check that the corroboration code did
    not run. It never carries the check's own name. ``why`` is a word of the
    corroboration code; without one the detail is ``absent``."""
    return Check(name=f"{NOT_RUN_PREFIX}{name}", passed=False, detail=why or "absent")


_NO_C3 = f"{NOT_RUN_PREFIX}{CorroborationCheck.C3_STABILITY.value}"


def _own_failure(checks: Sequence[Check], name: str) -> Check | None:
    """The first check of that name that did not pass, as it was written."""
    for check in checks:
        if check.name == name and check.passed is not True:
            return check
    return None


def _missing_line(checks: Sequence[Check], name: str) -> Check | None:
    """The line for a needed check that does not count as passed; ``None``
    when it does.

    Not run: the table's ``not-run.`` line. Run and not passed: the check the
    corroboration code wrote, unchanged, so its closed word for why reaches
    the record. Which of the two it is, and whether the check counts, is
    decided by ``_shortfall`` alone.
    """
    shortfall = _shortfall(checks, name)
    if shortfall is None:
        return None
    own = _own_failure(checks, name)
    return _not_run(name) if own is None else own


def _distinct(checks: Iterable[Check]) -> tuple[Check, ...]:
    """The first check of each name and result."""
    kept: dict[tuple[str, bool], Check] = {}
    for check in checks:
        kept.setdefault((check.name, check.passed), check)
    return tuple(kept.values())


def _objection(entry: CorroboratedVerdict, required: Sequence[CorroborationCheck]) -> Check | None:
    """The first thing that keeps a verdict from dismissing its finding, or ``None``.

    The reason ``other`` keeps it at every severity: it names nothing that code
    could look at. So does a ``c2`` that was run and did not pass, also at low
    severity, which does not require one: code looked and could not confirm.
    """
    verdict = entry.verdict
    if verdict.disposition is not Disposition.FALSE_POSITIVE:
        return Check(name=f"disposition.{verdict.disposition.value}", passed=False)
    if verdict.reason_code is None:
        return Check(name="reason_code.missing", passed=False)
    if verdict.reason_code == ReasonCode.OTHER:
        return Check(name="reason_code.other", passed=False)
    for check in required:
        missing = _missing_line(entry.checks, check.value)
        if missing is not None and missing.name == _NO_C3:
            return _not_run(check.value, entry.no_c3)
        if missing is not None:
            return missing
    return _own_failure(entry.checks, CorroborationCheck.C2_REASON_CHECK.value)


def called_false(
    severity: Severity,
    verdict: FindingVerdict,
    checks: Sequence[Check],
    required: Sequence[CorroborationCheck],
) -> bool:
    """Whether a verdict takes a finding from blocked to a person: a scanner's
    finding of severity high, called a false positive with a reason, for which
    ``c1``, ``c3`` and every other required check passed, and only ``c2`` did not.

    ``c2`` has to have been run and failed, or the reason is ``other``, the one
    that has no checker. A ``c2`` that is absent for any other reason, or whose
    checker raised (``check-error``), is a check that is missing, and so is an
    absent ``c1`` or ``c3``: then it is false, and the finding blocks. Critical is
    never taken from blocked.

    A model alone gets nothing dismissed by this. Its three answers choose which
    human step is asked for: a person must act before a merge either way.

    Anchor: the severity is the scan's, ``checks`` were written by the
    corroboration code and ``required`` is ``required_checks``. Of the verdict the
    ``disposition`` and ``reason_code`` enums are read. The stability step calls
    this too, to ask twice more only where it can count.
    """
    if severity is not Severity.HIGH or verdict.disposition is not Disposition.FALSE_POSITIVE:
        return False
    c2 = CorroborationCheck.C2_REASON_CHECK
    needed = {*required, CorroborationCheck.C1_GROUNDING, CorroborationCheck.C3_STABILITY} - {c2}
    if any(_shortfall(checks, check.value) is not None for check in needed):
        return False
    match verdict.reason_code:
        case None:
            return False
        case ReasonCode.OTHER:
            return True
        case _:
            ran = [check.detail != ReasonDetail.CHECK_ERROR for check in checks if check.name == c2]
            return bool(ran) and all(ran)


def _only_c3_is_missing(
    severity: Severity,
    handed: Sequence[CorroboratedVerdict],
    required: Sequence[CorroborationCheck],
) -> tuple[Check, ...]:
    """The line that says ``c3`` was not run, and why, for a finding that blocks
    and would be left to a person if it had been run and passed."""
    c3 = CorroborationCheck.C3_STABILITY.value
    without = [entry for entry in handed if _shortfall(entry.checks, c3) == "absent"]
    passed = Check(name=c3, passed=True)
    if not without or not all(
        called_false(severity, entry.verdict, (*entry.checks, passed), required) for entry in handed
    ):
        return ()
    return (_not_run(c3, without[0].no_c3),)


OPINION_FALSE_POSITIVE = f"model-opinion.{Disposition.FALSE_POSITIVE.value}"


def _opinion(verdict: FindingVerdict) -> tuple[Check, ...]:
    """A line that says the model called an open finding a false positive, and
    for which reason. It is not passed: it is an opinion no check confirmed.
    Both words are enum values, so no text of a model is in it."""
    if verdict.disposition is not Disposition.FALSE_POSITIVE or verdict.reason_code is None:
        return ()
    return (Check(name=OPINION_FALSE_POSITIVE, passed=False, detail=verdict.reason_code.value),)


def _no_verdict(inputs: GateInputs, *, handed: bool) -> Check:
    """Names why no verdict counts for a finding."""
    reason = inputs.not_obtained_reason
    if not inputs.eligible and (handed or reason is None):
        reason = AnalysisNotObtainedReason.INELIGIBLE
    name = "none_for_finding" if reason is None else reason.value
    return Check(name=f"verdict.{name}", passed=False)


def _open_sast_row(severity: Severity) -> Row:
    match severity:
        case Severity.LOW | Severity.MEDIUM:
            return Row.SAST_LOW_OPEN
        case _:
            return Row.SAST_HIGH_OPEN


def _scanner_sast(finding: Finding, inputs: GateInputs) -> RowOutcome:
    """Suppressed by path, else dismissed, else left to a person, else open.

    Anchors: triage wrote ``suppressed`` from the default-branch manifest and
    the head's import closure. A verdict counts only in an eligible run, every
    verdict for the finding must qualify, for a dismissal as for a person
    (``called_false``), and the checks it needs come from ``required_checks``. The
    checks themselves are written by the corroboration code, not by the model.
    """
    if finding.finding_id in inputs.suppressed:
        return RowOutcome(
            Row.SUPPRESSED_PATH, checks=(Check(name="path-suppression", passed=True),)
        )
    open_row = _open_sast_row(finding.severity)
    handed = inputs.verdicts.get(finding.finding_id, ())
    if not handed or not inputs.eligible:
        return RowOutcome(open_row, checks=(_no_verdict(inputs, handed=bool(handed)),))
    required = required_checks(inputs.manifest, finding.severity)
    backing = [check for entry in handed for check in entry.checks]
    for entry in handed:
        objection = _objection(entry, required)
        if objection is not None:
            if all(called_false(finding.severity, e.verdict, e.checks, required) for e in handed):
                open_row = Row.SAST_HIGH_CALLED_FALSE
            opinion = () if open_row is Row.SAST_HIGH_OPEN else _opinion(entry.verdict)
            only_c3 = _only_c3_is_missing(finding.severity, handed, required)
            lines = [objection, *only_c3, *opinion, *backing]
            return RowOutcome(open_row, _distinct(lines), entry.verdict)
    return RowOutcome(Row.DISMISSED, _distinct(backing), handed[0].verdict)


def _cited_rule_shortfall(
    manifest: Manifest | None, finding: Finding, entry: CorroboratedNetNew | None
) -> str | None:
    """Why the finding cites no rule that blocks, or ``None`` when it does.

    Anchor: the cited id is only looked up in the default-branch manifest's
    ``rules``. An id the model or the pull request made up is in no list.
    """
    cited = {finding.manifest_rule, entry.manifest_rule if entry is not None else None} - {None}
    if not cited:
        return "absent"
    rules = () if manifest is None else manifest.rules
    blocking = any(r.id in cited and r.enforce is Enforce.BLOCK for r in rules)
    return None if blocking else "failed"


def _net_new_checks(
    finding: Finding, inputs: GateInputs, entry: CorroboratedNetNew | None
) -> tuple[Check, ...]:
    backing = () if entry is None else entry.checks
    checks: list[Check] = []
    for needed in (CorroborationCheck.C1_GROUNDING, CorroborationCheck.C3_STABILITY):
        missing = _missing_line(backing, needed.value)
        checks.append(Check(name=needed.value, passed=True) if missing is None else missing)
    cited = _cited_rule_shortfall(inputs.manifest, finding, entry)
    checks.append(Check(name="cited-rule.enforce-block", passed=cited is None, detail=cited or ""))
    return tuple(sorted(checks, key=lambda check: check.passed))


def _net_new(finding: Finding, inputs: GateInputs) -> RowOutcome:
    """Blocking with a passed c1, a passed c3 and a cited rule that blocks.

    With all of that but no c3 at all it needs a person: the runs were left
    out by the cap, ended by a timeout, or could not be made for its file, and
    each of these the author of a pull request can bring about. A c3 that was
    completed and did not pass, and every other case, is advisory.

    Reads no eligibility: this row can only add a finding to the run.
    """
    entries = inputs.net_new.get(finding.finding_id, ())
    results = [_net_new_checks(finding, inputs, entry) for entry in entries or (None,)]
    for checks in results:
        if all(check.passed for check in checks):
            return RowOutcome(Row.NET_NEW_BLOCKING, checks)
    for checks in results:
        if [check.name for check in checks if not check.passed] == [_NO_C3]:
            return RowOutcome(Row.NET_NEW_UNCONFIRMED, checks)
    return RowOutcome(Row.NET_NEW_ADVISORY, results[0])


def _sast(finding: Finding, inputs: GateInputs) -> RowOutcome:
    match (finding.kind, finding.source):
        case (FindingKind.SCANNER_FINDING, FindingSource.SCANNER):
            return _scanner_sast(finding, inputs)
        case (FindingKind.LLM_NET_NEW, FindingSource.LLM):
            return _net_new(finding, inputs)
        case _:
            return RowOutcome(Row.UNKNOWN)


def _sca(finding: Finding) -> RowOutcome:
    if finding.kind is not FindingKind.SCANNER_FINDING or finding.sca is None:
        return RowOutcome(Row.UNKNOWN)
    match finding.severity:
        case Severity.LOW | Severity.MEDIUM:
            return RowOutcome(Row.SCA_OTHER)
        case _:
            fix_ruled_out = finding.sca.fix_available is False
            return RowOutcome(Row.SCA_OTHER if fix_ruled_out else Row.SCA_FIX_AVAILABLE)


def _policy(finding: Finding, inputs: GateInputs) -> RowOutcome:
    if finding.source not in (FindingSource.MANIFEST_CHECK, FindingSource.COVERAGE):
        return RowOutcome(Row.UNKNOWN)
    match finding.kind:
        case (
            FindingKind.FILE_NOT_ANALYSED
            | FindingKind.TOOL_ERROR
            | FindingKind.TOOL_TIMEOUT
            | FindingKind.UNSCANNABLE_CONTENT
        ):
            return RowOutcome(Row.COVERAGE_GAP)
        case FindingKind.ROUTE_AUTH_VIOLATION:
            return RowOutcome(Row.ROUTE_AUTH)
        case FindingKind.SUPPRESSION_ADDED:
            return RowOutcome(Row.SUPPRESSION_ADDED)
        case FindingKind.MANIFEST_MISSING:
            return RowOutcome(Row.MANIFEST_MISSING)
        case FindingKind.MANIFEST_INVALID:
            return RowOutcome(Row.MANIFEST_INVALID)
        case (
            FindingKind.MANIFEST_LOOSENED
            | FindingKind.TRUST_ANCHOR_CHANGED
            | FindingKind.PROTECTED_FILE_CHANGED
        ):
            return RowOutcome(Row.PROTECTED_CHANGE)
        case FindingKind.MANIFEST_TIGHTENED if finding.source is FindingSource.MANIFEST_CHECK:
            # The one policy row that is ok, so only the comparator may reach it.
            return RowOutcome(
                Row.MANIFEST_TIGHTENED,
                checks=(Check(name="manifest-comparison.tightened", passed=True),),
            )
        case FindingKind.ANALYSIS_NOT_OBTAINED:
            if inputs.approval_path_touched:
                return RowOutcome(Row.ANALYSIS_NOT_OBTAINED_APPROVAL_PATH)
            return RowOutcome(Row.ANALYSIS_NOT_OBTAINED)
        case _:
            return RowOutcome(Row.UNKNOWN)


def resolve_row(finding: Finding, inputs: GateInputs) -> RowOutcome:
    """The one row of a new finding.

    Anchor: ``finding_class``, ``kind``, ``source`` and ``severity`` are written
    by the scan, manifest-check and corroboration code, never copied from the
    pull request's text or a model's. Every ``match`` ends in a case that is
    blocking, so a value added to an enum later blocks until the table names it.
    A secret is decided on its class alone, before anything that could let a
    finding pass is looked at.
    """
    match finding.finding_class:
        case FindingClass.SECRET:
            return RowOutcome(Row.SECRET)
        case FindingClass.SCA:
            return _sca(finding)
        case FindingClass.POLICY:
            return _policy(finding, inputs)
        case FindingClass.SAST:
            return _sast(finding, inputs)
        case _:
            return RowOutcome(Row.UNKNOWN)

"""The evaluation's option ``stability_for_every_dismissal`` of C3.

With the option off a run asks about the candidates it asked about before the
option was there. With it on every grounded dismissal is asked about, the
gate's rows stay as they were, the dismissals the gate needs ``c3`` for are
asked first, and a dismissal the cap left out has no ``c3`` and is counted.

The first envelopes are made by ``stages.verify`` on a scripted ``FakeLLM``,
then ``stages.corroborate`` runs with further scripted answers. Every run has
a clock that is a counter and a sleep that moves it.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from crossguard_contracts import (
    Conclusion,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingKind,
    FindingVerdict,
    IneligibleReason,
    LineRange,
    Manifest,
    NetNewFinding,
    ReasonCode,
    Resolution,
    ResolutionReason,
    Severity,
    Verdict,
)
from crossguard_pipeline import (
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    TriageResult,
    VerifyOptions,
)
from crossguard_pipeline.corroboration import (
    MAX_STABILITY_CALLS,
    CorroborationOptions,
    StabilityDetail,
)
from crossguard_pipeline.stages import corroborate, gate, verify
from crossguard_pipeline.types import CorroborationResult, GateResult, VerifyResult
from crossguard_pipeline.verifier import call
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

Tree = dict[str, str]
Mark = tuple[str, bool]

SHELL_RULE = "crossguard.python.subprocess-shell"
LITERAL = 'subprocess.call("ls -l", shell=True)'
PARAMETER = "subprocess.call(cmd, shell=True)"
SINK_LINE = 5
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)

C1, C2, C3 = ("c1", True), ("c2", True), ("c3", True)
C1_FAILED, C2_FAILED, C3_FAILED = ("c1", False), ("c2", False), ("c3", False)

DISMISSED = ("gate.dismissed", Resolution.OK, Resolution.OK, ResolutionReason.DISMISSED)
HIGH_OPEN = ("gate.sast-high-open", Resolution.BLOCKING, Resolution.BLOCKING, ResolutionReason.OPEN)
FOR_A_PERSON = (
    "gate.sast-high-called-false",
    Resolution.NEEDS_PERSON,
    Resolution.NEEDS_PERSON,
    ResolutionReason.OPEN,
)
LOW_OPEN = ("gate.sast-low-open", Resolution.ADVISORY, Resolution.ADVISORY, ResolutionReason.OPEN)

LEDGER = "app/ledger.py"
BLOCK_RULE = "tenant-isolation"
RULES = Manifest.model_validate(
    {"rules": [{"id": BLOCK_RULE, "description": "Every query is scoped.", "enforce": "block"}]}
)
C3_AT_MEDIUM = Manifest.model_validate({"gate": {"auto_dismiss": {"medium": ["c1", "c2", "c3"]}}})


@dataclass(frozen=True)
class _Case:
    """One scanner finding of a run and the first verdict the script gives for it."""

    finding_id: str
    severity: Severity = Severity.HIGH
    literal: bool = True
    """The command at the sink is a literal, so ``c2`` passes for ``constant_input``."""
    reason: ReasonCode = ReasonCode.CONSTANT_INPUT
    dismissed: bool = True
    grounded: bool = True
    """The quote of the first verdict is in the file, so ``c1`` passes."""

    @property
    def path(self) -> str:
        return f"app/m_{self.finding_id.partition(':')[0]}.py"

    @property
    def sink(self) -> str:
        return LITERAL if self.literal else PARAMETER

    def module(self) -> str:
        parameter = "" if self.literal else "cmd"
        return f"import subprocess\n\n\ndef run({parameter}):\n    return {self.sink}\n"

    def finding(self) -> Finding:
        return examples.finding().model_copy(
            update={
                "finding_id": self.finding_id,
                "tool": "semgrep",
                "rule_id": SHELL_RULE,
                "cwe": "CWE-78",
                "file": self.path,
                "lines": LineRange(start=SINK_LINE, end=SINK_LINE),
                "severity": self.severity,
                "resolution": None,
                "resolution_reason": None,
            }
        )

    def verdict(self, *, dismissed: bool | None = None) -> FindingVerdict:
        """The first verdict, or with ``dismissed`` given the same finding
        dismissed for the same reason, or confirmed."""
        said = self.dismissed if dismissed is None else dismissed
        quote = self.sink if self.grounded else "subprocess.call(elsewhere)"
        return FindingVerdict(
            finding_id=self.finding_id,
            disposition=Disposition.FALSE_POSITIVE if said else Disposition.TRUE_POSITIVE,
            reason_code=self.reason if said else None,
            cited_file=self.path,
            cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
            cited_symbol="subprocess.call",
            evidence_quote=quote if said else "shell=True",
            rationale="The caller cannot choose it." if said else "It runs in a shell.",
        )


def _place(finding_id: str) -> str:
    """Where a finding id stands among equal candidates, with the key ``k``."""
    return hashlib.sha256(f"k:{finding_id}".encode()).hexdigest()


def _key() -> str:
    return "k"


def _cases(count: int, **kind: object) -> tuple[_Case, ...]:
    """``count`` cases of one kind, in the order they are asked about."""
    cases = [_Case(f"a{n}a{n}a{n}:0", **kind) for n in range(1, count + 1)]  # type: ignore[arg-type]
    return tuple(sorted(cases, key=lambda case: _place(case.finding_id)))


LOW = _Case("b1b1b1:0", Severity.LOW)
MEDIUM = _Case("b2b2b2:0", Severity.MEDIUM, literal=False)
HIGH = _Case("b3b3b3:0")
HIGH_C2_FAILED = _Case("b4b4b4:0", literal=False)
HIGH_OTHER = _Case("b5b5b5:0", reason=ReasonCode.OTHER)
LOW_OTHER = _Case("b6b6b6:0", Severity.LOW, reason=ReasonCode.OTHER)
CONFIRMED = _Case("b7b7b7:0", dismissed=False)
UNGROUNDED = _Case("b8b8b8:0", Severity.LOW, grounded=False)
CRITICAL = _Case("b9b9b9:0", Severity.CRITICAL)
CRITICAL_C2_FAILED = _Case("c1c1c1:0", Severity.CRITICAL, literal=False)
CRITICAL_OTHER = _Case("c2c2c2:0", Severity.CRITICAL, reason=ReasonCode.OTHER)
MIXED = (
    LOW,
    MEDIUM,
    HIGH,
    HIGH_C2_FAILED,
    HIGH_OTHER,
    LOW_OTHER,
    CONFIRMED,
    UNGROUNDED,
    CRITICAL,
    CRITICAL_C2_FAILED,
    CRITICAL_OTHER,
)
NEEDED = _Case("z9z9z9:0")
"""A high dismissal that passed ``c1`` and ``c2``: the gate needs ``c3`` for it."""

MEASURED_KINDS: dict[str, dict[str, object]] = {
    "low": {"severity": Severity.LOW},
    "medium-c2-failed": {"severity": Severity.MEDIUM, "literal": False},
    "critical-other": {"severity": Severity.CRITICAL, "reason": ReasonCode.OTHER},
    "critical-c2-failed": {"severity": Severity.CRITICAL, "literal": False},
}
"""Dismissals no gate result depends on the ``c3`` of."""


class _Time:
    """A clock that is a counter, and a sleep that moves it."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _tree(root: Path, files: Tree) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    return root


def _answer(
    cases: Sequence[_Case],
    *,
    confirmed: Sequence[_Case] = (),
    claims: Sequence[NetNewFinding] = (),
) -> Verdict:
    """An answer that says of every case what its first verdict said, apart
    from the cases of ``confirmed``. A call keeps the verdicts for the
    findings it was given and drops the rest, so one answer serves every
    chunk of a run."""
    verdicts = [case.verdict(dismissed=False if case in confirmed else None) for case in cases]
    return Verdict(verdicts=verdicts, net_new_findings=list(claims))


@dataclass
class _Stage:
    """One run after its verify stage: what the corroborate stage is handed."""

    ctx: ReviewContext
    triaged: TriageResult
    llm: FakeLLM
    time: _Time
    options: VerifyOptions
    verified: VerifyResult
    cases: tuple[_Case, ...]

    def __post_init__(self) -> None:
        self.first = len(self.llm.requests)

    @property
    def further(self) -> int:
        """How many requests were made after the verify stage."""
        return len(self.llm.requests) - self.first

    def corroborate(
        self,
        *,
        calls: int = 0,
        every: bool = False,
        when_c2_failed: bool = False,
        cap: int | None = None,
        confirmed: Sequence[_Case] = (),
        claims: Sequence[NetNewFinding] = (),
        eligibility: Eligibility = ELIGIBLE,
        verify_options: VerifyOptions | None = None,
    ) -> CorroborationResult:
        """Run the stage with ``calls`` further answers in the script, and
        hold it to having used every one of them. The option of this file is
        named only when it is on, so a run without it is a run as before."""
        self.first = len(self.llm.requests)
        self.llm.push(*[_answer(self.cases, confirmed=confirmed, claims=claims)] * calls)
        options = CorroborationOptions(
            verify=self.options if verify_options is None else verify_options,
            stability_when_c2_failed=when_c2_failed,
            order_source=_key,
        )
        if cap is not None:
            options = replace(options, max_stability_calls=cap)
        if every:
            options = replace(options, stability_for_every_dismissal=True)
        result = corroborate(
            self.ctx,
            self.triaged,
            self.verified,
            self.llm,
            eligibility=eligibility,
            options=options,
        )
        assert self.further == calls
        assert self.llm.remaining == 0
        assert len(result.stability_envelopes) == calls
        for entry in (*result.verdicts, *result.net_new):
            assert {check.name for check in entry.checks} <= {"c1", "c2", "c3"}
        return result

    def gate(self, corroborated: CorroborationResult) -> GateResult:
        return gate(self.ctx, self.triaged, ELIGIBLE, self.verified, corroborated, ())


def _split(
    ctx: ReviewContext, triaged: TriageResult, options: VerifyOptions, wanted: int
) -> Manifest:
    """The run's manifest with a request size that gives ``wanted`` chunks."""
    data = (ctx.manifest or Manifest()).model_dump(mode="json")
    for limit in range(300, 6_000, 20):
        data["gate"]["limits"]["max_diff_bytes"] = limit
        manifest = Manifest.model_validate(data)
        plan = call.run_chunks(replace(ctx, manifest=manifest), triaged, FakeLLM(), options)
        if len(plan.chunks) == wanted and not plan.not_sent:
            return manifest
    raise AssertionError("no request size gives one chunk for each file")


def _stage(
    tmp_path: Path,
    cases: Sequence[_Case],
    *,
    manifest: Manifest | None = None,
    alone: bool = False,
    extra: Tree | None = None,
    base: Tree | None = None,
    claims: Sequence[NetNewFinding] = (),
) -> _Stage:
    """Run the verify stage on a small checkout and keep what it returned.

    ``alone`` puts every file in a chunk of its own. ``extra`` and ``base``
    are files next to the findings' own and their state at the merge base;
    ``claims`` are the model's own findings in the answer of every chunk.
    """
    head = {case.path: case.module() for case in cases} | (extra or {})
    old = {} if base is None else base
    changed = tuple(
        ChangedFile(path, "modified" if path in old else "added")
        for path in head
        if base is not None and head[path] != old.get(path)
    )
    triaged = TriageResult(
        findings=tuple(case.finding() for case in cases),
        escalated_finding_ids=tuple(case.finding_id for case in cases),
        triggers=TRIGGERS,
        base_secret_files=(),
    )
    time = _Time()
    options = VerifyOptions(seed=7, model_id="model-under-test", clock=time.clock, sleep=time.sleep)
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_tree(tmp_path / "head", head),
        merge_base_dir=None if base is None else _tree(tmp_path / "base", old),
        changed_files=changed,
    )
    chunks = len(head) if alone else 1
    if alone:
        ctx = replace(ctx, manifest=_split(ctx, triaged, options, chunks))
    plan = call.run_chunks(ctx, triaged, FakeLLM(), options)
    assert not plan.not_sent
    llm = FakeLLM([_answer(cases, claims=claims)] * len(plan.chunks))
    verified = verify(ctx, triaged, ELIGIBLE, llm, options=options)
    assert verified.obtained, verified.not_sent
    assert llm.remaining == 0
    assert len(verified.envelopes) == chunks
    return _Stage(ctx, triaged, llm, time, options, verified, tuple(cases))


def _marks(result: CorroborationResult) -> dict[str, list[Mark]]:
    """The name and the result of every check of every verdict, by finding id."""
    marks = {
        entry.verdict.finding_id: [(check.name, check.passed) for check in entry.checks]
        for entry in result.verdicts
    }
    assert len(marks) == len(result.verdicts)
    return marks


def _counts(result: CorroborationResult) -> tuple[int, int]:
    return result.stability_not_completed, result.stability_skipped_by_cap


def _asked(result: CorroborationResult) -> list[str]:
    """The finding of each further call, in call order. Every chunk of a run
    made with ``alone`` holds one finding, and code wrote its id on the
    envelope when it built the request."""
    asked: list[str] = []
    for envelope in result.stability_envelopes:
        (finding_id,) = envelope.given_finding_ids
        asked.append(finding_id)
    return asked


def _twice(cases: Sequence[_Case]) -> list[str]:
    return [case.finding_id for case in cases for _ in range(2)]


def _rows(gated: GateResult) -> dict[str, tuple[object, ...]]:
    """Row, decision, resolution and reason of every finding, by finding id."""
    records = {record.subject.id: record for record in gated.decisions}
    rows: dict[str, tuple[object, ...]] = {}
    for finding in gated.findings:
        record = records[finding.finding_id]
        rows[finding.finding_id] = (
            record.rule_id,
            record.decision,
            finding.resolution,
            finding.resolution_reason,
        )
    return rows


def _lines(gated: GateResult, case: _Case) -> list[Mark]:
    """The name and the result of every check on a finding's record."""
    (record,) = [d for d in gated.decisions if d.subject.id == case.finding_id]
    return [(check.name, check.passed) for check in record.checks]


def _grounded_dismissals_without_c3(stage: _Stage, result: CorroborationResult) -> list[str]:
    cases = {case.finding_id: case for case in stage.cases}
    marks = _marks(result)
    return [
        finding_id
        for finding_id, case in cases.items()
        if case.dismissed and C1 in marks[finding_id] and not _has_c3(marks[finding_id])
    ]


def _has_c3(marks: Sequence[Mark]) -> bool:
    return any(name == "c3" for name, _ in marks)


# ------------------------------------------------------------------ the option off

BEFORE: dict[str, list[Mark]] = {
    LOW.finding_id: [C1, C2],
    MEDIUM.finding_id: [C1, C2_FAILED],
    HIGH.finding_id: [C1, C2, C3],
    HIGH_C2_FAILED.finding_id: [C1, C2_FAILED, C3],
    HIGH_OTHER.finding_id: [C1, C3],
    LOW_OTHER.finding_id: [C1],
    CONFIRMED.finding_id: [C1],
    UNGROUNDED.finding_id: [C1_FAILED, C2],
    CRITICAL.finding_id: [C1, C2, C3],
    CRITICAL_C2_FAILED.finding_id: [C1, C2_FAILED],
    CRITICAL_OTHER.finding_id: [C1],
}
"""The checks of the mixed run as the stage writes them without the option."""


def test_the_option_is_off_by_default_and_the_other_options_keep_their_defaults() -> None:
    options = CorroborationOptions()
    assert options.stability_for_every_dismissal is False
    assert options.stability_when_c2_failed is False
    assert options.max_stability_calls == MAX_STABILITY_CALLS == 16
    assert options == CorroborationOptions(
        verify=None,
        max_stability_calls=16,
        stability_when_c2_failed=False,
        stability_for_every_dismissal=False,
    )


@pytest.mark.parametrize("when_c2_failed", [False, True])
def test_without_the_option_the_calls_the_checks_and_the_counts_are_as_before(
    tmp_path: Path, when_c2_failed: bool
) -> None:
    stage = _stage(tmp_path, MIXED)

    result = stage.corroborate(calls=2, when_c2_failed=when_c2_failed)

    expected = dict(BEFORE)
    if when_c2_failed:
        expected[CRITICAL_C2_FAILED.finding_id] = [C1, C2_FAILED, C3]
    assert _marks(result) == expected
    assert _counts(result) == (0, 0)
    assert result.dropped_ungrounded == 1


@pytest.mark.parametrize("when_c2_failed", [False, True])
@pytest.mark.parametrize("kind", sorted(MEASURED_KINDS))
def test_without_the_option_only_the_candidates_of_before_are_asked_about(
    tmp_path: Path, kind: str, when_c2_failed: bool
) -> None:
    measured = _cases(3, **MEASURED_KINDS[kind])
    stage = _stage(tmp_path, [*measured, NEEDED], alone=True)
    for_the_switch = measured if when_c2_failed and kind == "critical-c2-failed" else ()

    result = stage.corroborate(calls=2 * (len(for_the_switch) + 1), when_c2_failed=when_c2_failed)

    assert _asked(result) == _twice([NEEDED, *for_the_switch])
    marks = _marks(result)
    assert {case.finding_id for case in stage.cases if _has_c3(marks[case.finding_id])} == {
        case.finding_id for case in (*for_the_switch, NEEDED)
    }
    assert _counts(result) == (0, 0)


def test_the_switch_takes_no_call_from_a_dismissal_the_gate_needs_c3_for(tmp_path: Path) -> None:
    measured = _cases(8, literal=False)
    stage = _stage(tmp_path, [*measured, NEEDED], alone=True)

    result = stage.corroborate(calls=16, when_c2_failed=True)

    assert _asked(result) == _twice([NEEDED, *measured[:7]])
    assert _counts(result) == (0, 1)
    assert _marks(result)[NEEDED.finding_id] == [C1, C2, C3]
    assert _rows(stage.gate(result))[NEEDED.finding_id] == DISMISSED


def test_the_calls_for_a_person_come_after_what_blocks_and_before_what_does_not(
    tmp_path: Path,
) -> None:
    """They take none from a finding that could be dismissed or block at high or
    critical. With a manifest that asks c3 at medium they can take one there."""
    for_a_person = [*_cases(1, literal=False), _Case("d4d4d4:0", reason=ReasonCode.OTHER)]
    for_a_person.sort(key=lambda case: _place(case.finding_id))
    medium = _Case("d5d5d5:0", Severity.MEDIUM)
    cases = [medium, *for_a_person, NEEDED, CRITICAL]
    stage = _stage(tmp_path, cases, alone=True, manifest=C3_AT_MEDIUM)

    result = stage.corroborate(calls=8, cap=8)

    assert _asked(result) == _twice([CRITICAL, NEEDED, *for_a_person])
    assert _counts(result) == (0, 1)
    rows = _rows(stage.gate(result))
    assert [rows[case.finding_id] for case in for_a_person] == [FOR_A_PERSON] * 2
    assert rows[medium.finding_id] == LOW_OPEN, "left out, and still a warning"


@pytest.mark.parametrize("case", [HIGH_C2_FAILED, HIGH_OTHER], ids=["c2-failed", "other"])
@pytest.mark.parametrize("why", ["the-cap", "the-deadline", "a-run-differs"])
def test_without_two_more_equal_answers_a_high_finding_blocks_as_before(
    tmp_path: Path, case: _Case, why: str
) -> None:
    stage = _stage(tmp_path, [case])
    if why == "the-cap":
        result = stage.corroborate(calls=0, cap=1)
        assert _counts(result) == (0, 1)
    elif why == "the-deadline":
        late = replace(stage.options, deadline=stage.time.now)
        result = stage.corroborate(calls=0, verify_options=late)
        assert _counts(result) == (1, 0)
    else:
        result = stage.corroborate(calls=2, confirmed=[case])
        assert _marks(result)[case.finding_id][-1] == C3_FAILED

    gated = stage.gate(result)
    assert _rows(gated) == {case.finding_id: HIGH_OPEN}
    assert gated.would_conclude is Conclusion.FAILURE
    words = {"the-cap": "left-out-by-the-cap", "the-deadline": "the-time-ran-out"}
    (record,) = [d for d in gated.decisions if d.subject.id == case.finding_id]
    not_run = [check.detail for check in record.checks if check.name == "not-run.c3"]
    assert not_run == ([words[why]] if why in words else [])
    assert result.verdicts[0].no_c3 == words.get(why, "")


# ------------------------------------------------------------------ the option on: who is asked


def test_with_the_option_every_grounded_dismissal_is_asked_about_whatever_c2_gave(
    tmp_path: Path,
) -> None:
    stage = _stage(tmp_path, MIXED)

    result = stage.corroborate(calls=2, every=True)

    assert _marks(result) == {
        LOW.finding_id: [C1, C2, C3],
        MEDIUM.finding_id: [C1, C2_FAILED, C3],
        HIGH.finding_id: [C1, C2, C3],
        HIGH_C2_FAILED.finding_id: [C1, C2_FAILED, C3],
        HIGH_OTHER.finding_id: [C1, C3],
        LOW_OTHER.finding_id: [C1, C3],
        CONFIRMED.finding_id: [C1],
        UNGROUNDED.finding_id: [C1_FAILED, C2],
        CRITICAL.finding_id: [C1, C2, C3],
        CRITICAL_C2_FAILED.finding_id: [C1, C2_FAILED, C3],
        CRITICAL_OTHER.finding_id: [C1, C3],
    }
    assert _counts(result) == (0, 0)
    assert result.dropped_ungrounded == 1
    assert _grounded_dismissals_without_c3(stage, result) == []


@pytest.mark.parametrize("when_c2_failed", [False, True])
@pytest.mark.parametrize("kind", sorted(MEASURED_KINDS))
def test_with_the_option_a_dismissal_no_gate_result_depends_on_gets_two_calls_of_its_own(
    tmp_path: Path, kind: str, when_c2_failed: bool
) -> None:
    (case,) = _cases(1, **MEASURED_KINDS[kind])
    stage = _stage(tmp_path, [case])

    result = stage.corroborate(calls=2, every=True, when_c2_failed=when_c2_failed)

    assert _has_c3(_marks(result)[case.finding_id])
    assert _marks(result)[case.finding_id][-1] == C3


@pytest.mark.parametrize("case", [CONFIRMED, UNGROUNDED], ids=["confirmed", "ungrounded"])
def test_with_the_option_a_verdict_that_is_no_grounded_dismissal_gets_no_call(
    tmp_path: Path, case: _Case
) -> None:
    stage = _stage(tmp_path, [case])

    result = stage.corroborate(calls=0, every=True, when_c2_failed=True)

    assert not _has_c3(_marks(result)[case.finding_id])
    assert _counts(result) == (0, 0)


def test_with_the_option_a_further_answer_that_differs_fails_only_that_dismissals_c3(
    tmp_path: Path,
) -> None:
    stage = _stage(tmp_path, MIXED)

    result = stage.corroborate(calls=2, every=True, confirmed=[LOW, HIGH_OTHER])

    marks = _marks(result)
    assert marks[LOW.finding_id] == [C1, C2, C3_FAILED]
    assert marks[HIGH_OTHER.finding_id] == [C1, C3_FAILED]
    assert marks[MEDIUM.finding_id] == [C1, C2_FAILED, C3]
    assert marks[HIGH.finding_id] == [C1, C2, C3]
    details = {
        check.detail
        for entry in result.verdicts
        for check in entry.checks
        if check.name == "c3" and not check.passed
    }
    assert details == {StabilityDetail.RUNS_DISAGREE.value}


def test_with_the_option_an_ineligible_run_still_gets_no_call(tmp_path: Path) -> None:
    stage = _stage(tmp_path, MIXED)

    result = stage.corroborate(calls=0, every=True, eligibility=INELIGIBLE)

    assert not any(_has_c3(marks) for marks in _marks(result).values())
    assert _counts(result) == (0, 0)


# ------------------------------------------------------------------ the option on: the gate


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.MEDIUM], ids=["low", "medium"])
def test_a_dismissal_whose_severity_needs_no_c3_is_still_dismissed_when_its_extra_c3_failed(
    tmp_path: Path, severity: Severity
) -> None:
    case = _Case("b1b1b1:0", severity)
    off = _stage(tmp_path / "off", [case])
    plain = off.corroborate(calls=0)
    on = _stage(tmp_path / "on", [case])
    measured = on.corroborate(calls=2, every=True, confirmed=[case])
    assert _marks(plain)[case.finding_id] == [C1, C2]
    assert _marks(measured)[case.finding_id] == [C1, C2, C3_FAILED]

    gated = on.gate(measured)

    assert _rows(gated) == {case.finding_id: DISMISSED} == _rows(off.gate(plain))
    assert (gated.would_conclude, gated.published_conclusion) == (
        off.gate(plain).would_conclude,
        off.gate(plain).published_conclusion,
    )
    assert gated.would_conclude is Conclusion.SUCCESS
    assert _lines(gated, case) == [C1, C2, C3_FAILED], (
        "the extra check is shown and decides nothing"
    )
    assert _lines(off.gate(plain), case) == [C1, C2]


@pytest.mark.parametrize(
    ("calls", "confirmed", "cap", "c3"),
    [(2, False, None, [C3]), (2, True, None, [C3_FAILED]), (0, False, 0, [])],
    ids=["c3-passed", "c3-failed", "c3-left-out-by-the-cap"],
)
def test_a_critical_dismissal_with_the_reason_other_stays_refused_whatever_its_c3(
    tmp_path: Path, calls: int, confirmed: bool, cap: int | None, c3: list[Mark]
) -> None:
    off = _stage(tmp_path / "off", [CRITICAL_OTHER])
    plain = off.corroborate(calls=0)
    on = _stage(tmp_path / "on", [CRITICAL_OTHER])
    measured = on.corroborate(
        calls=calls, every=True, cap=cap, confirmed=[CRITICAL_OTHER] if confirmed else []
    )
    assert _marks(plain)[CRITICAL_OTHER.finding_id] == [C1]
    assert _marks(measured)[CRITICAL_OTHER.finding_id] == [C1, *c3]

    gated = on.gate(measured)

    assert _rows(gated) == {CRITICAL_OTHER.finding_id: HIGH_OPEN} == _rows(off.gate(plain))
    assert gated.would_conclude is Conclusion.FAILURE is off.gate(plain).would_conclude
    assert _lines(gated, CRITICAL_OTHER) == [("reason_code.other", False), C1, *c3]


@pytest.mark.parametrize("manifest", [None, C3_AT_MEDIUM], ids=["floors", "c3-at-medium"])
@pytest.mark.parametrize("when_c2_failed", [False, True])
@pytest.mark.parametrize("agree", [True, False], ids=["runs-agree", "runs-disagree"])
def test_every_finding_of_a_mixed_run_resolves_the_same_with_the_option_on_and_off(
    tmp_path: Path, manifest: Manifest | None, when_c2_failed: bool, agree: bool
) -> None:
    confirmed = () if agree else MIXED
    off = _stage(tmp_path / "off", MIXED, manifest=manifest)
    plain = off.corroborate(calls=2, when_c2_failed=when_c2_failed, confirmed=confirmed)
    on = _stage(tmp_path / "on", MIXED, manifest=manifest)
    measured = on.corroborate(
        calls=2, every=True, when_c2_failed=when_c2_failed, confirmed=confirmed
    )
    more = [
        finding_id
        for finding_id, marks in _marks(measured).items()
        if _has_c3(marks) and not _has_c3(_marks(plain)[finding_id])
    ]
    assert len(more) >= 3, "the option asked about dismissals the run without it left alone"

    with_it, without = on.gate(measured), off.gate(plain)

    assert _rows(with_it) == _rows(without)
    assert len(_rows(with_it)) == len(MIXED)
    assert with_it.would_conclude is without.would_conclude
    assert with_it.published_conclusion is without.published_conclusion
    if manifest is None and agree:
        rows = _rows(with_it)
        assert rows[LOW.finding_id] == DISMISSED
        assert rows[MEDIUM.finding_id] == rows[LOW_OTHER.finding_id] == LOW_OPEN
        assert rows[HIGH.finding_id] == rows[CRITICAL.finding_id] == DISMISSED
        assert rows[HIGH_C2_FAILED.finding_id] == rows[HIGH_OTHER.finding_id] == FOR_A_PERSON
        assert rows[CRITICAL_C2_FAILED.finding_id] == rows[CRITICAL_OTHER.finding_id] == HIGH_OPEN


# ------------------------------------------------------------------ the option on: the cap


@pytest.mark.parametrize("when_c2_failed", [False, True])
@pytest.mark.parametrize("kind", sorted(MEASURED_KINDS))
def test_sixteen_calls_worth_of_measured_dismissals_take_no_call_from_the_one_the_gate_needs(
    tmp_path: Path, kind: str, when_c2_failed: bool
) -> None:
    measured = _cases(8, **MEASURED_KINDS[kind])
    stage = _stage(tmp_path, [*measured, NEEDED], alone=True)
    assert MAX_STABILITY_CALLS == 16

    result = stage.corroborate(calls=16, every=True, when_c2_failed=when_c2_failed)

    assert _asked(result) == _twice([NEEDED, *measured[:7]])
    marks = _marks(result)
    assert marks[NEEDED.finding_id] == [C1, C2, C3]
    assert all(marks[case.finding_id][-1] == C3 for case in measured[:7])
    assert not _has_c3(marks[measured[7].finding_id])
    assert _counts(result) == (0, 1)
    assert _rows(stage.gate(result))[NEEDED.finding_id] == DISMISSED


def test_each_of_the_two_groups_is_asked_about_by_severity_and_then_by_the_runs_key(
    tmp_path: Path,
) -> None:
    second = _Case("y8y8y8:0", Severity.CRITICAL)
    measured = _cases(4, severity=Severity.LOW)
    stage = _stage(tmp_path, [NEEDED, *reversed(measured), second], alone=True)

    result = stage.corroborate(calls=8, every=True, cap=9)

    assert _asked(result) == _twice([second, NEEDED, measured[0], measured[1]])
    assert _counts(result) == (0, 2)


def test_a_lower_cap_is_spent_on_the_dismissal_the_gate_needs_first(tmp_path: Path) -> None:
    measured = _cases(2, reason=ReasonCode.OTHER)
    stage = _stage(tmp_path, [*measured, NEEDED], alone=True)

    result = stage.corroborate(calls=2, every=True, when_c2_failed=True, cap=3)

    assert _asked(result) == _twice([NEEDED])
    assert _counts(result) == (0, 2)
    assert _rows(stage.gate(result))[NEEDED.finding_id] == DISMISSED


def _ledger(loader: str) -> str:
    return (
        "import pickle\n"
        "\n"
        "\n"
        "def read_entry(blob):\n"
        f"    record = {loader}.loads(blob)\n"
        "    return record\n"
    )


def test_a_finding_of_the_models_own_that_cites_a_blocking_rule_is_asked_about_first(
    tmp_path: Path,
) -> None:
    claim = NetNewFinding(
        cwe="CWE-502",
        cited_file=LEDGER,
        cited_lines=LineRange(start=5, end=5),
        cited_symbol="pickle.loads",
        evidence_quote="record = pickle.loads(blob)",
        rationale="Bytes of the caller are unpickled.",
        manifest_rule=BLOCK_RULE,
    )
    low = _Case("000000:0", Severity.LOW)
    stage = _stage(
        tmp_path,
        [low],
        manifest=RULES,
        alone=True,
        extra={LEDGER: _ledger("pickle")},
        base={low.path: low.module(), LEDGER: _ledger("json")},
        claims=[claim],
    )

    result = stage.corroborate(calls=2, every=True, cap=2, claims=[claim])

    (entry,) = result.net_new
    assert [list(e.given_finding_ids) for e in result.stability_envelopes] == [[], []]
    assert [(check.name, check.passed) for check in entry.checks] == [C1, C3]
    assert _marks(result)[low.finding_id] == [C1, C2]
    assert _counts(result) == (0, 1)
    gated = stage.gate(result)
    (finding,) = [f for f in gated.findings if f.kind is FindingKind.LLM_NET_NEW]
    assert finding.resolution is Resolution.BLOCKING
    assert _rows(gated)[low.finding_id] == DISMISSED


# ------------------------------------------------------------------ left out by the cap, or asked


@pytest.mark.parametrize("kind", sorted(MEASURED_KINDS))
def test_a_dismissal_the_cap_left_out_has_no_c3_and_is_counted_and_one_asked_about_has_a_c3(
    tmp_path: Path, kind: str
) -> None:
    measured = _cases(3, **MEASURED_KINDS[kind])
    stage = _stage(tmp_path, measured, alone=True)

    result = stage.corroborate(calls=4, every=True, cap=4, confirmed=[measured[1]])

    marks = _marks(result)
    assert marks[measured[0].finding_id][-1] == C3, "asked about, and the runs agreed"
    assert marks[measured[1].finding_id][-1] == C3_FAILED, "asked about, and a run differed"
    assert not _has_c3(marks[measured[2].finding_id]), "left out by the cap"
    assert _counts(result) == (0, 1)
    assert _grounded_dismissals_without_c3(stage, result) == [measured[2].finding_id]
    assert result.stability_skipped_by_cap + result.stability_not_completed == 1


@pytest.mark.parametrize("left_out_by", ["the-cap", "the-deadline"])
@pytest.mark.parametrize("kind", sorted(MEASURED_KINDS))
def test_a_measured_c3_that_was_not_run_is_no_line_of_the_record_and_no_failed_check(
    tmp_path: Path, kind: str, left_out_by: str
) -> None:
    (case,) = _cases(1, **MEASURED_KINDS[kind])
    off = _stage(tmp_path / "off", [case])
    plain = off.corroborate(calls=0)
    on = _stage(tmp_path / "on", [case])
    if left_out_by == "the-cap":
        measured = on.corroborate(calls=0, every=True, cap=1)
        assert _counts(measured) == (0, 1)
    else:
        late = replace(on.options, deadline=on.time.now)
        measured = on.corroborate(calls=0, every=True, verify_options=late)
        assert _counts(measured) == (1, 0)
    assert _marks(measured) == _marks(plain)

    gated = on.gate(measured)

    lines = _lines(gated, case)
    assert lines == _lines(off.gate(plain), case)
    assert not [name for name, _ in lines if name in {"c3", "not-run.c3"}]
    assert _rows(gated) == _rows(off.gate(plain))
    if case.severity in (Severity.LOW, Severity.MEDIUM):
        assert not [name for name, _ in lines if name.startswith("not-run.")]
        c2_passed = C2 in _marks(plain)[case.finding_id]
        assert _rows(gated)[case.finding_id] == (DISMISSED if c2_passed else LOW_OPEN)


def test_the_dismissal_the_gate_needs_c3_for_keeps_its_own_line_when_the_cap_left_it_out(
    tmp_path: Path,
) -> None:
    stage = _stage(tmp_path, [NEEDED])

    result = stage.corroborate(calls=0, every=True, cap=1)

    assert _counts(result) == (0, 1)
    gated = stage.gate(result)
    assert _rows(gated)[NEEDED.finding_id] == HIGH_OPEN
    assert _lines(gated, NEEDED) == [("not-run.c3", False), C1, C2]


# ------------------------------------------------------------------ what the docstrings say


def _source(module: str) -> ast.Module:
    path = importlib.import_module(module).__file__
    assert path is not None
    return ast.parse(Path(path).read_text(encoding="utf-8"))


def _words(text: str | None) -> str:
    assert text is not None
    return " ".join(text.split())


def test_the_option_and_the_selection_say_what_the_option_does_and_what_it_anchors_on() -> None:
    options = _source("crossguard_pipeline.corroboration.options")
    (owner,) = [n for n in ast.walk(options) if isinstance(n, ast.ClassDef)]
    names = [
        node.target.id
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
        else None
        for node in owner.body
    ]
    after = owner.body[names.index("stability_for_every_dismissal") + 1]
    assert isinstance(after, ast.Expr) and isinstance(after.value, ast.Constant)
    of_the_option = _words(str(after.value.value))

    stability = _source("crossguard_pipeline.corroboration.stability")
    (selection,) = [
        node
        for node in ast.walk(stability)
        if isinstance(node, ast.FunctionDef) and node.name == "_candidates"
    ]
    of_the_selection = _words(ast.get_docstring(selection))

    for text in (of_the_option, of_the_selection):
        assert "evaluation" in text
        assert "changes no gate result" in text
        assert "Anchor" in text
    assert "stability_for_every_dismissal" in of_the_selection

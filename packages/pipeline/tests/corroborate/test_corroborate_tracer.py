"""The corroborate stage end to end: one verdict from an envelope through C1 to the gate."""

from __future__ import annotations

import dataclasses
import inspect
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    Check,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingVerdict,
    IneligibleReason,
    LineRange,
    Manifest,
    MaterialRef,
    Provider,
    ReasonCode,
    Resolution,
    Severity,
    Verdict,
    VerdictEnvelope,
)
from crossguard_pipeline import PullRequestRef, ReviewContext, TriageResult, VerifyOptions
from crossguard_pipeline.corroboration import (
    MAX_STABILITY_CALLS,
    CorroborationOptions,
    GroundingDetail,
    HeadFiles,
    ReasonAsk,
    StabilityAsk,
    StabilityOutcome,
    Steps,
    run_corroboration,
)
from crossguard_pipeline.stages import (
    REAL_STAGES,
    STAGE_ORDER,
    STUB_STAGES,
    corroborate,
    gate,
    verify,
)
from crossguard_pipeline.types import (
    CorroboratedVerdict,
    CorroborationResult,
    DroppedCount,
    VerifyResult,
)
from crossguard_pipeline.verifier import PROMPT_VERSION
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ID = "aaa111:0"
PATH = "app/db.py"
SINK_LINE = 14
SINK_TEXT = '    cur.execute("SELECT * FROM t WHERE id = %s", (item_id,))'
QUOTE = SINK_TEXT.strip()
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)
C1_PASSED = Check(name="c1", passed=True)


def _source() -> str:
    lines = [f"# line {n}" for n in range(1, 31)]
    lines[SINK_LINE - 1] = SINK_TEXT
    return "\n".join(lines) + "\n"


def _finding(finding_id: str = ID, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "file": PATH,
            "lines": LineRange(start=SINK_LINE, end=SINK_LINE),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _ctx(tmp_path: Path, manifest: Manifest | None = None) -> ReviewContext:
    head = tmp_path / "head"
    target = head / PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_source(), encoding="utf-8")
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, head_dir=head)


def _triaged(*findings: Finding) -> TriageResult:
    escalated = tuple(f.finding_id for f in findings if f.finding_class is FindingClass.SAST)
    return TriageResult(findings=findings, escalated_finding_ids=escalated, triggers=TRIGGERS)


def _claim(
    finding_id: str = ID,
    disposition: Disposition = Disposition.FALSE_POSITIVE,
    quote: str = QUOTE,
) -> FindingVerdict:
    dismissal = disposition is Disposition.FALSE_POSITIVE
    return FindingVerdict(
        finding_id=finding_id,
        disposition=disposition,
        reason_code=ReasonCode.PARAMETERIZED_QUERY if dismissal else None,
        cited_file=PATH,
        cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
        cited_symbol="execute",
        evidence_quote=quote,
        rationale="The query is a literal and the value is bound.",
    )


def _needs_human(finding_id: str = ID) -> FindingVerdict:
    return FindingVerdict(finding_id=finding_id, disposition=Disposition.NEEDS_HUMAN)


def _envelope(*verdicts: FindingVerdict, given: Sequence[str] | None = None) -> VerdictEnvelope:
    return VerdictEnvelope(
        model_id="model-under-test",
        prompt_version=PROMPT_VERSION,
        input_digest="0" * 64,
        provider=Provider.CLAUDE_SUBSCRIPTION,
        given_finding_ids=[v.finding_id for v in verdicts] if given is None else list(given),
        given_material=[
            MaterialRef(file=PATH, lines=[LineRange(start=SINK_LINE - 10, end=SINK_LINE + 10)])
        ],
        verdict=Verdict(verdicts=list(verdicts)),
    )


def _verified(*envelopes: VerdictEnvelope) -> VerifyResult:
    return VerifyResult(envelopes=envelopes, obtained=True, not_obtained_reason=None)


def _c1_checks(entry: CorroboratedVerdict) -> tuple[Check, ...]:
    """The grounding lines of a verdict's checks. A dismissal carries a ``c2``
    line as well since the reason step was filled in; these tests are about C1."""
    return tuple(check for check in entry.checks if check.name == "c1")


def _never_called() -> FakeLLM:
    return FakeLLM()


def test_the_four_argument_call_works_and_everything_new_is_keyword_only(tmp_path: Path) -> None:
    parameters = list(inspect.signature(corroborate).parameters.values())
    assert [p.name for p in parameters] == [
        "ctx",
        "triaged",
        "verified",
        "llm",
        "eligibility",
        "options",
    ]
    assert all(p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for p in parameters[:4])
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in parameters[4:])
    assert all(p.default is None for p in parameters[4:])

    llm = _never_called()
    result = corroborate(_ctx(tmp_path), _triaged(_finding()), _verified(_envelope(_claim())), llm)
    assert isinstance(result, CorroborationResult)
    assert llm.requests == []


def test_no_envelope_gives_the_empty_result(tmp_path: Path) -> None:
    result = corroborate(_ctx(tmp_path), _triaged(_finding()), VerifyResult(), _never_called())
    assert result == CorroborationResult()
    assert (result.stability_envelopes, result.dropped_net_new) == ((), ())
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (0, 0)
    assert result.merged_net_new == 0


def test_a_grounded_dismissal_keeps_the_envelopes_verdict_with_c1_passed(tmp_path: Path) -> None:
    envelope = _envelope(_claim())
    result = corroborate(_ctx(tmp_path), _triaged(_finding()), _verified(envelope), _never_called())
    (entry,) = result.verdicts
    assert entry.verdict is envelope.verdict.verdicts[0]
    assert _c1_checks(entry) == (C1_PASSED,)
    assert result.dropped_ungrounded == 0
    assert result.net_new == ()


def test_a_quote_that_is_not_in_the_cited_lines_fails_c1_and_is_kept_and_counted(
    tmp_path: Path,
) -> None:
    envelope = _envelope(_claim(quote="cur.execute(query)"))
    result = corroborate(_ctx(tmp_path), _triaged(_finding()), _verified(envelope), _never_called())
    (entry,) = result.verdicts
    assert entry.verdict is envelope.verdict.verdicts[0]
    assert _c1_checks(entry) == (Check(name="c1", passed=False, detail="quote-not-found"),)
    assert entry.checks[0].detail == GroundingDetail.QUOTE_NOT_FOUND.value
    assert result.dropped_ungrounded == 1


def test_a_needs_human_verdict_gets_no_check(tmp_path: Path) -> None:
    result = corroborate(
        _ctx(tmp_path),
        _triaged(_finding()),
        _verified(_envelope(_needs_human())),
        _never_called(),
    )
    assert result.verdicts == (CorroboratedVerdict(verdict=_needs_human(), checks=()),)
    assert result.dropped_ungrounded == 0


def test_a_verdict_for_an_id_its_call_was_not_given_becomes_nothing(tmp_path: Path) -> None:
    other = "bbb222:0"
    envelope = _envelope(_claim(), _claim(other), given=[ID])
    result = corroborate(
        _ctx(tmp_path),
        _triaged(_finding(), _finding(other)),
        _verified(envelope),
        _never_called(),
    )
    assert [entry.verdict.finding_id for entry in result.verdicts] == [ID]
    assert result.dropped_ungrounded == 0


@pytest.mark.parametrize(
    ("quote", "row", "resolution", "c1"),
    [
        (QUOTE, "gate.dismissed", Resolution.OK, True),
        ("cur.execute(query)", "gate.sast-low-open", Resolution.ADVISORY, False),
    ],
)
def test_through_the_gate_only_a_grounded_dismissal_closes_a_low_finding(
    tmp_path: Path, quote: str, row: str, resolution: Resolution, c1: bool
) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    source = (ctx.head_dir / PATH).read_text(encoding="utf-8")
    parsed = source.replace("# line 13\n", "def get(cur, item_id):\n")
    (ctx.head_dir / PATH).write_text(parsed, encoding="utf-8")
    rule = {"tool": "semgrep", "rule_id": "crossguard.python.sql-string-build", "cwe": "CWE-89"}
    triaged = _triaged(_finding(severity=Severity.LOW).model_copy(update=rule))
    verified = _verified(_envelope(_claim(quote=quote)))
    corroborated = corroborate(ctx, triaged, verified, _never_called(), eligibility=ELIGIBLE)

    result = gate(ctx, triaged, ELIGIBLE, verified, corroborated, ())

    (finding,) = result.findings
    assert finding.resolution is resolution
    record = result.decisions[0]
    assert record.rule_id == row
    assert [(c.name, c.passed) for c in record.checks if c.name == "c1"] == [("c1", c1)]


def test_the_reason_step_is_asked_for_every_dismissal_and_its_check_follows_c1(
    tmp_path: Path,
) -> None:
    grounded, ungrounded, confirmed, undecided = "aaa111:0", "bbb222:0", "ccc333:0", "ddd444:0"
    findings = [_finding(i) for i in (grounded, ungrounded, confirmed, undecided)]
    envelope = _envelope(
        _claim(grounded),
        _claim(ungrounded, quote="cur.execute(query)"),
        _claim(confirmed, Disposition.TRUE_POSITIVE),
        _needs_human(undecided),
    )
    asked: list[Sequence[ReasonAsk]] = []
    c2 = Check(name="c2", passed=True)

    def reason(
        ctx: ReviewContext, head: HeadFiles, asks: Sequence[ReasonAsk]
    ) -> Mapping[int, Check]:
        assert isinstance(head, HeadFiles)
        asked.append(asks)
        return {ask.index: c2 for ask in asks}

    result = run_corroboration(
        _ctx(tmp_path),
        _triaged(*findings),
        _verified(envelope),
        _never_called(),
        eligibility=INELIGIBLE,
        options=None,
        steps=Steps(reason=reason),
    )

    (asks,) = asked
    assert list(asks) == [
        ReasonAsk(index=0, finding=findings[0], reason=ReasonCode.PARAMETERIZED_QUERY),
        ReasonAsk(index=1, finding=findings[1], reason=ReasonCode.PARAMETERIZED_QUERY),
    ]
    assert [entry.checks for entry in result.verdicts] == [
        (C1_PASSED, c2),
        (Check(name="c1", passed=False, detail="quote-not-found"), c2),
        (C1_PASSED,),
        (),
    ]


def test_the_stability_step_writes_the_last_check_and_the_result_holds_what_it_returned(
    tmp_path: Path,
) -> None:
    envelope = _envelope(_claim())
    first, second = _envelope(_needs_human()), _envelope(_claim())
    c2, c3 = Check(name="c2", passed=True), Check(name="c3", passed=False, detail="runs-disagree")
    seen: list[StabilityAsk] = []

    def reason(
        ctx: ReviewContext, head: HeadFiles, asks: Sequence[ReasonAsk]
    ) -> Mapping[int, Check]:
        return {ask.index: c2 for ask in asks}

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        seen.append(ask)
        return StabilityOutcome(
            {0: c3}, {}, envelopes=(first, second), not_completed=1, skipped_by_cap=2
        )

    ctx, triaged, verified, llm = (
        _ctx(tmp_path),
        _triaged(_finding()),
        _verified(envelope),
        FakeLLM(),
    )
    options = CorroborationOptions(max_stability_calls=4)
    result = run_corroboration(
        ctx,
        triaged,
        verified,
        llm,
        eligibility=ELIGIBLE,
        options=options,
        steps=Steps(reason=reason, stability=stability),
    )

    (ask,) = seen
    assert (ask.ctx, ask.triaged, ask.verified, ask.llm) == (ctx, triaged, verified, llm)
    assert (ask.eligibility, ask.options) == (ELIGIBLE, options)
    (entry,) = ask.verdicts
    assert (entry.index, entry.envelope_index) == (0, 0)
    assert entry.verdict is envelope.verdict.verdicts[0]
    assert entry.finding == _finding()
    assert entry.checks == (C1_PASSED, c2)
    assert ask.net_new == ()
    assert result.verdicts[0].checks == (C1_PASSED, c2, c3)
    assert result.stability_envelopes == (first, second)
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (1, 2)


@pytest.mark.parametrize(("eligibility", "calls"), [(INELIGIBLE, 0), (None, 1), (ELIGIBLE, 1)])
def test_the_stability_step_is_not_called_for_an_ineligible_run(
    tmp_path: Path, eligibility: Eligibility | None, calls: int
) -> None:
    seen: list[StabilityAsk] = []

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        seen.append(ask)
        return StabilityOutcome({}, {})

    run_corroboration(
        _ctx(tmp_path),
        _triaged(_finding()),
        _verified(_envelope(_claim())),
        _never_called(),
        eligibility=eligibility,
        options=None,
        steps=Steps(stability=stability),
    )
    assert len(seen) == calls
    assert all(ask.options == CorroborationOptions() for ask in seen)


def test_a_step_can_write_only_its_own_check(tmp_path: Path) -> None:
    envelope = _envelope(_claim(quote="cur.execute(query)"), _claim("bbb222:0"))
    forged = Check(name="c1", passed=True)

    def reason(
        ctx: ReviewContext, head: HeadFiles, asks: Sequence[ReasonAsk]
    ) -> Mapping[int, Check]:
        return {0: forged, 1: Check(name="c3", passed=True), 5: Check(name="c2", passed=True)}

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        return StabilityOutcome({0: forged, 1: Check(name="c2", passed=True)}, {})

    result = run_corroboration(
        _ctx(tmp_path),
        _triaged(_finding(), _finding("bbb222:0")),
        _verified(envelope),
        _never_called(),
        eligibility=ELIGIBLE,
        options=None,
        steps=Steps(reason=reason, stability=stability),
    )

    assert [entry.checks for entry in result.verdicts] == [
        (Check(name="c1", passed=False, detail="quote-not-found"),),
        (C1_PASSED,),
    ]
    assert result.dropped_ungrounded == 1


def test_the_options_have_the_defaults_the_stability_runs_rely_on() -> None:
    options = CorroborationOptions()
    assert options.verify is None
    assert options.max_stability_calls == MAX_STABILITY_CALLS == 16
    assert options.stability_when_c2_failed is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        options.max_stability_calls = 1  # type: ignore[misc]


def test_the_result_round_trips_and_equal_arguments_give_equal_results(tmp_path: Path) -> None:
    ctx, triaged = _ctx(tmp_path), _triaged(_finding())
    verified = _verified(_envelope(_claim()), _envelope(_claim(quote="cur.execute(query)")))

    first = corroborate(ctx, triaged, verified, _never_called())
    second = corroborate(ctx, triaged, verified, _never_called())
    assert first == second
    assert first.dropped_ungrounded == 1

    full = dataclasses.replace(
        first,
        stability_envelopes=(_envelope(_needs_human()),),
        stability_not_completed=1,
        stability_skipped_by_cap=2,
        dropped_net_new=(DroppedCount(reason="quote-not-found", count=3),),
        merged_net_new=4,
    )
    adapter = TypeAdapter(CorroborationResult)
    for result in (CorroborationResult(), first, full):
        assert adapter.validate_json(adapter.dump_json(result)) == result


def test_a_verdict_of_the_real_verify_stage_is_grounded_by_the_next_stage(tmp_path: Path) -> None:
    ctx, triaged = _ctx(tmp_path), _triaged(_finding())
    slept: list[float] = []
    options = VerifyOptions(clock=lambda: 0.0, sleep=slept.append)
    llm = FakeLLM([Verdict(verdicts=[_claim()])])

    verified = verify(ctx, triaged, ELIGIBLE, llm, options=options)
    result = corroborate(ctx, triaged, verified, llm, eligibility=ELIGIBLE)

    assert verified.obtained and len(llm.requests) == 1
    (entry,) = result.verdicts
    assert entry.verdict is verified.envelopes[0].verdict.verdicts[0]
    assert entry.verdict.disposition is Disposition.FALSE_POSITIVE
    assert _c1_checks(entry) == (C1_PASSED,)
    assert slept == []


def test_corroborate_is_listed_as_a_real_stage_after_verify() -> None:
    position = REAL_STAGES.index("corroborate")
    assert REAL_STAGES[position - 1] == "verify"
    assert STUB_STAGES == ()
    assert set(REAL_STAGES) | set(STUB_STAGES) == set(STAGE_ORDER)

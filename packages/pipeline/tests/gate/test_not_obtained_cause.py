"""The gate's optional keyword that names why a run sent nothing, or not everything (D-27).

The row, the resolution and the conclusion are the same with and without the
keyword; only the ``would_change_if`` sentence of the finding for analysis
that was not obtained gains a clause, written by code from a closed list.
"""

from __future__ import annotations

from typing import Any

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    DecisionRecord,
    Eligibility,
    EscalationTrigger,
    FindingKind,
    IneligibleReason,
    Manifest,
    Resolution,
    ReviewCommand,
    ReviewCommandKind,
    RunAttempt,
    RunRecord,
    Surface,
)
from crossguard_pipeline import (
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    RunAudit,
    TriageResult,
    VerifyResult,
)
from crossguard_pipeline.gating import ROWS, Row, not_sent_cause
from crossguard_pipeline.stages import conclude_check_run, create_check_run, gate
from crossguard_pipeline.types import CorroborationResult, GateResult, NotSent, NotSentReason
from crossguard_testkit import FakeGitHub, RecordingAuditSink
from crossguard_testkit.fixtures import load_webhook

APPROVER = 1001
MARKER = "zz-marker-path-zz.py"
NOTHING = "no line of a file could be sent to a model"
OVER_LIMIT = "a file was over the size limit of one request"
TOO_MANY = "the input needed more than 64 requests"
BECAUSE = "; this run obtained none because "
ELIGIBLE = Eligibility(eligible=True)
TRIAGED = TriageResult(triggers=(EscalationTrigger.SENSITIVE_PATH,))
ADVISORY = ROWS[Row.ANALYSIS_NOT_OBTAINED].would_change_if
NEEDS_PERSON = ROWS[Row.ANALYSIS_NOT_OBTAINED_APPROVAL_PATH].would_change_if


def _ctx(
    path: str = "app/ser/notes.txt", commands: tuple[ReviewCommand, ...] = ()
) -> ReviewContext:
    manifest = Manifest.model_validate(
        {
            "sensitive_paths": ["app/**"],
            "human_approval_paths": ["app/auth/**"],
            "gate": {"waiver_approvers": [APPROVER]},
        }
    )
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        changed_files=(ChangedFile(path=path, status="added"),),
        commands=commands,
    )


def _verified(
    *reasons: NotSentReason,
    why: AnalysisNotObtainedReason = AnalysisNotObtainedReason.PROVIDER_FAILED,
) -> VerifyResult:
    return VerifyResult(
        obtained=False,
        not_obtained_reason=why,
        not_sent=tuple(NotSent(None, reason, MARKER) for reason in reasons),
    )


def _missing(result: GateResult) -> DecisionRecord:
    (finding,) = [f for f in result.findings if f.kind is FindingKind.ANALYSIS_NOT_OBTAINED]
    (record,) = [d for d in result.decisions if d.subject.id == finding.finding_id]
    return record


def _decide(
    verified: VerifyResult,
    *,
    ctx: ReviewContext | None = None,
    eligibility: Eligibility = ELIGIBLE,
    name_not_sent: bool = True,
) -> GateResult:
    return gate(
        ctx or _ctx(),
        TRIAGED,
        eligibility,
        verified,
        CorroborationResult(),
        (),
        name_not_sent=name_not_sent,
    )


def test_the_cause_is_named_by_default_and_the_keyword_switches_it_off() -> None:
    verified = _verified(NotSentReason.FILE_OVER_LIMIT)
    by_default = gate(_ctx(), TRIAGED, ELIGIBLE, verified, CorroborationResult(), ())
    named = _missing(_decide(verified, name_not_sent=True)).would_change_if
    assert _missing(by_default).would_change_if == named != ADVISORY
    assert ADVISORY == "a later run obtained a verdict"
    assert _missing(_decide(verified, name_not_sent=False)).would_change_if == ADVISORY


@pytest.mark.parametrize(
    ("reason", "words"),
    [
        (NotSentReason.NOTHING_TO_SEND, NOTHING),
        (NotSentReason.FILE_OVER_LIMIT, OVER_LIMIT),
        (NotSentReason.CHUNK_LIMIT, TOO_MANY),
    ],
)
def test_each_of_the_three_reasons_has_its_words(reason: NotSentReason, words: str) -> None:
    named = _decide(_verified(reason))
    plain = _decide(_verified(reason), name_not_sent=False)

    record = _missing(named)
    assert record.would_change_if == ADVISORY + BECAUSE + words
    assert record.rule_id == Row.ANALYSIS_NOT_OBTAINED.value
    assert record.decision is Resolution.ADVISORY
    assert named.would_conclude is plain.would_conclude is Conclusion.NEUTRAL
    assert named.findings == plain.findings
    assert record.model_dump(exclude={"would_change_if", "audit_event_id"}) == _missing(
        plain
    ).model_dump(exclude={"would_change_if", "audit_event_id"})
    assert named.decisions[-1].would_change_if == plain.decisions[-1].would_change_if, (
        "the run's own record is not changed"
    )


def test_several_reasons_are_named_in_a_fixed_order_and_no_path_is_repeated() -> None:
    reasons = (
        NotSentReason.CHUNK_LIMIT,
        NotSentReason.NO_ANSWER,
        NotSentReason.FILE_OVER_LIMIT,
        NotSentReason.CHUNK_LIMIT,
        NotSentReason.SECRET_PATH,
    )
    record = _missing(_decide(_verified(*reasons)))

    assert record.would_change_if == f"{ADVISORY}{BECAUSE}{OVER_LIMIT} and {TOO_MANY}"
    assert MARKER not in record.model_dump_json()
    assert not_sent_cause(_verified(*reasons).not_sent) == f"{OVER_LIMIT} and {TOO_MANY}"
    assert not_sent_cause(()) is None
    assert not_sent_cause(_verified(NotSentReason.NO_ANSWER).not_sent) is None


def test_a_reason_the_list_does_not_hold_keeps_the_rows_sentence() -> None:
    for reason in NotSentReason:
        if reason in (
            NotSentReason.NOTHING_TO_SEND,
            NotSentReason.FILE_OVER_LIMIT,
            NotSentReason.CHUNK_LIMIT,
            NotSentReason.REMOVED_LINES,
            NotSentReason.ANSWER_OVER_CAP,
            NotSentReason.CLAIM_WITHOUT_LINES,
        ):
            continue
        assert _missing(_decide(_verified(reason))).would_change_if == ADVISORY


def test_another_reason_of_the_run_keeps_the_rows_sentence() -> None:
    out_of_time = _verified(
        NotSentReason.FILE_OVER_LIMIT, why=AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    )
    assert _missing(_decide(out_of_time)).would_change_if == ADVISORY

    not_eligible = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
    claimed = _verified(NotSentReason.FILE_OVER_LIMIT)
    record = _missing(_decide(claimed, eligibility=not_eligible))
    assert record.would_change_if == ADVISORY


def test_the_approval_path_row_keeps_its_own_sentence_in_front() -> None:
    result = _decide(_verified(NotSentReason.NOTHING_TO_SEND), ctx=_ctx("app/auth/notes.txt"))

    record = _missing(result)
    assert record.rule_id == Row.ANALYSIS_NOT_OBTAINED_APPROVAL_PATH.value
    assert record.decision is Resolution.NEEDS_PERSON
    assert record.would_change_if == NEEDS_PERSON + BECAUSE + NOTHING
    assert result.would_conclude is Conclusion.ACTION_REQUIRED


def test_an_approved_finding_keeps_the_sentence_of_the_approval() -> None:
    first = _decide(_verified(NotSentReason.NOTHING_TO_SEND), ctx=_ctx("app/auth/notes.txt"))
    approve = ReviewCommand(
        kind=ReviewCommandKind.APPROVE,
        finding_id=_missing(first).subject.id,
        approver_id=APPROVER,
        reason="looked at by a person",
        comment_id=880001,
    )

    second = _decide(
        _verified(NotSentReason.NOTHING_TO_SEND), ctx=_ctx("app/auth/notes.txt", (approve,))
    )

    record = _missing(second)
    assert record.rule_id == Row.APPROVED.value
    assert record.would_change_if == ROWS[Row.APPROVED].would_change_if


def test_the_event_of_the_decision_holds_the_same_sentence() -> None:
    sink = RecordingAuditSink()
    ctx = _ctx()
    result = gate(
        ctx,
        TRIAGED,
        ELIGIBLE,
        _verified(NotSentReason.FILE_OVER_LIMIT),
        CorroborationResult(),
        (),
        audit=RunAudit(ctx, sink, component="test"),
        name_not_sent=True,
    )

    record = _missing(result)
    (event,) = [e for e in sink.events if e.event_id == record.audit_event_id]
    assert event.surface is Surface.DECISION
    body = event.body["decision_record"]
    assert isinstance(body, dict)
    assert body["would_change_if"] == record.would_change_if == ADVISORY + BECAUSE + OVER_LIMIT
    assert MARKER not in event.model_dump_json()
    assert sink.chain_is_intact()


def test_a_result_whose_entries_cannot_be_read_names_no_cause_and_stops_nothing() -> None:
    """A driver may hand the gate a result it stored and loaded again. One that is
    not what the verify stage wrote must not end the gate: the sentence stays the row's."""
    junk: Any = ("not an entry", 7, None)
    verified = VerifyResult(
        obtained=False,
        not_obtained_reason=AnalysisNotObtainedReason.PROVIDER_FAILED,
        not_sent=junk,
    )

    result = _decide(verified)

    assert _missing(result).would_change_if == ADVISORY
    assert result.would_conclude is Conclusion.NEUTRAL


def test_the_check_run_summary_shows_the_sentence_of_the_record() -> None:
    ctx = _ctx()
    verified = _verified(NotSentReason.NOTHING_TO_SEND, NotSentReason.CHUNK_LIMIT)
    result = _decide(verified, ctx=ctx)
    record = RunRecord(
        run_id=ctx.pr.run_id,
        run=RunAttempt(
            repo=ctx.pr.repo,
            pr_number=ctx.pr.pr_number,
            head_sha=ctx.pr.head_sha,
            attempt=ctx.pr.attempt,
        ),
        gate_mode=ctx.gate_mode,
        would_conclude=result.would_conclude,
        published_conclusion=result.published_conclusion,
        eligibility=ELIGIBLE,
        triggers_fired=list(TRIAGED.triggers),
        analysis_obtained=False,
        analysis_not_obtained_reason=verified.not_obtained_reason,
        findings=list(result.findings),
        decisions=list(result.decisions),
    )
    github = FakeGitHub()

    conclude_check_run(create_check_run(ctx.pr, github), record, github)

    (check_run,) = github.check_runs
    assert check_run.summary is not None
    sentence = f"{ADVISORY}{BECAUSE}{NOTHING} and {TOO_MANY}"
    assert f"  - would change if `{sentence}`" in check_run.summary
    assert "- Model analysis: not obtained, reason `provider_failed`" in check_run.summary
    assert MARKER not in check_run.summary

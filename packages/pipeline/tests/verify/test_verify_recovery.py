"""The stage with its default completer: waiting, trying again and the fallback.

Every test hands the stage a clock that is a counter and a sleep that moves
it, so nothing here waits for real. The providers are ``FakeLLM`` and two
small classes of this file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingVerdict,
    LineRange,
    Manifest,
    Provider,
    Verdict,
)
from crossguard_pipeline import (
    ChangedFile,
    LLMError,
    LLMErrorKind,
    LLMRequest,
    LLMResponse,
    PullRequestRef,
    ReviewContext,
    TriageResult,
    VerifyOptions,
)
from crossguard_pipeline.providers import BACKOFF_SECONDS, MAX_ATTEMPTS
from crossguard_pipeline.stages import verify
from crossguard_pipeline.types import NotSent, NotSentReason
from crossguard_pipeline.verifier import InputParts, build_material, rendered_bytes
from crossguard_pipeline.verifier.options import (
    DEFAULT_CALL_TIMEOUT_S,
    DEFAULT_RUN_BUDGET_S,
    single_attempt,
)
from crossguard_testkit import MALFORMED_NOT_JSON, MALFORMED_WRONG_SHAPE, FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ELIGIBLE = Eligibility(eligible=True)
A, B = "app/a.py", "app/b.py"
HEAD = {A: "".join(f"a line {n}\n" for n in range(1, 13)), B: "b line 1\nb line 2\n"}
START = 1_000.0


def _ctx(tmp_path: Path, *, max_diff_bytes: int | None = None) -> ReviewContext:
    root = tmp_path / "head"
    for name, text in HEAD.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    limits = {} if max_diff_bytes is None else {"max_diff_bytes": max_diff_bytes}
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=Manifest.model_validate({"gate": {"limits": limits}}),
        head_dir=root,
        changed_files=tuple(ChangedFile(path=name, status="added") for name in HEAD),
    )


def _finding(finding_id: str, file: str, line: int = 2) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "file": file,
            "lines": LineRange(start=line, end=line),
            "resolution": None,
            "resolution_reason": None,
        }
    )


TRIAGED = TriageResult(
    findings=(_finding("a1:0", A), _finding("b1:0", B)),
    escalated_finding_ids=("a1:0", "b1:0"),
    triggers=(EscalationTrigger.NEW_SAST_FINDING,),
)


def _human(*ids: str) -> Verdict:
    return Verdict(
        verdicts=[FindingVerdict(finding_id=i, disposition=Disposition.NEEDS_HUMAN) for i in ids]
    )


VALID = _human("a1:0", "b1:0")


def _two_chunks(tmp_path: Path) -> ReviewContext:
    """A context whose limit puts ``app/a.py`` and ``app/b.py`` in a chunk each."""
    material = build_material(_ctx(tmp_path / "probe"), TRIAGED)
    first = InputParts(
        fixed=material.fixed,
        findings=tuple(e for e in material.findings if e.file == A),
        files=tuple(f for f in material.files if f.path == A),
    )
    return _ctx(tmp_path / "run", max_diff_bytes=rendered_bytes(first))


class _Time:
    """A clock that is a counter, and a sleep that moves it and notes its argument."""

    def __init__(self) -> None:
        self.now = START
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def options(self, **over: object) -> VerifyOptions:
        fields: dict[str, object] = {"clock": self.clock, "sleep": self.sleep, **over}
        return VerifyOptions(**fields)  # type: ignore[arg-type]


class _Always:
    """A provider that raises the same kind on every call; a call can take time."""

    def __init__(self, kind: LLMErrorKind, time: _Time | None = None, takes: float = 0.0) -> None:
        self._kind = kind
        self._time = time
        self._takes = takes
        self.requests: list[LLMRequest] = []

    @property
    def provider(self) -> Provider:
        return Provider.CLAUDE_SUBSCRIPTION

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if self._time is not None:
            self._time.now += min(self._takes, request.timeout_s or self._takes)
        raise LLMError(self._kind, "no text of a provider")


def _limit(kind: LLMErrorKind = LLMErrorKind.RATE_LIMIT) -> LLMError:
    return LLMError(kind, "no text of a provider")


def test_a_rate_limit_is_waited_out_once_and_the_answer_is_kept(tmp_path: Path) -> None:
    time = _Time()
    llm = FakeLLM([_limit(), VALID])

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options())

    assert result.obtained and result.not_obtained_reason is None
    assert time.slept == [BACKOFF_SECONDS[0]]
    assert (result.error_retries, result.schema_retries) == (1, 0)
    assert len(llm.requests) == 2
    (envelope,) = result.envelopes
    assert envelope.verdict == VALID


def test_waits_on_errors_and_invalid_answers_are_counted_apart(tmp_path: Path) -> None:
    time = _Time()
    llm = FakeLLM(
        [
            _limit(),
            MALFORMED_NOT_JSON,
            _limit(LLMErrorKind.TIMEOUT),
            MALFORMED_WRONG_SHAPE,
            VALID,
        ]
    )

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options())

    assert result.obtained
    assert (result.schema_retries, result.error_retries) == (2, 2)
    assert len(llm.requests) == 5
    assert time.slept == [BACKOFF_SECONDS[0], BACKOFF_SECONDS[0]], (
        "each request of the stage starts the schedule again"
    )


def test_a_provider_limited_for_good_ends_the_run_inside_the_default_budget(
    tmp_path: Path,
) -> None:
    """D-31: with the defaults all waiting of the stage is at most 600 seconds."""
    time = _Time()
    llm = _Always(LLMErrorKind.USAGE_LIMIT)

    result = verify(_two_chunks(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options())

    assert DEFAULT_RUN_BUDGET_S == 600.0
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    assert time.slept and sum(time.slept) <= DEFAULT_RUN_BUDGET_S
    assert time.now <= START + DEFAULT_RUN_BUDGET_S
    assert 1 < len(llm.requests) < MAX_ATTEMPTS == 64
    assert result.error_retries == len(time.slept)
    assert result.envelopes == ()
    assert result.not_sent == (
        NotSent("a1:0", NotSentReason.NO_ANSWER, A),
        NotSent("b1:0", NotSentReason.NOT_ATTEMPTED, B),
    ), "the chunk after the one that got no answer is not sent"


@pytest.mark.parametrize("kind", [LLMErrorKind.TIMEOUT, LLMErrorKind.RATE_LIMIT])
def test_calls_that_take_their_whole_time_still_end_inside_the_default_budget(
    tmp_path: Path, kind: LLMErrorKind
) -> None:
    time = _Time()
    llm = _Always(kind, time, takes=DEFAULT_CALL_TIMEOUT_S)

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options())

    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    assert time.now <= START + DEFAULT_RUN_BUDGET_S
    assert 1 < len(llm.requests) < MAX_ATTEMPTS


def test_with_no_waiting_a_run_ends_at_the_first_limit(tmp_path: Path) -> None:
    """D-22: an empty schedule in the options is a run that can be continued later."""
    time = _Time()
    llm = _Always(LLMErrorKind.USAGE_LIMIT)

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options(backoff=()))

    assert len(llm.requests) == 1
    assert time.slept == [] and time.now == START
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    assert result.error_retries == 0


def test_an_answered_chunk_is_kept_when_the_next_one_runs_out_of_time(tmp_path: Path) -> None:
    """D-09: what was obtained stays in the result."""
    time = _Time()
    first = _human("a1:0")
    llm = FakeLLM([first, _limit(LLMErrorKind.USAGE_LIMIT), _human("b1:0")])
    options = time.options(deadline=START + BACKOFF_SECONDS[0])

    result = verify(_two_chunks(tmp_path), TRIAGED, ELIGIBLE, llm, options=options)

    assert len(llm.requests) == 2 and llm.remaining == 1
    assert time.slept == [], "a wait that would end at the deadline is not made"
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    (kept,) = result.envelopes
    assert kept.verdict == first and kept.given_finding_ids == ["a1:0"]
    assert result.not_sent == (NotSent("b1:0", NotSentReason.NO_ANSWER, B),)


def test_without_a_fallback_only_the_callers_provider_is_asked(tmp_path: Path) -> None:
    """D-20: the stage has no second provider of its own."""
    time = _Time()
    llm = FakeLLM()
    not_passed = FakeLLM([VALID], provider=Provider.OLLAMA)

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options())

    assert len(llm.requests) == 1, "unavailable is not waited on"
    assert not_passed.requests == [] and not_passed.remaining == 1
    assert time.slept == []
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert result.envelopes == ()


def test_a_fallback_in_the_options_answers_when_the_primary_is_unavailable(
    tmp_path: Path,
) -> None:
    """D-12: the envelope names the provider that answered; the fallback picks its own model."""
    time = _Time()
    llm = FakeLLM()
    fallback = FakeLLM([VALID], provider=Provider.OLLAMA)
    options = time.options(fallback=fallback, model_id="asked-of-the-primary")

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=options)

    assert result.obtained and time.slept == []
    (primary_request,) = llm.requests
    assert primary_request.model_id == "asked-of-the-primary"
    (fallback_request,) = fallback.requests
    assert fallback_request.model_id == ""
    assert fallback_request.input_text == primary_request.input_text
    (envelope,) = result.envelopes
    assert envelope.provider is Provider.OLLAMA


def test_every_request_has_a_time_limit_of_at_most_the_call_timeout(tmp_path: Path) -> None:
    """D-18: no request reaches a provider without a limit."""
    time = _Time()
    llm = FakeLLM([_limit(), MALFORMED_NOT_JSON, VALID])
    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=time.options())
    assert result.obtained
    assert [request.timeout_s for request in llm.requests] == [DEFAULT_CALL_TIMEOUT_S] * 3

    short = _Time()
    llm = FakeLLM([_limit(), VALID])
    options = short.options(call_timeout_s=42.0, deadline=START + 40.0)
    assert verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=options).obtained
    first, second = llm.requests
    assert first.timeout_s == 40.0, "the time left, when that is less than the call timeout"
    assert second.timeout_s == 40.0 - BACKOFF_SECONDS[0]
    for request in llm.requests:
        assert request.timeout_s is not None and 0 < request.timeout_s <= options.call_timeout_s


def test_single_attempt_is_still_there_for_a_caller_that_wants_no_waiting(
    tmp_path: Path,
) -> None:
    time = _Time()
    llm = FakeLLM([_limit(), VALID])
    options = time.options(completer=single_attempt)

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=options)

    assert len(llm.requests) == 1 and time.slept == []
    assert llm.requests[0].timeout_s is None
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED

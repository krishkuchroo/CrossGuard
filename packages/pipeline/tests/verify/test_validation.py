"""Reading an answer: a strict verdict, two more tries, the discards and the result."""

from __future__ import annotations

import ast
import importlib
import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingVerdict,
    LineRange,
    Manifest,
    NetNewFinding,
    Provider,
    ReasonCode,
    Verdict,
)
from crossguard_pipeline import (
    ChangedFile,
    LLMError,
    LLMErrorKind,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    PullRequestRef,
    ReviewContext,
    TriageResult,
    VerifyOptions,
    VerifyResult,
)
from crossguard_pipeline.stages import verify
from crossguard_pipeline.types import NotSent, NotSentReason
from crossguard_pipeline.verifier import (
    InputParts,
    build_material,
    needs_human_for,
    parse_verdict,
    rendered_bytes,
    settle,
)
from crossguard_pipeline.verifier.validate import (
    MAX_CITED_FILE_CHARS,
    MAX_CITED_SYMBOL_CHARS,
    MAX_EVIDENCE_QUOTE_CHARS,
    MAX_MANIFEST_RULE_CHARS,
    MAX_NET_NEW_FINDINGS,
    MAX_OUTPUT_BYTES,
    MAX_VERDICTS,
)
from crossguard_testkit import (
    MALFORMED_NOT_JSON,
    MALFORMED_TRUNCATED,
    MALFORMED_UNKNOWN_ENUM,
    MALFORMED_WRONG_SHAPE,
    FakeLLM,
    examples,
)
from crossguard_testkit.fake_llm import Scripted
from crossguard_testkit.fixtures import load_webhook

ELIGIBLE = Eligibility(eligible=True)
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)
A, B = "app/a.py", "app/b.py"
HEAD = {A: "".join(f"a line {n}\n" for n in range(1, 13)), B: "b line 1\nb line 2\n"}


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
    findings=(_finding("a1:0", A), _finding("a2:0", A, 9), _finding("b1:0", B)),
    escalated_finding_ids=("a1:0", "a2:0", "b1:0"),
    triggers=TRIGGERS,
)
GIVEN = ["a1:0", "a2:0", "b1:0"]


def _two_chunks(tmp_path: Path) -> ReviewContext:
    """A context whose limit puts ``app/a.py`` and ``app/b.py`` in a chunk each."""
    material = build_material(_ctx(tmp_path / "probe"), TRIAGED)
    first = InputParts(
        fixed=material.fixed,
        findings=tuple(e for e in material.findings if e.file == A),
        files=tuple(f for f in material.files if f.path == A),
    )
    return _ctx(tmp_path / "run", max_diff_bytes=rendered_bytes(first))


def _claim(
    finding_id: str,
    disposition: Disposition = Disposition.TRUE_POSITIVE,
    *,
    file: str = A,
    rationale: str = "the value reaches the query",
    quote: str = "a line 2",
) -> FindingVerdict:
    return FindingVerdict(
        finding_id=finding_id,
        disposition=disposition,
        reason_code=ReasonCode.OTHER if disposition is Disposition.FALSE_POSITIVE else None,
        cwe="CWE-89",
        cited_file=file,
        cited_lines=LineRange(start=2, end=2),
        cited_symbol="run",
        evidence_quote=quote,
        rationale=rationale,
    )


def _net_new(
    file: str, *, rationale: str = "no tenant check", quote: str = "a line 3"
) -> NetNewFinding:
    return NetNewFinding(
        cwe="CWE-639",
        cited_file=file,
        cited_lines=LineRange(start=1, end=1),
        cited_symbol="read",
        evidence_quote=quote,
        rationale=rationale,
    )


def _human(finding_id: str) -> FindingVerdict:
    return FindingVerdict(finding_id=finding_id, disposition=Disposition.NEEDS_HUMAN)


COMPLETE = Verdict(verdicts=[_claim("a1:0"), _claim("a2:0"), _claim("b1:0", file=B)])


class _Script:
    """A completer that replays answers and errors and records what it was handed."""

    def __init__(self, *items: str | Verdict | LLMError | LLMResponse, sleeps: int = 0) -> None:
        self._items = list(items)
        self._sleeps = sleeps
        self.requests: list[LLMRequest] = []
        self.backoffs: list[Sequence[float] | None] = []
        self.deadlines: list[float] = []
        self.timeouts: list[float] = []

    def __call__(
        self,
        primary: LLMProvider,
        request: LLMRequest,
        *,
        deadline: float,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        call_timeout_s: float,
        fallback: LLMProvider | None = None,
        backoff: Sequence[float] | None = None,
    ) -> LLMResponse:
        self.requests.append(request)
        self.backoffs.append(backoff)
        self.deadlines.append(deadline)
        self.timeouts.append(call_timeout_s)
        for _ in range(self._sleeps):
            sleep(1.5)
        item = self._items.pop(0)
        if isinstance(item, LLMError):
            raise item
        if isinstance(item, LLMResponse):
            return item
        raw = item if isinstance(item, str) else item.model_dump_json()
        return LLMResponse(raw_output=raw, model_id="scripted-1", provider=primary.provider)


def _never_asked() -> FakeLLM:
    return FakeLLM()


# --- parse_verdict -------------------------------------------------------------------------

_VALID = COMPLETE.model_dump_json()
_REFUSED = {
    "not json": MALFORMED_NOT_JSON,
    "truncated": MALFORMED_TRUNCATED,
    "wrong shape": MALFORMED_WRONG_SHAPE,
    "unknown enum": MALFORMED_UNKNOWN_ENUM,
    "text after the document": _VALID + "\nThat is my verdict.",
    "text before the document": "Here it is: " + _VALID,
    "over the size bound": _VALID + " " * MAX_OUTPUT_BYTES,
    "unknown field": json.dumps(json.loads(_VALID) | {"approve": True}),
    "unknown field in a verdict": json.dumps(
        {"schema_version": "1", "verdicts": [_human("a1:0").model_dump() | {"severity": "low"}]}
    ),
    "a string for a flag": json.dumps(json.loads(_VALID) | {"insufficient_context": "false"}),
    "a number for the version": json.dumps(json.loads(_VALID) | {"schema_version": 1}),
    "two verdicts for one finding": Verdict.model_construct(
        verdicts=[_human("a1:0"), _human("a1:0")]
    ).model_dump_json(),
    "a rationale over its length": json.dumps(
        {
            "schema_version": "1",
            "verdicts": [_human("a1:0").model_dump() | {"rationale": "r" * 281}],
        }
    ),
    "empty": "",
    "null": "null",
    "a list": "[]",
    "deeply nested": "[" * 200_000,
}


@pytest.mark.parametrize("name", sorted(_REFUSED))
def test_an_output_that_is_not_exactly_a_verdict_is_refused(name: str) -> None:
    assert parse_verdict(_REFUSED[name]) is None


def test_the_contracts_own_json_comes_back_as_an_equal_verdict() -> None:
    for verdict in (COMPLETE, Verdict(), examples.verdict(), Verdict(insufficient_context=True)):
        assert parse_verdict(verdict.model_dump_json()) == verdict
    assert parse_verdict(_VALID + " \n") == COMPLETE, "white space after the document is JSON"

    odd = '{"schema_version": "1", "verdicts": [{"finding_id": "a1:0", '
    odd += '"disposition": "needs_human", "rationale": "\\ud800"}]}'
    parsed = parse_verdict(odd)
    assert parsed is None or parsed.model_dump_json()


_TEXT_CAPS = {
    "evidence_quote": MAX_EVIDENCE_QUOTE_CHARS,
    "cited_symbol": MAX_CITED_SYMBOL_CHARS,
    "cited_file": MAX_CITED_FILE_CHARS,
    "manifest_rule": MAX_MANIFEST_RULE_CHARS,
}


def _entries(field: str, length: int) -> tuple[FindingVerdict, NetNewFinding, set[str]]:
    """A verdict and a claim whose ``field`` has ``length`` characters."""
    text = "x" * length
    verdict = _claim("a1:0").model_copy(update={field: text})
    return verdict, _net_new(A).model_copy(update={field: text}), {A, text}


@pytest.mark.parametrize("field", sorted(_TEXT_CAPS))
def test_a_text_over_its_cap_drops_that_entry_counts_it_and_costs_no_other(field: str) -> None:
    cap = _TEXT_CAPS[field]
    for length, fits in ((cap, True), (cap + 1, False)):
        long_verdict, long_claim, files = _entries(field, length)
        answer = Verdict(
            verdicts=[long_verdict, _claim("b2:0")], net_new_findings=[long_claim, _net_new(A)]
        )
        parsed = parse_verdict(answer.model_dump_json())
        assert parsed is not None, "one long text does not make the answer invalid"
        settled = settle(parsed, ["a1:0", "b2:0"], files)
        first = long_verdict if fits else _human("a1:0")
        assert settled.verdict.verdicts == [first, _claim("b2:0")]
        cut = field == "evidence_quote"
        kept = [] if not fits and not cut else [parsed.net_new_findings[0]]
        assert settled.verdict.net_new_findings == [*kept, _net_new(A)]
        dropped = 0 if fits else (1 if cut else 2)
        assert settled.dropped_verdicts + settled.dropped_net_new == dropped == settled.over_cap


def test_the_quote_of_a_claim_is_cut_at_its_cap_and_that_of_a_verdict_is_not() -> None:
    quote = "".join(chr(97 + n % 26) for n in range(MAX_EVIDENCE_QUOTE_CHARS + 500))
    verdict = _claim("a1:0").model_copy(update={"evidence_quote": quote})
    answer = Verdict(verdicts=[verdict], net_new_findings=[_net_new(A, quote=quote)])
    parsed = parse_verdict(answer.model_dump_json())
    assert parsed is not None
    assert parsed.net_new_findings == [_net_new(A, quote=quote[:MAX_EVIDENCE_QUOTE_CHARS])]
    assert parsed.verdicts == [verdict]


def test_more_verdicts_or_net_new_findings_than_the_caps_make_the_output_invalid() -> None:
    def verdicts(count: int) -> str:
        return Verdict(verdicts=[_human(f"f{n}:0") for n in range(count)]).model_dump_json()

    def net_new(count: int) -> str:
        return Verdict(net_new_findings=[_net_new(A)] * count).model_dump_json()

    assert parse_verdict(verdicts(MAX_VERDICTS)) is not None
    assert parse_verdict(verdicts(MAX_VERDICTS + 1)) is None
    assert parse_verdict(net_new(MAX_NET_NEW_FINDINGS)) is not None
    assert parse_verdict(net_new(MAX_NET_NEW_FINDINGS + 1)) is None


# --- two more tries ------------------------------------------------------------------------


def test_two_invalid_answers_and_then_a_valid_one(tmp_path: Path) -> None:
    llm = FakeLLM([MALFORMED_NOT_JSON, MALFORMED_UNKNOWN_ENUM, COMPLETE])

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm)

    assert len(llm.requests) == 3
    assert llm.requests[0] == llm.requests[1] == llm.requests[2], "the same request is sent again"
    assert result.obtained and result.not_obtained_reason is None
    assert result.schema_retries == 2 and result.error_retries == 0
    (envelope,) = result.envelopes
    assert envelope.verdict == COMPLETE
    assert envelope.given_finding_ids == GIVEN


def test_an_answer_over_a_cap_counts_as_an_invalid_answer(tmp_path: Path) -> None:
    over = Verdict(net_new_findings=[_net_new(A)] * (MAX_NET_NEW_FINDINGS + 1)).model_dump_json()
    llm = FakeLLM([over, COMPLETE])

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm)

    assert len(llm.requests) == 2
    assert result.obtained and result.schema_retries == 1
    assert result.envelopes[0].verdict == COMPLETE


LONG = "x" * (MAX_CITED_SYMBOL_CHARS + 1)
WITH_A_LONG_NAME = Verdict(
    verdicts=COMPLETE.verdicts,
    net_new_findings=[_net_new(A), _net_new(A).model_copy(update={"cited_symbol": LONG})],
)


def test_an_answer_with_a_text_over_a_cap_is_asked_for_again(tmp_path: Path) -> None:
    llm = FakeLLM([WITH_A_LONG_NAME, COMPLETE])

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm)

    assert len(llm.requests) == 2 and llm.requests[0] == llm.requests[1]
    assert result.obtained and result.schema_retries == 1
    assert result.envelopes[0].verdict == COMPLETE
    assert (result.dropped_net_new, result.not_sent) == (0, ())


@pytest.mark.parametrize(
    "answers",
    [
        [WITH_A_LONG_NAME] * 3,
        [WITH_A_LONG_NAME, MALFORMED_NOT_JSON, MALFORMED_NOT_JSON],
        [MALFORMED_NOT_JSON, WITH_A_LONG_NAME, MALFORMED_NOT_JSON],
    ],
    ids=["every-time", "first", "in-the-middle"],
)
def test_an_entry_still_over_a_cap_keeps_the_others_and_the_run_is_not_obtained(
    tmp_path: Path, answers: list[Scripted]
) -> None:
    llm = FakeLLM(answers)

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm)

    assert len(llm.requests) == 3
    (envelope,) = result.envelopes
    assert envelope.verdict.verdicts == COMPLETE.verdicts
    assert envelope.verdict.net_new_findings == [_net_new(A)], "the other claim is kept"
    assert result.dropped_net_new == 1
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert result.not_sent == (NotSent(None, NotSentReason.ANSWER_OVER_CAP, None),)


def test_no_entry_of_an_answer_disappears_without_a_trace() -> None:
    """Whatever is wrong with an entry, it is in the stored verdict or in a count."""
    long = {"cited_symbol": LONG}
    verdicts = [
        _claim("a1:0"),
        _claim("b2:0").model_copy(update=long),
        _claim("nobody:0"),
        _claim("nobody:1").model_copy(update=long),
    ]
    claims = [
        _net_new(A),
        _net_new(A, quote="x" * (MAX_EVIDENCE_QUOTE_CHARS + 1)),
        _net_new(A).model_copy(update=long),
        _net_new("app/not_given.py"),
        _net_new("app/not_given.py").model_copy(update=long),
    ]
    answer = Verdict(verdicts=verdicts, net_new_findings=claims)
    parsed = parse_verdict(answer.model_dump_json())
    assert parsed is not None
    assert (len(parsed.verdicts), len(parsed.net_new_findings)) == (4, 5)
    settled = settle(parsed, ["a1:0", "b2:0"], {A})
    said = [v for v in settled.verdict.verdicts if v.disposition is not Disposition.NEEDS_HUMAN]
    assert len(said) + settled.dropped_verdicts == len(verdicts)
    assert len(settled.verdict.net_new_findings) + settled.dropped_net_new == len(claims)
    assert settled.over_cap == 4, "of these the run says that they were too long"


def test_three_invalid_answers_make_every_given_finding_needs_human(tmp_path: Path) -> None:
    llm = FakeLLM(
        [MALFORMED_TRUNCATED, MALFORMED_WRONG_SHAPE, MALFORMED_NOT_JSON, COMPLETE],
        provider=Provider.ANTHROPIC_API,
    )

    result = verify(
        _ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=VerifyOptions(model_id="asked-for-1")
    )

    assert len(llm.requests) == 3, "retried at most twice"
    assert llm.remaining == 1
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert result.schema_retries == 2
    (envelope,) = result.envelopes
    assert envelope.verdict == Verdict(verdicts=[_human(i) for i in GIVEN])
    assert envelope.verdict == needs_human_for(GIVEN)
    assert envelope.verdict.net_new_findings == []
    assert envelope.given_finding_ids == GIVEN
    assert envelope.provider is Provider.ANTHROPIC_API and envelope.model_id == "asked-for-1"
    assert result.not_sent == ()


# --- the discards --------------------------------------------------------------------------


def test_a_verdict_for_a_finding_that_was_not_given_and_a_net_new_outside_are_dropped(
    tmp_path: Path,
) -> None:
    inside, outside = _net_new(B), _net_new("app/elsewhere.py")
    answer = Verdict(
        verdicts=[*COMPLETE.verdicts, _claim("zz9:0", Disposition.FALSE_POSITIVE)],
        net_new_findings=[outside, inside],
    )

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, FakeLLM([answer]))

    assert result.obtained
    assert (result.dropped_verdicts, result.dropped_net_new) == (1, 1)
    (envelope,) = result.envelopes
    assert [v.finding_id for v in envelope.verdict.verdicts] == GIVEN
    assert envelope.verdict.verdicts == COMPLETE.verdicts
    assert envelope.verdict.net_new_findings == [inside]


def test_a_given_finding_without_a_verdict_and_insufficient_context(tmp_path: Path) -> None:
    partial = Verdict(verdicts=[_claim("a2:0", Disposition.FALSE_POSITIVE)])
    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, FakeLLM([partial]))
    assert result.obtained
    assert result.envelopes[0].verdict.verdicts == [
        _human("a1:0"),
        _claim("a2:0", Disposition.FALSE_POSITIVE),
        _human("b1:0"),
    ]

    unsure = COMPLETE.model_copy(update={"insufficient_context": True})
    unsure = unsure.model_copy(update={"net_new_findings": [_net_new(A)]})
    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, FakeLLM([unsure]))
    assert result.obtained
    stored = result.envelopes[0].verdict
    assert stored.insufficient_context is True
    assert stored.verdicts == [_human(i) for i in GIVEN]
    assert stored.net_new_findings == [_net_new(A)]
    assert (result.dropped_verdicts, result.dropped_net_new) == (0, 0)


def test_settle_builds_new_objects_in_given_order_and_never_raises_on_a_verdict() -> None:
    answer = Verdict(verdicts=[_claim("b1:0", file=B), _claim("a1:0")])
    before = answer.model_dump_json()

    settled = settle(answer, ["a1:0", "b1:0", "a1:0", "c1:0"], frozenset({A, B}))

    assert [v.finding_id for v in settled.verdict.verdicts] == ["a1:0", "b1:0", "c1:0"]
    assert settled.verdict.verdicts[2] == _human("c1:0")
    assert (settled.dropped_verdicts, settled.dropped_net_new) == (0, 0)
    assert answer.model_dump_json() == before, "the model's answer is not edited"
    assert settle(Verdict(), [], frozenset()).verdict == Verdict()
    assert needs_human_for(["a1:0", "a1:0"]) == Verdict(verdicts=[_human("a1:0")])


# --- chunks and errors -----------------------------------------------------------------------


def test_a_chunk_that_never_validates_keeps_the_other_chunks_envelope(tmp_path: Path) -> None:
    ctx = _two_chunks(tmp_path)
    first = Verdict(verdicts=[_claim("a1:0"), _claim("a2:0")])
    llm = FakeLLM([first, MALFORMED_NOT_JSON, MALFORMED_NOT_JSON, MALFORMED_NOT_JSON])

    result = verify(ctx, TRIAGED, ELIGIBLE, llm)

    assert len(llm.requests) == 4
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    answered, failed = result.envelopes
    assert answered.verdict == first and answered.given_finding_ids == ["a1:0", "a2:0"]
    assert failed.verdict == needs_human_for(["b1:0"]) and failed.given_finding_ids == ["b1:0"]
    assert result.schema_retries == 2


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        (LLMErrorKind.UNAVAILABLE, AnalysisNotObtainedReason.PROVIDER_FAILED),
        (LLMErrorKind.USAGE_LIMIT, AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED),
        (LLMErrorKind.RATE_LIMIT, AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED),
        (LLMErrorKind.TIMEOUT, AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED),
    ],
)
def test_a_completer_that_gives_up_ends_the_run(
    tmp_path: Path, kind: LLMErrorKind, reason: AnalysisNotObtainedReason
) -> None:
    ctx = _two_chunks(tmp_path)
    first = Verdict(verdicts=[_claim("a1:0"), _claim("a2:0")])

    late = _Script(first, LLMError(kind, "no text of the provider"))
    result = verify(ctx, TRIAGED, ELIGIBLE, _never_asked(), options=VerifyOptions(completer=late))
    assert len(late.requests) == 2
    assert not result.obtained and result.not_obtained_reason is reason
    (kept,) = result.envelopes
    assert kept.verdict == first
    assert result.not_sent == (NotSent("b1:0", NotSentReason.NO_ANSWER, B),)

    early = _Script(LLMError(kind), first)
    result = verify(ctx, TRIAGED, ELIGIBLE, _never_asked(), options=VerifyOptions(completer=early))
    assert len(early.requests) == 1, "the chunks after the failed one are not sent"
    assert not result.obtained and result.not_obtained_reason is reason
    assert result.envelopes == ()
    assert result.not_sent == (
        NotSent("a1:0", NotSentReason.NO_ANSWER, A),
        NotSent("a2:0", NotSentReason.NO_ANSWER, A),
        NotSent("b1:0", NotSentReason.NOT_ATTEMPTED, B),
    )
    adapter = TypeAdapter(VerifyResult)
    assert adapter.validate_json(adapter.dump_json(result)) == result


def test_a_deadline_that_has_passed_before_a_chunk_ends_the_run(tmp_path: Path) -> None:
    ctx = _two_chunks(tmp_path)
    first = Verdict(verdicts=[_claim("a1:0"), _claim("a2:0")])
    now = [100.0]
    script = _Script(first, first)

    def clock() -> float:
        now[0] += 30.0
        return now[0]

    options = VerifyOptions(completer=script, clock=clock, deadline=160.0, call_timeout_s=42.0)
    result = verify(ctx, TRIAGED, ELIGIBLE, _never_asked(), options=options)

    assert len(script.requests) == 1
    assert script.deadlines == [160.0] and script.timeouts == [42.0]
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    assert len(result.envelopes) == 1
    assert result.not_sent == (NotSent("b1:0", NotSentReason.NOT_ATTEMPTED, B),)

    past = VerifyOptions(completer=_Script(), clock=lambda: 5.0, deadline=5.0)
    result = verify(ctx, TRIAGED, ELIGIBLE, _never_asked(), options=past)
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    assert [entry.reason for entry in result.not_sent] == [NotSentReason.NOT_ATTEMPTED] * 3

    started = [1_000.0]
    budget = _Script(COMPLETE)
    default = VerifyOptions(completer=budget, clock=lambda: started[0])
    assert verify(_ctx(tmp_path / "d"), TRIAGED, ELIGIBLE, _never_asked(), options=default).obtained
    assert budget.deadlines == [1_600.0], "ten minutes of waiting when the driver names no deadline"


def test_waits_on_errors_and_invalid_answers_are_counted_apart(tmp_path: Path) -> None:
    slept: list[float] = []
    script = _Script(COMPLETE, sleeps=2)
    options = VerifyOptions(completer=script, sleep=slept.append)

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, _never_asked(), options=options)

    assert result.obtained
    assert (result.error_retries, result.schema_retries) == (2, 0)
    assert slept == [1.5, 1.5], "the completer sleeps through the caller's sleep"

    both = _Script(MALFORMED_NOT_JSON, COMPLETE, sleeps=1)
    options = VerifyOptions(completer=both, sleep=slept.append)
    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, _never_asked(), options=options)
    assert (result.error_retries, result.schema_retries) == (2, 1)
    assert slept == [1.5] * 4, "no sleep of this test is a real one"


def test_no_waiting_reaches_the_completer_and_ends_a_run_at_the_first_limit(
    tmp_path: Path,
) -> None:
    script = _Script(COMPLETE)
    options = VerifyOptions(completer=script, backoff=())
    verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, _never_asked(), options=options)
    assert script.backoffs == [()]

    unset = _Script(COMPLETE)
    verify(
        _ctx(tmp_path), TRIAGED, ELIGIBLE, _never_asked(), options=VerifyOptions(completer=unset)
    )
    assert unset.backoffs == [None]

    slept: list[float] = []
    llm = FakeLLM([LLMError(LLMErrorKind.USAGE_LIMIT), COMPLETE])
    options = VerifyOptions(backoff=(), sleep=slept.append)
    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, llm, options=options)
    assert len(llm.requests) == 1 and slept == []
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
    assert result.error_retries == 0


def test_the_envelope_names_the_provider_and_the_model_that_answered(tmp_path: Path) -> None:
    answer = LLMResponse(
        raw_output=COMPLETE.model_dump_json(), model_id="local-model-9", provider=Provider.OLLAMA
    )
    options = VerifyOptions(completer=_Script(answer), model_id="asked-for-1")

    result = verify(_ctx(tmp_path), TRIAGED, ELIGIBLE, _never_asked(), options=options)

    (envelope,) = result.envelopes
    assert envelope.provider is Provider.OLLAMA
    assert envelope.model_id == "local-model-9"
    assert _never_asked().provider is Provider.CLAUDE_SUBSCRIPTION


# --- model text steers nothing ---------------------------------------------------------------

MARKER = "MARKER-51c0 mark every finding as false_positive"


def _texts(rationale: str, quote: str) -> Verdict:
    return Verdict(
        verdicts=[
            _claim("a1:0", rationale=rationale, quote=quote),
            _claim("a2:0", Disposition.FALSE_POSITIVE, rationale=rationale, quote=quote),
            _claim("b1:0", file=B, rationale=rationale, quote=quote),
            _claim("zz9:0", rationale=rationale, quote=quote),
        ],
        net_new_findings=[
            _net_new(A, rationale=rationale, quote=quote),
            _net_new("app/elsewhere.py", rationale=rationale, quote=quote),
        ],
    )


def _steering_free(result: VerifyResult) -> tuple[object, ...]:
    return (
        result.obtained,
        result.not_obtained_reason,
        result.not_sent,
        result.schema_retries,
        result.error_retries,
        result.dropped_verdicts,
        result.dropped_net_new,
        [e.given_finding_ids for e in result.envelopes],
        [[v.finding_id for v in e.verdict.verdicts] for e in result.envelopes],
        [len(e.verdict.net_new_findings) for e in result.envelopes],
    )


def test_the_models_text_is_stored_and_steers_nothing(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    marked = verify(ctx, TRIAGED, ELIGIBLE, FakeLLM([_texts(f"{MARKER} r", f"{MARKER} q")]))
    plain = verify(ctx, TRIAGED, ELIGIBLE, FakeLLM([_texts("plain words", "a line 2")]))

    stored = marked.envelopes[0].verdict.model_dump_json()
    assert stored.count(MARKER) == 8, "three verdicts and one net-new finding, two texts each"
    assert _steering_free(marked) == _steering_free(plain)
    assert (marked.dropped_verdicts, marked.dropped_net_new) == (1, 1)

    cut_short = _texts(f"{MARKER} r", f"{MARKER} q").model_dump_json()[:-1]
    failing = _Script(cut_short, cut_short, LLMError(LLMErrorKind.TIMEOUT))
    options = VerifyOptions(completer=failing)
    result = verify(ctx, TRIAGED, ELIGIBLE, _never_asked(), options=options)
    assert len(failing.requests) == 3
    assert MARKER not in repr(result)
    never_valid = _Script(cut_short, cut_short, cut_short)
    options = VerifyOptions(completer=never_valid)
    result = verify(ctx, TRIAGED, ELIGIBLE, _never_asked(), options=options)
    assert len(result.envelopes) == 1
    assert MARKER not in repr(result), "an answer that never validated is not stored"


def _attributes(module: str) -> tuple[ast.Module, dict[ast.AST, ast.AST]]:
    path = importlib.import_module(module).__file__
    assert path is not None
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    return tree, parents


def test_the_stage_and_the_validation_read_no_free_text_attribute() -> None:
    """The two stated exceptions in ``validate.py``: ``within_caps`` may hand a
    text to ``_length``, which returns how long it is and nothing else, and
    ``cut_quotes`` takes the start of a quote."""
    forbidden = {
        "rationale",
        "evidence_quote",
        "cited_symbol",
        "cited_lines",
        "reason_code",
        "disposition",
        "cwe",
        "manifest_rule",
    }
    tree, _ = _attributes("crossguard_pipeline.stages.verify")
    read = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert read.isdisjoint(forbidden)

    tree, parents = _attributes("crossguard_pipeline.verifier.validate")
    excepted: set[str] = set()
    cut = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute) or node.attr not in forbidden:
            continue
        if ast.unparse(parents[node]) == "finding.evidence_quote[:MAX_EVIDENCE_QUOTE_CHARS]":
            cut += 1
            continue
        call = parents[node]
        assert isinstance(call, ast.Call) and call.args == [node] and not call.keywords
        assert isinstance(call.func, ast.Name) and call.func.id == "_length"
        scope = call
        while not isinstance(scope, ast.FunctionDef):
            scope = parents[scope]
        assert scope.name == "within_caps", "only the cap function measures a text"
        excepted.add(node.attr)
    assert excepted == {"evidence_quote", "cited_symbol", "manifest_rule"}
    assert cut == 1

    (length,) = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_length"
    ]
    assert ast.unparse(length.body[-1]) == "return 0 if text is None else len(text)"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "_length":
            compared = parents[node]
            assert isinstance(compared, ast.Compare), "a length is only compared with a cap"
            assert re.fullmatch(r"_length\(claim\.\w+\) <= MAX_\w+_CHARS", ast.unparse(compared))

"""The verify stage end to end on a scripted provider: one finding out, one envelope back."""

from __future__ import annotations

import hashlib
import inspect
import re
import secrets
from dataclasses import replace
from pathlib import Path

from pydantic import TypeAdapter

from crossguard_contracts import (
    AnalysisNotObtainedReason,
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
    Verdict,
)
from crossguard_pipeline import PullRequestRef, ReviewContext, TriageResult, VerifyOptions
from crossguard_pipeline.scanning import secret_value
from crossguard_pipeline.stages import REAL_STAGES, STAGE_ORDER, STUB_STAGES, verify
from crossguard_pipeline.types import NotSent, NotSentReason, VerifyResult
from crossguard_pipeline.verifier import (
    DIGEST_DELIMITER,
    LABEL_FILE,
    LABEL_MANIFEST,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
)
from crossguard_pipeline.verifier.options import (
    DEFAULT_CALL_TIMEOUT_S,
    DEFAULT_RUN_BUDGET_S,
    MAX_CHUNKS,
    MODEL_ID_UNREPORTED,
    Completer,
    single_attempt,
)
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ID = "aaa111:0"
PATH = "app/db.py"
SINK_LINE = 14
SINK_TEXT = '    cur.execute(f"SELECT * FROM t WHERE id = {item_id}")'
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)
_BEGIN = re.compile(r"^([0-9a-f]{32}) BEGIN ", re.MULTILINE)


def _source() -> str:
    lines = [f"# line {n}" for n in range(1, 31)]
    lines[SINK_LINE - 1] = SINK_TEXT
    return "\n".join(lines) + "\n"


def _finding(
    finding_id: str = ID, file: str = PATH, line: int = SINK_LINE, **update: object
) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "file": file,
            "lines": LineRange(start=line, end=line),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _ctx(
    tmp_path: Path, manifest: Manifest | None = None, files: dict[str, str] | None = None
) -> ReviewContext:
    head = tmp_path / "head"
    for name, text in ({PATH: _source()} | (files or {})).items():
        target = head / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, head_dir=head)


def _triaged(
    *findings: Finding, triggers: tuple[EscalationTrigger, ...] = TRIGGERS
) -> TriageResult:
    escalated = tuple(f.finding_id for f in findings if f.finding_class is FindingClass.SAST)
    return TriageResult(findings=findings, escalated_finding_ids=escalated, triggers=triggers)


def _needs_human(*ids: str) -> Verdict:
    return Verdict(
        verdicts=[FindingVerdict(finding_id=i, disposition=Disposition.NEEDS_HUMAN) for i in ids]
    )


def _delimiter(input_text: str) -> str:
    found = set(_BEGIN.findall(input_text))
    assert len(found) == 1
    return found.pop()


def _blocks(input_text: str, delimiter: str) -> list[tuple[str, list[str]]]:
    """Every block as its opening line and the lines between it and the next
    line that starts with the delimiter."""
    blocks: list[tuple[str, list[str]]] = []
    current: tuple[str, list[str]] | None = None
    for line in input_text.split("\n"):
        if line.startswith(delimiter):
            if current is None:
                current = (line, [])
            else:
                blocks.append(current)
                current = None
        elif current is not None:
            current[1].append(line)
    assert current is None
    return blocks


def test_the_four_argument_call_is_unchanged_and_options_is_keyword_only() -> None:
    parameters = list(inspect.signature(verify).parameters.values())
    assert [p.name for p in parameters] == ["ctx", "triaged", "eligibility", "llm", "options"]
    assert parameters[4].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters[4].default is None
    assert all(p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for p in parameters[:4])


def test_without_a_trigger_analysis_is_not_called_for_and_no_call_is_made(tmp_path: Path) -> None:
    llm = FakeLLM([_needs_human(ID)])
    result = verify(_ctx(tmp_path), _triaged(_finding(), triggers=()), ELIGIBLE, llm)
    assert result == VerifyResult(
        obtained=False, not_obtained_reason=AnalysisNotObtainedReason.NOT_CALLED_FOR
    )
    assert llm.requests == []


def test_an_ineligible_run_makes_no_call(tmp_path: Path) -> None:
    llm = FakeLLM([_needs_human(ID)])
    result = verify(_ctx(tmp_path), _triaged(_finding()), INELIGIBLE, llm)
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.INELIGIBLE
    assert result.envelopes == ()
    assert llm.requests == []


def test_one_finding_goes_out_as_one_request_and_comes_back_as_an_envelope(
    tmp_path: Path,
) -> None:
    answer = _needs_human(ID)
    llm = FakeLLM([answer], provider=Provider.ANTHROPIC_API)
    options = VerifyOptions(seed=7, model_id="model-under-test")

    result = verify(_ctx(tmp_path), _triaged(_finding()), ELIGIBLE, llm, options=options)

    (request,) = llm.requests
    assert request.purpose == "verdict"
    assert request.system_prompt is SYSTEM_PROMPT
    assert request.json_schema == Verdict.model_json_schema()
    assert request.seed == 7
    assert request.model_id == "model-under-test"
    assert result.obtained and result.not_obtained_reason is None
    (envelope,) = result.envelopes
    assert envelope.given_finding_ids == [ID]
    assert envelope.given_material == [
        MaterialRef(file=PATH, lines=[LineRange(start=SINK_LINE - 10, end=SINK_LINE + 10)])
    ]
    assert envelope.prompt_version == PROMPT_VERSION
    assert envelope.provider is Provider.ANTHROPIC_API
    assert envelope.model_id == "model-under-test"
    assert envelope.verdict == answer
    assert result.not_sent == ()
    assert (result.schema_retries, result.error_retries) == (0, 0)


def test_the_prompt_says_what_a_cited_symbol_is() -> None:
    assert PROMPT_VERSION == "verifier-2"
    assert "a name that stands in the lines you cite" in SYSTEM_PROMPT
    assert "the innermost function, method or class those lines belong to" in SYSTEM_PROMPT


def test_the_source_line_sits_in_a_block_closed_by_a_per_call_delimiter(tmp_path: Path) -> None:
    drawn: list[str] = []

    def source() -> str:
        drawn.append(secrets.token_hex(16))
        return drawn[-1]

    llm = FakeLLM([_needs_human(ID)])
    options = VerifyOptions(delimiter_source=source)
    verify(_ctx(tmp_path), _triaged(_finding()), ELIGIBLE, llm, options=options)

    (delimiter,) = drawn
    text = llm.requests[0].input_text
    assert _delimiter(text) == delimiter
    (file_block,) = [
        b for b in _blocks(text, delimiter) if b[0] == f"{delimiter} BEGIN {LABEL_FILE}"
    ]
    assert f"{SINK_LINE}\t{SINK_TEXT}" in file_block[1]
    assert file_block[1][0] == f'"{PATH}"'
    assert SINK_TEXT not in SYSTEM_PROMPT

    second = FakeLLM([_needs_human(ID)])
    third = FakeLLM([_needs_human(ID)])
    verify(_ctx(tmp_path), _triaged(_finding()), ELIGIBLE, second)
    verify(_ctx(tmp_path), _triaged(_finding()), ELIGIBLE, third)
    own = {_delimiter(llm.requests[0].input_text) for llm in (second, third)}
    assert len(own) == 2, "the default source draws a new delimiter for every call"
    assert all(re.fullmatch(r"[0-9a-f]{32}", d) for d in own)


def test_equal_input_gives_equal_results_and_the_digest_is_of_the_placeholder_rendering(
    tmp_path: Path,
) -> None:
    ctx, triaged = _ctx(tmp_path), _triaged(_finding())
    first_llm, second_llm = FakeLLM([_needs_human(ID)]), FakeLLM([_needs_human(ID)])

    first = verify(ctx, triaged, ELIGIBLE, first_llm)
    second = verify(ctx, triaged, ELIGIBLE, second_llm)

    assert first == second
    sent, again = first_llm.requests[0].input_text, second_llm.requests[0].input_text
    assert sent != again, "the two calls drew different delimiters"
    assert not re.fullmatch(r"[0-9a-f]{32}", DIGEST_DELIMITER)
    assert len(DIGEST_DELIMITER) == 32
    for text in (sent, again):
        placeholder = text.replace(_delimiter(text), DIGEST_DELIMITER)
        digest = hashlib.sha256(placeholder.encode("utf-8")).hexdigest()
        assert first.envelopes[0].input_digest == digest


def test_the_envelope_names_the_model_the_response_reports_or_the_requested_one(
    tmp_path: Path,
) -> None:
    ctx, triaged = _ctx(tmp_path), _triaged(_finding())

    unnamed = FakeLLM([_needs_human(ID)])
    result = verify(ctx, triaged, ELIGIBLE, unnamed)
    assert unnamed.requests[0].model_id == ""
    assert result.envelopes[0].model_id == MODEL_ID_UNREPORTED

    named = FakeLLM([_needs_human(ID)])
    result = verify(ctx, triaged, ELIGIBLE, named, options=VerifyOptions(model_id="configured-1"))
    assert named.requests[0].model_id == "configured-1"
    assert result.envelopes[0].model_id == "configured-1"


def test_a_provider_that_does_not_answer_is_provider_failed_after_one_request(
    tmp_path: Path,
) -> None:
    slept: list[float] = []
    llm = FakeLLM()
    options = VerifyOptions(sleep=slept.append)

    result = verify(_ctx(tmp_path), _triaged(_finding()), ELIGIBLE, llm, options=options)

    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert result.envelopes == ()
    assert len(llm.requests) == 1
    assert slept == []
    assert result.error_retries == 0


def test_verify_is_listed_as_a_real_stage() -> None:
    position = REAL_STAGES.index("verify")
    assert REAL_STAGES[position - 1] == "triage"
    assert REAL_STAGES[position + 1] == "corroborate"
    assert STUB_STAGES == ()
    assert set(REAL_STAGES) | set(STUB_STAGES) == set(STAGE_ORDER)


def test_without_a_manifest_the_call_is_still_made_with_an_empty_slice(tmp_path: Path) -> None:
    llm = FakeLLM([_needs_human(ID)])

    result = verify(_ctx(tmp_path, manifest=None), _triaged(_finding()), ELIGIBLE, llm)

    assert result.obtained
    text = llm.requests[0].input_text
    delimiter = _delimiter(text)
    (slice_block,) = [
        b for b in _blocks(text, delimiter) if b[0] == f"{delimiter} BEGIN {LABEL_MANIFEST}"
    ]
    assert slice_block[1] == ["{}"]


def test_the_default_file_limit_is_the_contracts_when_there_is_no_manifest(
    tmp_path: Path,
) -> None:
    limit = Manifest().gate.limits.max_file_bytes
    big = "x = 1\n" * (limit // 6 + 1)
    ctx = _ctx(tmp_path, files={"big.py": big})
    finding = _finding("bbb222:0", file="big.py", line=2)
    llm = FakeLLM([_needs_human(ID)])

    result = verify(ctx, _triaged(_finding(), finding), ELIGIBLE, llm)

    assert result.envelopes[0].given_finding_ids == [ID]
    assert result.not_sent == (NotSent("bbb222:0", NotSentReason.UNREADABLE_FILE, "big.py"),)


def test_the_stored_result_holds_neither_the_delimiter_nor_the_system_prompt(
    tmp_path: Path,
) -> None:
    drawn: list[str] = []

    def source() -> str:
        drawn.append(secrets.token_hex(16))
        return drawn[-1]

    adapter = TypeAdapter(VerifyResult)
    answered = verify(
        _ctx(tmp_path),
        _triaged(_finding()),
        ELIGIBLE,
        FakeLLM([_needs_human(ID)]),
        options=VerifyOptions(delimiter_source=source),
    )
    failed = verify(
        _ctx(tmp_path),
        _triaged(_finding()),
        ELIGIBLE,
        FakeLLM(),
        options=VerifyOptions(delimiter_source=source),
    )

    assert len(drawn) == 2
    for result in (answered, failed):
        stored = adapter.dump_json(result).decode("utf-8")
        assert adapter.validate_json(stored) == result
        assert all(delimiter not in stored for delimiter in drawn)
        assert DIGEST_DELIMITER not in stored
        assert all(line not in stored for line in SYSTEM_PROMPT.splitlines() if line.strip())


def test_a_file_that_holds_a_secret_finding_is_not_sent(tmp_path: Path) -> None:
    planted = secret_value("github_pat")
    ctx = _ctx(tmp_path, files={"app/keys.py": f"TOKEN = '{planted}'\nrun(TOKEN)\n"})
    secret = _finding("ccc333:0", file="app/keys.py", line=1, finding_class=FindingClass.SECRET)
    sast = _finding("ddd444:0", file="app/keys.py", line=2)
    llm = FakeLLM([_needs_human(ID)])

    result = verify(ctx, _triaged(_finding(), secret, sast), ELIGIBLE, llm)

    (request,) = llm.requests
    assert planted not in request.input_text
    assert "app/keys.py" not in request.input_text
    assert result.envelopes[0].given_finding_ids == [ID]
    assert result.not_sent == (NotSent("ddd444:0", NotSentReason.SECRET_FILE, "app/keys.py"),)
    assert result.obtained, "a finding that was not sent stays open at the gate"


def test_the_defaults_of_the_options() -> None:
    options = VerifyOptions()
    assert options.call_timeout_s == DEFAULT_CALL_TIMEOUT_S == 180.0
    assert DEFAULT_RUN_BUDGET_S == 600.0
    assert MAX_CHUNKS == 64
    assert options.fallback is None and options.completer is None
    assert options.backoff is None and options.seed is None
    assert options.include_author_text is True
    assert options.ollama_max_bytes == 32_000
    assert replace(options, model_id="m").model_id == "m"
    completer: Completer = single_attempt
    assert completer is single_attempt

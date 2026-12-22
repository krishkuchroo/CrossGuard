"""Chunks of whole files, the limits that end a run, and the call with no finding."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Eligibility,
    EscalationTrigger,
    Finding,
    LineRange,
    Manifest,
    Provider,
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
)
from crossguard_pipeline.stages import verify
from crossguard_pipeline.types import NotSent, NotSentReason
from crossguard_pipeline.verifier import (
    LABEL_BODY,
    LABEL_FILE,
    LABEL_FINDINGS,
    LABEL_MANIFEST,
    MAX_CHUNKS,
    SYSTEM_PROMPT,
    InputParts,
    build_material,
    plan_chunks,
    rendered_bytes,
)
from crossguard_pipeline.verifier.options import single_attempt
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ELIGIBLE = Eligibility(eligible=True)
TRIGGERS = (EscalationTrigger.SENSITIVE_PATH,)
PROMPT_BYTES = len(SYSTEM_PROMPT.encode("utf-8"))
BODY = "What the author says about the change."


def _numbered(name: str, count: int) -> str:
    return "".join(f"{name} line {n:03d} ✓\n" for n in range(1, count + 1))


def _ctx(
    tmp_path: Path,
    head: dict[str, str],
    *,
    max_diff_bytes: int | None = None,
    production_only: bool = False,
) -> ReviewContext:
    root = tmp_path / "head"
    for name, text in head.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    raw: dict[str, object] = {"sensitive_paths": ["app/**"]}
    if max_diff_bytes is not None:
        raw["gate"] = {"limits": {"max_diff_bytes": max_diff_bytes}}
    if production_only:
        raw["surfaces"] = [{"pattern": "docs/**", "surface": "docs"}]
    pr = replace(PullRequestRef.from_pull_request_event(load_webhook()), body=BODY)
    return ReviewContext(
        pr=pr,
        manifest=Manifest.model_validate(raw),
        head_dir=root,
        changed_files=tuple(ChangedFile(path=name, status="added") for name in sorted(head)),
        commit_messages=("one commit",),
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


def _triaged(*findings: Finding) -> TriageResult:
    escalated = tuple(f.finding_id for f in findings)
    return TriageResult(findings=findings, escalated_finding_ids=escalated, triggers=TRIGGERS)


def _size_of(ctx: ReviewContext, triaged: TriageResult, *paths: str) -> int:
    """Bytes of a request that holds exactly the files ``paths`` and their findings."""
    material = build_material(ctx, triaged)
    parts = InputParts(
        fixed=material.fixed,
        findings=tuple(e for e in material.findings if e.file in paths),
        files=tuple(f for f in material.files if f.path in paths),
    )
    assert len(parts.files) == len(paths)
    return rendered_bytes(parts)


def _blocks(input_text: str) -> dict[str, list[list[str]]]:
    (delimiter,) = set(re.findall(r"^([0-9a-f]{32}) BEGIN ", input_text, re.MULTILINE))
    blocks: dict[str, list[list[str]]] = {}
    current: list[str] | None = None
    for line in input_text.split("\n"):
        if line.startswith(f"{delimiter} BEGIN "):
            current = []
            blocks.setdefault(line.removeprefix(f"{delimiter} BEGIN "), []).append(current)
        elif line.startswith(delimiter):
            current = None
        elif current is not None:
            current.append(line)
    return blocks


def _files_of(request: LLMRequest) -> dict[str, list[str]]:
    """Each file block of a request: its path and its numbered lines."""
    return {json.loads(block[0]): block[1:] for block in _blocks(request.input_text)[LABEL_FILE]}


def _ids_of(request: LLMRequest) -> list[str]:
    (line,) = _blocks(request.input_text)[LABEL_FINDINGS][0]
    return [entry["finding_id"] for entry in json.loads(line)]


def _every_line_once(requests: Sequence[LLMRequest], head: dict[str, str]) -> None:
    sent: Counter[tuple[str, str]] = Counter()
    for request in requests:
        for path, lines in _files_of(request).items():
            sent.update((path, line) for line in lines)
    expected = {
        (path, f"{number}\t{text}")
        for path, content in head.items()
        for number, text in enumerate(content.splitlines(), start=1)
    }
    assert set(sent) == expected
    assert set(sent.values()) == {1}


def test_an_input_under_the_limit_is_one_chunk_and_the_limit_is_the_manifests(
    tmp_path: Path,
) -> None:
    head = {name: _numbered(name, 20) for name in ("app/a.py", "app/b.py", "app/c.py")}
    triaged = _triaged(_finding("a1:0", "app/a.py"))
    whole = _size_of(_ctx(tmp_path / "probe", head), triaged, *head)
    assert whole < Manifest().gate.limits.max_diff_bytes

    for limit, expected in ((None, 1), (whole, 1), (whole - 1, 2)):
        ctx = _ctx(tmp_path / str(limit), head, max_diff_bytes=limit)
        llm = FakeLLM([Verdict(), Verdict()])
        result = verify(ctx, triaged, ELIGIBLE, llm)
        assert len(llm.requests) == expected, limit
        assert result.obtained
        assert len(result.envelopes) == expected

    without_manifest = replace(_ctx(tmp_path / "none", head), manifest=None)
    plan = plan_chunks(
        build_material(without_manifest, triaged), Manifest().gate.limits.max_diff_bytes
    )
    assert len(plan.chunks) == 1 and plan.left_out == ()


def test_an_input_over_the_limit_is_split_into_whole_files_in_path_order(tmp_path: Path) -> None:
    names = [f"app/{letter}.py" for letter in "abcdefg"]
    head = {name: _numbered(name, 12 + 3 * index) for index, name in enumerate(names)}
    triaged = _triaged(_finding("b1:0", "app/b.py"), _finding("f1:0", "app/f.py"))
    probe = _ctx(tmp_path / "probe", head)
    limit = _size_of(probe, triaged, "app/e.py", "app/f.py")
    ctx = _ctx(tmp_path / "run", head, max_diff_bytes=limit)

    plan = plan_chunks(build_material(ctx, triaged), limit)
    llm = FakeLLM([Verdict()] * len(plan.chunks))
    result = verify(ctx, triaged, ELIGIBLE, llm)

    assert len(llm.requests) == len(plan.chunks) > 2
    assert plan.left_out == ()
    order: list[str] = []
    for request, chunk in zip(llm.requests, plan.chunks, strict=True):
        size = len(request.input_text.encode("utf-8"))
        assert size == chunk.size == rendered_bytes(chunk.parts) <= limit
        assert list(_files_of(request)) == [file.path for file in chunk.parts.files]
        order.extend(_files_of(request))
    assert order == names, "sorted path order, each file in one chunk"
    _every_line_once(llm.requests, head)
    for earlier, later in zip(plan.chunks, plan.chunks[1:], strict=False):
        first = later.parts.files[0]
        joined = replace(
            earlier.parts,
            findings=(
                *earlier.parts.findings,
                *(e for e in later.parts.findings if e.file == first.path),
            ),
            files=(*earlier.parts.files, first),
        )
        assert rendered_bytes(joined) > limit, "a chunk is filled before the next starts"
    assert result.obtained


def test_every_chunk_carries_the_fixed_parts_and_each_envelope_records_its_own_chunk(
    tmp_path: Path,
) -> None:
    head = {name: _numbered(name, 15) for name in ("app/a.py", "app/b.py", "app/c.py")}
    triaged = _triaged(
        _finding("a1:0", "app/a.py"), _finding("c1:0", "app/c.py"), _finding("c2:0", "app/c.py", 9)
    )
    limit = _size_of(_ctx(tmp_path / "probe", head), triaged, "app/c.py")
    ctx = _ctx(tmp_path / "run", head, max_diff_bytes=limit)

    llm = FakeLLM([Verdict(), Verdict(), Verdict()])
    result = verify(ctx, triaged, ELIGIBLE, llm)

    assert len(llm.requests) == len(result.envelopes) == 3
    slices = {tuple(_blocks(r.input_text)[LABEL_MANIFEST][0]) for r in llm.requests}
    assert len(slices) == 1 and "app/**" in next(iter(slices))[0]
    assert all(_blocks(r.input_text)[LABEL_BODY] == [[BODY]] for r in llm.requests)
    assert [e.given_finding_ids for e in result.envelopes] == [["a1:0"], [], ["c1:0", "c2:0"]]
    for request, envelope in zip(llm.requests, result.envelopes, strict=True):
        assert _ids_of(request) == envelope.given_finding_ids
        assert list(_files_of(request)) == [m.file for m in envelope.given_material]
        for material in envelope.given_material:
            assert material.lines == [LineRange(start=1, end=15)]
    assert len({e.input_digest for e in result.envelopes}) == 3
    assert result.obtained


def test_a_file_that_does_not_fit_a_chunk_alone_is_not_sent_and_ends_the_run(
    tmp_path: Path,
) -> None:
    head = {
        "app/a.py": _numbered("a", 10),
        "app/big.py": _numbered("big", 200),
        "app/c.py": _numbered("c", 10),
    }
    triaged = _triaged(_finding("big1:0", "app/big.py"), _finding("c1:0", "app/c.py"))
    probe = _ctx(tmp_path / "probe", head)
    limit = _size_of(probe, triaged, "app/a.py", "app/c.py")
    assert _size_of(probe, triaged, "app/big.py") > limit
    ctx = _ctx(tmp_path / "run", head, max_diff_bytes=limit)

    llm = FakeLLM([Verdict()])
    result = verify(ctx, triaged, ELIGIBLE, llm)

    (request,) = llm.requests
    assert list(_files_of(request)) == ["app/a.py", "app/c.py"]
    assert "big line" not in request.input_text, "no part of the file is sent"
    assert result.not_sent == (NotSent("big1:0", NotSentReason.FILE_OVER_LIMIT, "app/big.py"),)
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    (envelope,) = result.envelopes
    assert envelope.given_finding_ids == ["c1:0"]

    plan = plan_chunks(build_material(ctx, triaged), limit)
    assert [f.path for chunk in plan.left_out for f in chunk.parts.files] == ["app/big.py"]

    lines_only = verify(ctx, _triaged(), ELIGIBLE, FakeLLM([Verdict()]))
    assert lines_only.not_sent == (NotSent(None, NotSentReason.FILE_OVER_LIMIT, "app/big.py"),)
    assert not lines_only.obtained


def test_more_chunks_than_the_most_a_run_sends_leaves_the_rest_unsent(tmp_path: Path) -> None:
    count = MAX_CHUNKS + 1
    names = [f"app/f{n:02d}.py" for n in range(count)]
    head = {name: _numbered("same", 12) for name in names}
    triaged = _triaged(*(_finding(f"f{n:02d}:0", name) for n, name in enumerate(names)))
    limit = _size_of(_ctx(tmp_path / "probe", head), triaged, names[0])
    ctx = _ctx(tmp_path / "run", head, max_diff_bytes=limit)

    llm = FakeLLM([Verdict()] * count)
    result = verify(ctx, triaged, ELIGIBLE, llm)

    assert len(llm.requests) == MAX_CHUNKS == 64
    assert llm.remaining == 1
    assert len(result.envelopes) == MAX_CHUNKS
    last = names[-1]
    assert result.not_sent == (NotSent(f"f{count - 1:02d}:0", NotSentReason.CHUNK_LIMIT, last),)
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED


def test_changed_lines_without_a_finding_are_one_call_with_an_empty_findings_list(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path, {"app/a.py": _numbered("a", 6)})

    llm = FakeLLM([Verdict()])
    result = verify(ctx, _triaged(), ELIGIBLE, llm)

    (request,) = llm.requests
    assert _blocks(request.input_text)[LABEL_FINDINGS] == [["[]"]]
    assert result.obtained and result.not_obtained_reason is None
    (envelope,) = result.envelopes
    assert envelope.given_finding_ids == []
    assert [m.file for m in envelope.given_material] == ["app/a.py"]
    assert result.not_sent == ()


def test_nothing_to_send_is_no_call_and_not_obtained(tmp_path: Path) -> None:
    nothing = (NotSent(None, NotSentReason.NOTHING_TO_SEND),)

    off_production = _ctx(tmp_path / "a", {"docs/guide.md": "words\n"}, production_only=True)
    no_change = replace(_ctx(tmp_path / "b", {"app/a.py": "x = 1\n"}), changed_files=())
    for ctx in (off_production, no_change):
        llm = FakeLLM([Verdict()])
        result = verify(ctx, _triaged(), ELIGIBLE, llm)
        assert llm.requests == []
        assert not result.obtained
        assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
        assert result.not_sent == nothing
        assert result.envelopes == ()

    no_checkout = replace(_ctx(tmp_path / "c", {"app/a.py": "x = 1\n"}), head_dir=None)
    llm = FakeLLM([Verdict()])
    result = verify(no_checkout, _triaged(_finding("a1:0", "app/a.py", 1)), ELIGIBLE, llm)
    assert llm.requests == []
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert result.not_sent == (
        NotSent("a1:0", NotSentReason.UNREADABLE_FILE, "app/a.py"),
        NotSent(None, NotSentReason.UNREADABLE_FILE, "app/a.py"),
        *nothing,
    )


# --- the byte cap of ollama ------------------------------------------------------------


def test_the_ollama_cap_shapes_the_chunks_when_ollama_is_the_primary_provider(
    tmp_path: Path,
) -> None:
    head = {name: _numbered(name, 14) for name in ("app/a.py", "app/b.py", "app/c.py")}
    head["app/wide.py"] = _numbered("wide", 90)
    ctx = _ctx(tmp_path, head)
    triaged = _triaged(_finding("w1:0", "app/wide.py"))
    one_file = _size_of(ctx, triaged, "app/c.py")
    assert _size_of(ctx, triaged, "app/wide.py") > one_file
    options = VerifyOptions(ollama_max_bytes=PROMPT_BYTES + one_file)

    llm = FakeLLM([Verdict()] * 3, provider=Provider.OLLAMA)
    result = verify(ctx, triaged, ELIGIBLE, llm, options=options)

    assert len(llm.requests) == 3
    for request in llm.requests:
        together = len(request.system_prompt.encode("utf-8")) + len(
            request.input_text.encode("utf-8")
        )
        assert together <= options.ollama_max_bytes
    small = {name: text for name, text in head.items() if name != "app/wide.py"}
    _every_line_once(llm.requests, small)
    assert result.not_sent == (NotSent("w1:0", NotSentReason.FILE_OVER_LIMIT, "app/wide.py"),)
    assert not result.obtained
    assert all(e.provider is Provider.OLLAMA for e in result.envelopes)

    other = FakeLLM([Verdict()], provider=Provider.CLAUDE_SUBSCRIPTION)
    uncapped = verify(ctx, triaged, ELIGIBLE, other, options=options)
    assert len(other.requests) == 1, "the cap is for ollama only"
    assert uncapped.obtained and uncapped.not_sent == ()

    tighter = replace(
        ctx, manifest=Manifest.model_validate({"gate": {"limits": {"max_diff_bytes": 1}}})
    )
    nothing_fits = verify(tighter, triaged, ELIGIBLE, FakeLLM(provider=Provider.OLLAMA))
    assert nothing_fits.envelopes == (), "the smaller of the two limits holds"


class _Recorder:
    """A completer that notes which fallback it was offered, then asks the primary."""

    def __init__(self) -> None:
        self.offered: list[LLMProvider | None] = []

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
        self.offered.append(fallback)
        return single_attempt(
            primary,
            request,
            deadline=deadline,
            clock=clock,
            sleep=sleep,
            call_timeout_s=call_timeout_s,
        )


def test_an_ollama_fallback_never_shrinks_the_chunks_and_is_not_offered_over_its_cap(
    tmp_path: Path,
) -> None:
    head = {name: _numbered(name, 14) for name in ("app/a.py", "app/b.py", "app/c.py")}
    ctx = _ctx(tmp_path, head)
    triaged = _triaged(_finding("a1:0", "app/a.py"))
    whole = _size_of(ctx, triaged, *head)
    fallback = FakeLLM([Verdict()], provider=Provider.OLLAMA)

    over = _Recorder()
    options = VerifyOptions(
        fallback=fallback, ollama_max_bytes=PROMPT_BYTES + whole - 1, completer=over
    )
    primary = FakeLLM([Verdict()])
    result = verify(ctx, triaged, ELIGIBLE, primary, options=options)
    assert len(primary.requests) == 1, "the chunks are the primary provider's"
    assert over.offered == [None]
    assert result.obtained, "the primary answered, so nothing is missing"

    fits = _Recorder()
    options = replace(options, ollama_max_bytes=PROMPT_BYTES + whole, completer=fits)
    verify(ctx, triaged, ELIGIBLE, FakeLLM([Verdict()]), options=options)
    assert fits.offered == [fallback]

    silent = FakeLLM([LLMError(LLMErrorKind.UNAVAILABLE)])
    options = replace(options, ollama_max_bytes=PROMPT_BYTES + whole - 1, completer=_Recorder())
    result = verify(ctx, triaged, ELIGIBLE, silent, options=options)
    assert fallback.requests == [], "a chunk over the cap is never sent to ollama"
    assert not result.obtained
    assert result.not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert result.not_sent == (
        NotSent("a1:0", NotSentReason.FALLBACK_OVER_CAP, "app/a.py"),
        NotSent(None, NotSentReason.FALLBACK_OVER_CAP, "app/b.py"),
        NotSent(None, NotSentReason.FALLBACK_OVER_CAP, "app/c.py"),
    )

    both = _Recorder()
    capped_primary = FakeLLM([Verdict()] * 3, provider=Provider.OLLAMA)
    one_file = _size_of(ctx, triaged, "app/a.py")
    options = VerifyOptions(
        fallback=fallback, ollama_max_bytes=PROMPT_BYTES + one_file, completer=both
    )
    verify(ctx, triaged, ELIGIBLE, capped_primary, options=options)
    assert both.offered == [fallback] * 3, "chunks made for ollama fit an ollama fallback"

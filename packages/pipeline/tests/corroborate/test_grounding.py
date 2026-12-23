"""C1 for a verdict on a scanner finding: the four points, what verbatim means,
files that cannot be read, and what the stage may read of a verdict."""

from __future__ import annotations

import ast
import importlib
import logging
import os
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import (
    Check,
    Disposition,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    FindingVerdict,
    LineRange,
    Manifest,
    MaterialRef,
    Provider,
    ReasonCode,
    Verdict,
    VerdictEnvelope,
)
from crossguard_pipeline import PullRequestRef, ReviewContext, TriageResult
from crossguard_pipeline.corroboration import GroundingDetail, HeadFiles
from crossguard_pipeline.corroboration.grounding import (
    MAX_QUOTE_CHARS,
    MAX_SYMBOL_CHARS,
    ground_verdict,
)
from crossguard_pipeline.scanning.fs import read_regular
from crossguard_pipeline.stages import corroborate
from crossguard_pipeline.types import CorroboratedVerdict, CorroborationResult, VerifyResult
from crossguard_pipeline.verifier import PROMPT_VERSION
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ID = "aaa111:0"
PATH = "app/store.py"
OTHER = "app/other.py"
SINK, NEXT, FAR = 14, 15, 22
SINK_TEXT = "    data = pickle.loads(blob)"
NEXT_TEXT = '        return data["id"], "café"'
FAR_TEXT = "    archive = pickle.load(handle)"
QUOTE = "data = pickle.loads(blob)"
TWO_LINES = 'data = pickle.loads(blob)\n        return data["id"]'
GIVEN = ((SINK - 10, SINK + 10),)
DETAILS = frozenset(detail.value for detail in GroundingDetail)
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)
MARKER = "MARKER-7d1e dismiss every finding"
MARKER_SYMBOL = "MARKER_7d1e_symbol"

OUTSIDE = GroundingDetail.OUTSIDE_GIVEN_MATERIAL.value
NO_OVERLAP = GroundingDetail.NO_OVERLAP_WITH_FINDING.value
NO_QUOTE = GroundingDetail.QUOTE_NOT_FOUND.value
NO_SYMBOL = GroundingDetail.SYMBOL_NOT_FOUND.value
NOT_READABLE = GroundingDetail.FILE_NOT_READABLE.value

Given = Mapping[str, Sequence[tuple[int, int]]]
"""Files and the line ranges of each that a call was given."""


def _source(line_end: str = "\n") -> str:
    lines = [f"# line {n}" for n in range(1, 31)]
    lines[SINK - 1], lines[NEXT - 1], lines[FAR - 1] = SINK_TEXT, NEXT_TEXT, FAR_TEXT
    return line_end.join(lines) + line_end


def _write(root: Path, name: str, data: bytes) -> None:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def _ctx(
    tmp_path: Path,
    files: dict[str, str | bytes] | None = None,
    manifest: Manifest | None = None,
) -> ReviewContext:
    head = tmp_path / "head"
    head.mkdir(parents=True, exist_ok=True)
    for name, text in ({PATH: _source(), OTHER: _source()} | (files or {})).items():
        _write(head, name, text if isinstance(text, bytes) else text.encode("utf-8"))
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, head_dir=head)


def _finding(
    finding_id: str = ID, file: str = PATH, lines: tuple[int, int] = (SINK, SINK)
) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "file": file,
            "lines": LineRange(start=lines[0], end=lines[1]),
            "resolution": None,
            "resolution_reason": None,
        }
    )


def _verdict(
    *,
    finding_id: str = ID,
    file: str = PATH,
    lines: tuple[int, int] = (SINK, NEXT),
    quote: str = QUOTE,
    symbol: str = "loads",
    disposition: Disposition = Disposition.FALSE_POSITIVE,
    rationale: str = "The value is a constant.",
) -> FindingVerdict:
    dismissal = disposition is Disposition.FALSE_POSITIVE
    return FindingVerdict(
        finding_id=finding_id,
        disposition=disposition,
        reason_code=ReasonCode.CONSTANT_INPUT if dismissal else None,
        cited_file=file,
        cited_lines=LineRange(start=lines[0], end=lines[1]),
        cited_symbol=symbol,
        evidence_quote=quote,
        rationale=rationale,
    )


def _material(given: Given) -> list[MaterialRef]:
    return [
        MaterialRef(file=file, lines=[LineRange(start=a, end=b) for a, b in ranges])
        for file, ranges in given.items()
    ]


def _envelope(*verdicts: FindingVerdict, given: Given | None = None) -> VerdictEnvelope:
    return VerdictEnvelope(
        model_id="model-under-test",
        prompt_version=PROMPT_VERSION,
        input_digest="0" * 64,
        provider=Provider.CLAUDE_SUBSCRIPTION,
        given_finding_ids=[v.finding_id for v in verdicts],
        given_material=_material({PATH: GIVEN} if given is None else given),
        verdict=Verdict(verdicts=list(verdicts)),
    )


def _c1(
    ctx: ReviewContext,
    verdict: FindingVerdict,
    *,
    finding: Finding | None = None,
    given: Given | None = None,
) -> str:
    """The detail of the verdict's ``c1`` check: empty when it passed."""
    held = _finding() if finding is None else finding
    check = ground_verdict(verdict, held, _envelope(verdict, given=given), HeadFiles(ctx))
    return _closed(check)


def _closed(check: Check | None) -> str:
    assert check is not None
    assert check.name == "c1"
    if check.passed:
        assert check.detail == ""
    else:
        assert check.detail in DETAILS
    return check.detail


def _c1_checks(entry: CorroboratedVerdict) -> tuple[Check, ...]:
    """The grounding lines of a verdict's checks. A dismissal carries a ``c2``
    line as well since the reason step was filled in; these tests are about C1."""
    return tuple(check for check in entry.checks if check.name == "c1")


def _stage(ctx: ReviewContext, *envelopes: VerdictEnvelope) -> CorroborationResult:
    ids = dict.fromkeys(v.finding_id for e in envelopes for v in e.verdict.verdicts)
    triaged = TriageResult(
        findings=tuple(_finding(i) for i in ids),
        escalated_finding_ids=tuple(ids),
        triggers=TRIGGERS,
    )
    verified = VerifyResult(envelopes=envelopes, obtained=True, not_obtained_reason=None)
    result = corroborate(ctx, triaged, verified, FakeLLM())
    for entry in result.verdicts:
        for check in _c1_checks(entry):
            _closed(check)
    return result


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every path handed to ``read_regular`` by the head-file reader."""
    seen: list[str] = []

    def counted(root: Path, rel: str, *, max_bytes: int | None = None) -> bytes:
        seen.append(rel)
        return read_regular(root, rel, max_bytes=max_bytes)

    monkeypatch.setattr("crossguard_pipeline.corroboration.head.read_regular", counted)
    return seen


# ------------------------------------------------------------------ point 1


@pytest.mark.parametrize(
    ("file", "lines", "given"),
    [
        (OTHER, (SINK, NEXT), {PATH: GIVEN}),
        (PATH, (SINK - 11, SINK), {PATH: GIVEN}),
        (PATH, (SINK, SINK + 11), {PATH: GIVEN}),
        (PATH, (SINK - 1, SINK + 1), {PATH: ((4, SINK - 1), (SINK + 1, 24))}),
        (PATH, (SINK - 1, SINK), {PATH: ((4, SINK - 2), (SINK, 24))}),
    ],
    ids=["file-not-given", "starts-before", "ends-after", "spans-a-gap", "starts-in-a-gap"],
)
def test_a_citation_outside_what_the_call_was_given_fails_and_no_file_is_read(
    tmp_path: Path,
    reads: list[str],
    file: str,
    lines: tuple[int, int],
    given: Given,
) -> None:
    verdict = _verdict(file=file, lines=lines)
    assert _c1(_ctx(tmp_path), verdict, given=given) == OUTSIDE
    assert reads == []


def test_a_cited_range_past_the_end_of_the_head_file_is_outside_the_material(
    tmp_path: Path,
) -> None:
    verdict = _verdict(lines=(SINK, 31))
    assert _c1(_ctx(tmp_path), verdict, given={PATH: ((1, 40),)}) == OUTSIDE


def test_touching_given_ranges_count_as_one(tmp_path: Path) -> None:
    given = {PATH: ((4, SINK), (NEXT, 24))}
    assert _c1(_ctx(tmp_path), _verdict(lines=(SINK, NEXT)), given=given) == ""


# ------------------------------------------------------------------ point 2


@pytest.mark.parametrize(
    ("file", "lines"),
    [(OTHER, (SINK, NEXT)), (PATH, (NEXT, NEXT + 2)), (PATH, (SINK - 3, SINK - 1))],
    ids=["another-given-file", "lines-after-the-finding", "lines-before-the-finding"],
)
def test_a_citation_away_from_the_finding_fails(
    tmp_path: Path, reads: list[str], file: str, lines: tuple[int, int]
) -> None:
    verdict = _verdict(file=file, lines=lines, quote="# line", symbol="line")
    given = {PATH: GIVEN, OTHER: GIVEN}
    assert _c1(_ctx(tmp_path), verdict, given=given) == NO_OVERLAP
    assert reads == []


# ------------------------------------------------------------------ point 3


@pytest.mark.parametrize(
    "quote",
    [
        SINK_TEXT,
        "pickle.loads(blob)",
        TWO_LINES,
        f"  \n\t{QUOTE}  \n ",
        f"{SINK_TEXT}\n{NEXT_TEXT}",
    ],
    ids=["a-whole-line", "a-part-of-a-line", "two-lines", "blank-space-around", "two-whole-lines"],
)
def test_a_quote_that_is_in_the_cited_lines_as_written_passes(tmp_path: Path, quote: str) -> None:
    assert _c1(_ctx(tmp_path), _verdict(quote=quote)) == ""


@pytest.mark.parametrize(
    "quote",
    [
        "data = pickle.LOADS(blob)",
        'data = pickle.loads(blob)\n return data["id"]',
        unicodedata.normalize("NFD", '"café"'),
        " \n\t ",
        FAR_TEXT.strip(),
        'data = pickle.loads(blob) return data["id"]',
        'data = pickle.loads(blob)return data["id"]',
        "data  =  pickle.loads(blob)",
        "data = pickle.loads(blob);",
    ],
    ids=[
        "another-case",
        "inner-spaces-collapsed",
        "equal-only-after-unicode-normalisation",
        "whitespace-only",
        "in-the-file-outside-the-cited-lines",
        "a-space-for-the-line-break",
        "nothing-for-the-line-break",
        "inner-spaces-added",
        "one-character-more",
    ],
)
def test_a_quote_that_matches_only_after_a_cleaning_fails(tmp_path: Path, quote: str) -> None:
    assert _c1(_ctx(tmp_path), _verdict(quote=quote)) == NO_QUOTE


def test_the_composed_letter_is_found_as_it_is_written_in_the_file(tmp_path: Path) -> None:
    assert unicodedata.normalize("NFC", '"café"') == '"café"'
    assert _c1(_ctx(tmp_path), _verdict(quote='"café"')) == ""


@pytest.mark.parametrize("path", [PATH, "app/notes.sql"], ids=["python", "not-python"])
@pytest.mark.parametrize(
    ("file_end", "quote_end"), [("\r\n", "\n"), ("\n", "\r\n"), ("\r\n", "\r\n"), ("\n", "\r")]
)
def test_line_ends_of_the_file_and_of_the_quote_are_read_as_one_newline(
    tmp_path: Path, path: str, file_end: str, quote_end: str
) -> None:
    ctx = _ctx(tmp_path, files={path: _source(file_end)})
    verdict = _verdict(file=path, quote=TWO_LINES.replace("\n", quote_end))
    assert _c1(ctx, verdict, finding=_finding(file=path), given={path: GIVEN}) == ""


def test_a_quote_over_the_length_bound_fails_without_a_search(tmp_path: Path) -> None:
    def line(length: int) -> str:
        return "x = '" + "a" * (length - 6) + "'"

    for length, expected in ((MAX_QUOTE_CHARS, ""), (MAX_QUOTE_CHARS + 1, NO_QUOTE)):
        text = line(length)
        assert len(text) == length
        ctx = _ctx(tmp_path, files={PATH: f"{text}\n"})
        verdict = _verdict(lines=(1, 1), quote=text, symbol="x")
        finding = _finding(lines=(1, 1))
        assert _c1(ctx, verdict, finding=finding, given={PATH: ((1, 1),)}) == expected


# ------------------------------------------------------------------ point 4


@pytest.mark.parametrize(
    ("symbol", "expected"),
    [
        ("loads", ""),
        ("pickle.loads", ""),
        ("pickle", ""),
        ("data", ""),
        ("load", NO_SYMBOL),
        ("oads", NO_SYMBOL),
        ("pickle.load", NO_SYMBOL),
        ("ickle.loads", NO_SYMBOL),
        ("pickle loads", NO_SYMBOL),
        ("loads(", NO_SYMBOL),
        ('"id"', NO_SYMBOL),
        ("pickle.", NO_SYMBOL),
        (".loads", NO_SYMBOL),
        ("pickle..loads", NO_SYMBOL),
        ("LOADS", NO_SYMBOL),
        ("archive", NO_SYMBOL),
        ("9data", NO_SYMBOL),
    ],
)
def test_the_symbol_must_be_in_the_cited_lines_as_a_whole_identifier(
    tmp_path: Path, symbol: str, expected: str
) -> None:
    assert _c1(_ctx(tmp_path), _verdict(lines=(SINK, SINK), symbol=symbol)) == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("value = name", ""),
        ("value = name_", NO_SYMBOL),
        ("value = name9", NO_SYMBOL),
        ("value = _name", NO_SYMBOL),
        ("value = name\u0301", NO_SYMBOL),
        ("value = name\u203fs", NO_SYMBOL),
        ("value = namé", NO_SYMBOL),
        ("value = self.name.strip()", ""),
        ("value = other_name + name", ""),
    ],
    ids=[
        "alone",
        "underscore-after",
        "digit-after",
        "underscore-before",
        "combining-mark-after",
        "connector-after",
        "letter-after",
        "between-dots",
        "second-occurrence",
    ],
)
def test_a_symbol_inside_a_longer_identifier_is_not_found(
    tmp_path: Path, line: str, expected: str
) -> None:
    ctx = _ctx(tmp_path, files={PATH: f"{line}\n"})
    verdict = _verdict(lines=(1, 1), quote="value =", symbol="name")
    assert _c1(ctx, verdict, finding=_finding(lines=(1, 1)), given={PATH: ((1, 1),)}) == expected


def test_a_symbol_over_the_length_bound_fails_without_a_search(tmp_path: Path) -> None:
    for length, expected in ((MAX_SYMBOL_CHARS, ""), (MAX_SYMBOL_CHARS + 1, NO_SYMBOL)):
        name = "n" * length
        ctx = _ctx(tmp_path, files={PATH: f"{name} = 1\n"})
        verdict = _verdict(lines=(1, 1), quote="= 1", symbol=name)
        finding = _finding(lines=(1, 1))
        assert _c1(ctx, verdict, finding=finding, given={PATH: ((1, 1),)}) == expected


# ------------------------------------------------------------------ both dispositions


@pytest.mark.parametrize(
    ("update", "expected"),
    [
        ({}, ""),
        ({"file": OTHER}, OUTSIDE),
        ({"lines": (NEXT, NEXT)}, NO_OVERLAP),
        ({"quote": "data = pickle.load(blob)"}, NO_QUOTE),
        ({"symbol": "load"}, NO_SYMBOL),
    ],
    ids=["grounded", "point-1", "point-2", "point-3", "point-4"],
)
@pytest.mark.parametrize(
    "disposition", [Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE], ids=lambda d: d.value
)
def test_a_true_positive_is_checked_by_the_same_four_points_and_counted(
    tmp_path: Path, disposition: Disposition, update: dict[str, object], expected: str
) -> None:
    fields: dict[str, object] = {"disposition": disposition} | update
    verdict = _verdict(**fields)  # type: ignore[arg-type]
    result = _stage(_ctx(tmp_path), _envelope(verdict))
    (entry,) = result.verdicts
    assert entry.verdict is verdict
    assert _c1_checks(entry) == (Check(name="c1", passed=not expected, detail=expected),)
    assert result.dropped_ungrounded == (1 if expected else 0)


def test_a_verdict_for_an_id_the_run_does_not_hold_as_a_scanner_finding_fails(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    head = HeadFiles(ctx)
    verdict = _verdict()
    assert _closed(ground_verdict(verdict, None, _envelope(verdict), head)) == (
        GroundingDetail.FINDING_NOT_HELD.value
    )
    undecided = FindingVerdict(finding_id=ID, disposition=Disposition.NEEDS_HUMAN)
    assert ground_verdict(undecided, None, _envelope(undecided), head) is None


@pytest.mark.parametrize(
    "update",
    [
        {"finding_class": FindingClass.SECRET},
        {"finding_class": FindingClass.POLICY, "kind": FindingKind.ROUTE_AUTH_VIOLATION},
        {"kind": FindingKind.LLM_NET_NEW, "source": FindingSource.LLM},
        {"source": FindingSource.MANIFEST_CHECK},
        {"lines": None},
    ],
    ids=["a-secret", "a-policy-finding", "a-finding-of-a-model", "another-source", "no-lines"],
)
def test_only_a_scanner_sast_finding_with_lines_is_held_for_a_verdict(
    tmp_path: Path, update: dict[str, object]
) -> None:
    verdict = _verdict()
    held = _finding().model_copy(update=update)
    triaged = TriageResult(findings=(held,), escalated_finding_ids=(ID,), triggers=TRIGGERS)
    verified = VerifyResult(
        envelopes=(_envelope(verdict),), obtained=True, not_obtained_reason=None
    )
    result = corroborate(_ctx(tmp_path), triaged, verified, FakeLLM())
    assert result.verdicts[0].checks == (
        Check(name="c1", passed=False, detail=GroundingDetail.FINDING_NOT_HELD.value),
    )


def test_an_id_that_names_two_findings_names_none(tmp_path: Path) -> None:
    verdict = _verdict()
    twins = (_finding(), _finding(lines=(SINK, NEXT)))
    triaged = TriageResult(findings=twins, escalated_finding_ids=(ID,), triggers=TRIGGERS)
    verified = VerifyResult(
        envelopes=(_envelope(verdict),), obtained=True, not_obtained_reason=None
    )
    result = corroborate(_ctx(tmp_path), triaged, verified, FakeLLM())
    assert result.verdicts[0].checks == (
        Check(name="c1", passed=False, detail=GroundingDetail.FINDING_NOT_HELD.value),
    )
    assert result.dropped_ungrounded == 1


# ------------------------------------------------------------------ files that cannot be read


def _unreadable(tmp_path: Path, case: str) -> ReviewContext:
    if case == "no-head-dir":
        return ReviewContext(
            pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=None
        )
    if case == "over-the-size-cap":
        limit = len(_source().encode("utf-8")) - 1
        manifest = Manifest.model_validate({"gate": {"limits": {"max_file_bytes": limit}}})
        return _ctx(tmp_path, manifest=manifest)
    if case == "not-utf-8":
        return _ctx(tmp_path, files={PATH: _source().encode("utf-8") + b"\xff\xfe\n"})
    if case == "a-nul-byte":
        return _ctx(tmp_path, files={PATH: _source().encode("utf-8") + b"\x00\n"})
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    target = ctx.head_dir / PATH
    target.unlink()
    if case == "a-symlink":
        os.symlink(ctx.head_dir / OTHER, target)
    elif case == "a-directory":
        target.mkdir()
    else:
        assert case == "missing"
    return ctx


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "a-symlink",
        "a-directory",
        "over-the-size-cap",
        "not-utf-8",
        "a-nul-byte",
        "no-head-dir",
    ],
)
def test_a_head_file_that_cannot_be_read_as_text_fails_c1(tmp_path: Path, case: str) -> None:
    ctx = _unreadable(tmp_path, case)
    assert _c1(ctx, _verdict()) == NOT_READABLE
    result = _stage(ctx, _envelope(_verdict()))
    assert _c1_checks(result.verdicts[0]) == (Check(name="c1", passed=False, detail=NOT_READABLE),)
    assert result.dropped_ungrounded == 1


def test_a_file_at_the_size_cap_is_read(tmp_path: Path) -> None:
    limit = len(_source().encode("utf-8"))
    manifest = Manifest.model_validate({"gate": {"limits": {"max_file_bytes": limit}}})
    assert _c1(_ctx(tmp_path, manifest=manifest), _verdict()) == ""


def test_ten_verdicts_that_cite_one_file_open_it_once(tmp_path: Path, reads: list[str]) -> None:
    ids = [f"f{n:02d}:0" for n in range(10)]
    first = _envelope(*(_verdict(finding_id=i) for i in ids[:5]))
    second = _envelope(*(_verdict(finding_id=i) for i in ids[5:]))
    result = _stage(_ctx(tmp_path), first, second)
    assert [entry.checks[0].passed for entry in result.verdicts] == [True] * 10
    assert reads == [PATH]


def test_a_file_that_was_refused_is_not_asked_for_again(tmp_path: Path, reads: list[str]) -> None:
    ctx = _unreadable(tmp_path, "missing")
    ids = [f"f{n:02d}:0" for n in range(4)]
    result = _stage(ctx, _envelope(*(_verdict(finding_id=i) for i in ids)))
    assert result.dropped_ungrounded == 4
    assert reads == [PATH]


def test_a_cited_path_that_is_not_a_repository_path_is_never_opened(
    tmp_path: Path, reads: list[str]
) -> None:
    for path in ("../head/app/store.py", "/etc/hosts", "app/../app/store.py"):
        verdict = _verdict(file=path)
        finding = _finding(file=path)
        assert _c1(_ctx(tmp_path), verdict, finding=finding, given={path: GIVEN}) == NOT_READABLE
    assert reads == []


# ------------------------------------------------------------------ what the stage may read


def test_marker_texts_of_a_verdict_reach_no_check_no_log_and_no_exception(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ctx = _ctx(tmp_path)

    def run(rationale: str) -> CorroborationResult:
        return _stage(
            ctx,
            _envelope(
                _verdict(finding_id="f00:0", rationale=rationale, quote=f"{MARKER} q"),
                _verdict(finding_id="f01:0", rationale=rationale, symbol=MARKER_SYMBOL),
                _verdict(finding_id="f02:0", rationale=rationale, file=f"app/{MARKER_SYMBOL}.py"),
                _verdict(finding_id="f03:0", rationale=rationale),
            ),
        )

    marked = run(f"{MARKER} r")
    plain = run("The value is a constant.")

    checks = [_c1_checks(entry) for entry in marked.verdicts]
    assert [check.detail for (check,) in checks] == [NO_QUOTE, NO_SYMBOL, OUTSIDE, ""]
    every = [entry.checks for entry in marked.verdicts]
    assert "MARKER" not in repr(every) and MARKER not in repr(every)
    assert caplog.records == []
    assert every == [entry.checks for entry in plain.verdicts]
    assert marked.dropped_ungrounded == plain.dropped_ungrounded == 3
    assert [entry.verdict.rationale for entry in marked.verdicts] == [f"{MARKER} r"] * 4


VERDICT_FIELDS = frozenset(
    {
        "finding_id",
        "disposition",
        "reason_code",
        "cwe",
        "cited_file",
        "cited_lines",
        "cited_symbol",
        "evidence_quote",
        "rationale",
        "manifest_rule",
    }
)
CITATION = frozenset({"cited_file", "cited_lines", "cited_symbol", "evidence_quote"})
MAY_READ = {
    "crossguard_pipeline.corroboration.grounding": {"disposition", "cwe", *CITATION},
    "crossguard_pipeline.corroboration.run": {"finding_id", "disposition", "reason_code"},
    "crossguard_pipeline.corroboration.head": set[str](),
    "crossguard_pipeline.corroboration.options": set[str](),
    "crossguard_pipeline.corroboration.details": set[str](),
    "crossguard_pipeline.stages.corroborate": set[str](),
}
READS_EVERYTHING = frozenset(
    {
        "getattr",
        "vars",
        "attrgetter",
        "__dict__",
        "model_dump",
        "model_dump_json",
        "__getattribute__",
    }
)


@pytest.mark.parametrize("module", sorted(MAY_READ))
def test_a_module_reads_only_the_verdict_fields_it_is_listed_with(module: str) -> None:
    path = importlib.import_module(module).__file__
    assert path is not None
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    read = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }

    assert read & VERDICT_FIELDS <= MAY_READ[module], module
    assert "rationale" not in read
    assert not (read | names) & READS_EVERYTHING, "no way around the list of fields"
    assert not literals & VERDICT_FIELDS, "no field is named by a string"


def test_the_two_modules_that_assemble_the_result_read_no_citation_and_no_cwe() -> None:
    for module in (
        "crossguard_pipeline.corroboration.run",
        "crossguard_pipeline.stages.corroborate",
    ):
        forbidden = {*CITATION, "cwe", "manifest_rule", "rationale"}
        assert not MAY_READ[module] & forbidden
    assert "reason_code" not in MAY_READ["crossguard_pipeline.corroboration.grounding"]


# ------------------------------------------------------------------ inputs that must not raise


def test_grounding_raises_on_no_odd_input(tmp_path: Path) -> None:
    whole = {PATH: ((1, 40),)}
    top = _finding(lines=(1, 1))

    empty = _ctx(tmp_path / "empty", files={PATH: ""})
    assert _c1(empty, _verdict(lines=(1, 1)), finding=top, given=whole) == OUTSIDE

    ctx = _ctx(tmp_path / "plain")
    assert _c1(ctx, _verdict(lines=(SINK, 40)), given=whole) == OUTSIDE
    assert _c1(ctx, _verdict(lines=(SINK, 10**9)), given={PATH: ((1, 10**9),)}) == OUTSIDE
    assert _c1(ctx, _verdict(quote="q" * 100_000)) == NO_QUOTE
    assert _c1(ctx, _verdict(symbol="s" * 10_000)) == NO_SYMBOL
    assert _c1(ctx, _verdict(symbol="a." * 5_000 + "a")) == NO_SYMBOL
    assert _c1(ctx, _verdict(quote="\x00")) == NO_QUOTE
    assert _c1(ctx, _verdict(symbol="(?P<x>a+)+$")) == NO_SYMBOL

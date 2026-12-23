"""The Check Run summary's section for proof tests a model wrote: which
proofs it shows, how, and that no text of a proof is live in it."""

from __future__ import annotations

import inspect
import re
from collections.abc import Sequence

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    Manifest,
    Novelty,
    PatchProposal,
    ProofTest,
    RunAttempt,
    RunRecord,
)
from crossguard_pipeline import (
    CheckRunHandle,
    CorroboratedNetNew,
    CorroborationResult,
    PullRequestRef,
    ReviewContext,
    TriageResult,
    VerifyResult,
    stages,
)
from crossguard_pipeline.summary import SUMMARY_MAX_BYTES, inert, render_summary
from crossguard_pipeline.types import PatchVerification
from crossguard_testkit import FakeGitHub, examples
from crossguard_testkit.fixtures import load_webhook

PR = PullRequestRef.from_pull_request_event(load_webhook())
A, B = "aaaa:0", "bbbb:0"
HEADING = "## Tests written by the model"
PATCHES = "## Patches written by the model"
LABEL = (
    "- test written by the model: the patch sandbox saw it fail on the head and pass on the "
    "patched tree. That shows that what the test states changed between the two, "
    "not that it is the right thing to state"
)
DIFF = "--- a/app/db.py\n+++ b/app/db.py\n@@ -41 +41 @@\n-    load(blob)\n+    parse(blob)\n"
PATH = "tests/test_entry.py"
SOURCE = "def test_entry(client):\n    assert client.get('/entry').status_code == 400\n"
LEDGER_HEAD = "cd" * 32

# A copy of ``neutralise`` and ``render_summary`` of action/src/crossguard_action/report.py,
# as tests/gate/test_summary.py holds it. This lane does not import from ``action/``.
_ACTION_SPECIALS = frozenset("\\`*_[]()!#|~@")
_ACTION_LEADING_COMMAND = re.compile(r"(?m)^([ \t]*)::")
_TICKS = re.compile(r"`+")

HOSTILE = {
    "html": "<img src=x onerror=alert(1)>",
    "link": "[a](https://example.invalid)",
    "image": "![x](https://example.invalid/x.png)",
    "ticks": "``` ``x` ```",
    "starts-with-a-tick": "`whoami`",
    "command": "::error::stop",
    "line-end": "tests/x.py\n## Injected\n::warning::y",
    "direction-override": "tests/\u202eyp.tset",
    "closing-tag": "</code></pre><script>alert(1)</script>",
    "mention": "@name",
}


def _action_line(text: str) -> str:
    escaped = "".join(f"\\{c}" if c in _ACTION_SPECIALS else c for c in text)
    escaped = escaped.replace("://", ":\\/\\/")
    return _ACTION_LEADING_COMMAND.sub(r"\1:\\:", escaped)


def _action_copy(conclusion: Conclusion, summary: str) -> str:
    lines = [f"Advisory conclusion: `{conclusion.value}`", ""]
    lines.extend(_action_line(line) + "  " for line in summary.splitlines())
    return "\n".join(lines)


def _split_spans(line: str) -> tuple[str, list[str]]:
    """The text of a line outside its code spans, and what the spans hold, as
    GitHub Markdown reads a line. A span left open fails the test."""
    outside: list[str] = []
    spans: list[str] = []
    position = 0
    while True:
        opener = _TICKS.search(line, position)
        if opener is None:
            outside.append(line[position:])
            return "".join(outside), spans
        outside.append(line[position : opener.start()])
        scan = opener.end()
        while True:
            closer = _TICKS.search(line, scan)
            assert closer is not None, f"a code span is left open in {line!r}"
            if closer.group() == opener.group():
                break
            scan = closer.end()
        spans.append(line[opener.end() : closer.start()])
        position = closer.end()


def _outside(text: str) -> str:
    return "\n".join(_split_spans(line)[0] for line in text.split("\n"))


def _finding(finding_id: str = A, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "fingerprint": finding_id.partition(":")[0] * 16,
            "source": FindingSource.LLM,
            "kind": FindingKind.LLM_NET_NEW,
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _proof(finding_id: str = A, path: str = PATH, source: str = SOURCE) -> ProofTest:
    """A proof as the contract takes it; a path or a source the contract
    refuses is put in afterwards, so that the summary meets it."""
    proof = ProofTest(target_finding_id=finding_id, test_file=PATH, test_source=SOURCE)
    return proof.model_copy(update={"test_file": path, "test_source": source})


def _held(
    finding_id: str = A,
    *,
    path: str = PATH,
    source: str = SOURCE,
    holds: bool | None = True,
) -> PatchVerification:
    return PatchVerification(
        proposal=PatchProposal(target_finding_ids=[finding_id], unified_diff=DIFF),
        accepted=holds is True,
        proof=_proof(finding_id, path, source),
        proof_holds=holds,
    )


def _record(
    findings: Sequence[Finding],
    patches: Sequence[PatchVerification] = (),
    *,
    ledger_head: str | None = None,
) -> RunRecord:
    """A run record built by the gate itself. A finding of the model's own is
    handed in as the corroborate stage hands it in."""
    ctx = ReviewContext(pr=PR, manifest=Manifest())
    eligibility = Eligibility(eligible=True)
    own = [f for f in findings if f.kind is FindingKind.LLM_NET_NEW]
    result = stages.gate(
        ctx,
        TriageResult(findings=tuple(f for f in findings if f not in own)),
        eligibility,
        VerifyResult(),
        CorroborationResult(net_new=tuple(CorroboratedNetNew(finding=f) for f in own)),
        tuple(patches),
    )
    return RunRecord(
        run_id=PR.run_id,
        run=RunAttempt(repo=PR.repo, pr_number=PR.pr_number, head_sha=PR.head_sha, attempt=1),
        gate_mode=ctx.gate_mode,
        would_conclude=result.would_conclude,
        published_conclusion=result.published_conclusion,
        eligibility=eligibility,
        analysis_obtained=False,
        analysis_not_obtained_reason=AnalysisNotObtainedReason.NOT_CALLED_FOR,
        findings=list(result.findings),
        decisions=list(result.decisions),
        ledger_head=ledger_head,
    )


def _has_c4(record: RunRecord, finding_id: str = A) -> bool:
    (decided,) = [d for d in record.decisions if d.subject.id == finding_id]
    return any(check.name == "c4" and check.passed for check in decided.checks)


def _section(text: str) -> list[str]:
    """The lines under the proof heading, up to the next blank line."""
    lines = text.split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith(HEADING))
    body: list[str] = []
    for line in lines[start + 1 :]:
        if not line:
            break
        body.append(line)
    return body


def _without_section(text: str) -> str:
    lines = text.split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith(HEADING))
    end = start + 1 + len(_section(text))
    return "\n".join([*lines[: start - 1], *lines[end:]])


# ------------------------------------------------------------------ what is shown


def test_a_proof_that_holds_is_shown_line_by_line_under_a_model_written_label() -> None:
    patches = [_held()]
    record = _record([_finding()], patches)
    assert _has_c4(record)

    text = render_summary(record, proofs=patches)

    assert f"{HEADING} (1)" in text.split("\n")
    assert _section(text) == [
        LABEL,
        "  - for finding `aaaa:0`",
        "  - test file `tests/test_entry.py`",
        "  - `def test_entry(client):`",
        "  - `    assert client.get(&#x27;/entry&#x27;).status_code == 400`",
    ]
    assert _section(text)[3:] == [f"  - {inert(line)}" for line in SOURCE.split("\n")[:-1]]


def test_the_label_says_who_wrote_the_test_and_what_it_does_not_show() -> None:
    assert LABEL.startswith("- test written by the model")
    assert "fail on the head and pass on the patched tree" in LABEL
    assert LABEL.endswith("not that it is the right thing to state")
    assert "`" not in LABEL and "<" not in LABEL


def test_the_section_stands_after_the_patches_and_before_the_ledger_head() -> None:
    patches = [_held()]
    record = _record([_finding()], patches, ledger_head=LEDGER_HEAD)
    lines = render_summary(record, proofs=patches).split("\n")
    patch_at = next(i for i, line in enumerate(lines) if line.startswith(PATCHES))
    proof_at = next(i for i, line in enumerate(lines) if line.startswith(HEADING))
    ledger_at = next(i for i, line in enumerate(lines) if line.startswith("Audit ledger head"))
    assert patch_at < proof_at < ledger_at
    assert lines[proof_at - 1] == ""


def test_without_proofs_the_summary_is_the_one_of_the_record_alone() -> None:
    patches = [_held()]
    record = _record([_finding()], patches, ledger_head=LEDGER_HEAD)
    alone = render_summary(record)
    assert alone == render_summary(record, proofs=())
    assert HEADING not in alone
    assert "test_entry" not in alone
    with_proofs = render_summary(record, proofs=patches)
    assert _without_section(with_proofs) == alone


def test_a_long_proof_shows_120_lines_and_the_number_left_out() -> None:
    patches = [_held(source="x = 1\n" * 150)]
    record = _record([_finding()], patches)
    body = _section(render_summary(record, proofs=patches))
    assert body.count("  - `x = 1`") == 120
    assert body[-1] == "  - and 30 more lines"


def test_one_item_for_each_finding_the_first_proof_that_holds() -> None:
    first = _held(source="def test_first(client):\n    pass\n")
    second = _held(source="def test_second(client):\n    pass\n")
    other = _held(B, source="def test_other(client):\n    pass\n")
    patches = [first, second, other]
    record = _record([_finding(A), _finding(B, file="app/other.py")], patches)

    text = render_summary(record, proofs=patches)

    assert f"{HEADING} (2)" in text.split("\n")
    body = _section(text)
    assert body.count(LABEL) == 2
    assert "  - `def test_first(client):`" in body
    assert "  - `def test_other(client):`" in body
    assert "test_second" not in text


# ------------------------------------------------------------------ what is not shown


@pytest.mark.parametrize("holds", [False, None])
def test_a_proof_that_does_not_hold_is_not_shown(holds: bool | None) -> None:
    patches = [_held(holds=holds)]
    record = _record([_finding()], patches)
    assert not _has_c4(record)
    text = render_summary(record, proofs=patches)
    assert HEADING not in text
    assert "test_entry" not in text


def test_a_proof_that_does_not_hold_is_not_shown_beside_a_record_with_a_c4() -> None:
    """The record's ``c4`` came from another verification; the one handed to
    the summary did not hold, so its source is not the proof the gate counted."""
    record = _record([_finding()], [_held()])
    assert _has_c4(record)
    other = _held(source="def test_not_counted(client):\n    pass\n", holds=False)
    text = render_summary(record, proofs=[other])
    assert HEADING not in text
    assert "test_not_counted" not in text
    both = render_summary(record, proofs=[other, _held()])
    assert f"{HEADING} (1)" in both.split("\n")
    assert "test_not_counted" not in both and "test_entry" in both


def test_a_proof_for_a_finding_whose_record_has_no_c4_is_not_shown() -> None:
    record = _record([_finding()])
    assert not _has_c4(record)
    text = render_summary(record, proofs=[_held()])
    assert HEADING not in text
    assert text == render_summary(record)


def test_a_proof_for_a_pre_existing_or_an_unknown_finding_is_not_shown() -> None:
    old = _finding(
        B,
        novelty=Novelty.PRE_EXISTING,
        kind=FindingKind.SCANNER_FINDING,
        source=FindingSource.SCANNER,
    )
    patches = [_held(B), _held("zzzz:0")]
    record = _record([_finding(A), old], patches)
    text = render_summary(record, proofs=patches)
    assert HEADING not in text
    assert "test_entry" not in text


def test_a_proof_for_a_secret_finding_is_not_shown() -> None:
    secret = _finding(
        finding_class=FindingClass.SECRET,
        kind=FindingKind.SCANNER_FINDING,
        source=FindingSource.SCANNER,
        tool="gitleaks",
    )
    patches = [_held()]
    record = _record([secret], patches)
    text = render_summary(record, proofs=patches)
    assert HEADING not in text
    assert "test_entry" not in text


# ------------------------------------------------------------------ nothing live, and the size


@pytest.mark.parametrize("name", list(HOSTILE))
def test_hostile_text_in_a_proofs_path_and_source_stays_inside_code_spans(name: str) -> None:
    marker = HOSTILE[name]
    patches = [_held(path=marker, source=f"{marker}\n    {marker}\n")]
    record = _record([_finding()], patches)

    text = render_summary(record, proofs=patches)

    assert f"{HEADING} (1)" in text.split("\n")
    assert "<" not in text and ">" not in text
    assert "\u202e" not in text
    outside = _outside(text)
    assert "`" not in outside
    # What is outside the code spans is this module's own text: it is the same
    # for a harmless marker with the same line ends.
    harmless = "".join("\n" if char == "\n" else "p" for char in marker)
    plain_patches = [_held(path=harmless, source=f"{harmless}\n    {harmless}\n")]
    plain = render_summary(_record([_finding()], plain_patches), proofs=plain_patches)
    assert outside == _outside(plain)
    copied = _action_copy(record.published_conclusion, text)
    assert "<" not in copied and ">" not in copied
    assert not any(row.lstrip(" \t").startswith("::") for row in copied.split("\n"))
    assert "## Injected" not in [line.strip() for line in text.split("\n")]


def test_a_proof_of_five_thousand_long_lines_keeps_the_summary_within_its_size() -> None:
    long_line = "    assert value == " + "'" + "v" * 400 + "'"
    patches = [_held(source=f"{long_line}\n" * 5_000)]
    record = _record([_finding()], patches)

    text = render_summary(record, proofs=patches)

    assert len(text.encode("utf-8")) <= SUMMARY_MAX_BYTES
    assert f"{HEADING} (1)" in text.split("\n")
    body = _section(text)
    assert body[-1] in ("  - and 4880 more lines", "- and 1 more")
    for line in text.split("\n"):
        _split_spans(line)


def test_a_proof_that_does_not_fit_is_left_out_whole_and_counted() -> None:
    wide = "\U0001f512" * 200
    patches = [_held(source=f"{wide}\n" * 200)]
    record = _record([_finding()], patches)
    text = render_summary(record, proofs=patches)
    assert len(text.encode("utf-8")) <= SUMMARY_MAX_BYTES
    assert _section(text) == ["- and 1 more"]


# ------------------------------------------------------------------ the stage


def test_conclude_check_run_takes_the_proofs_by_keyword_with_an_empty_default() -> None:
    for function in (render_summary, stages.conclude_check_run):
        parameter = inspect.signature(function).parameters["proofs"]
        assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
        assert parameter.default == ()
    patches = [_held()]
    record = _record([_finding()], patches)
    github = FakeGitHub()
    handle = CheckRunHandle(check_run_id=github.create_check_run(PR, "CrossGuard"), name="x")
    stages.conclude_check_run(handle, record, github, proofs=patches)
    (check_run,) = github.check_runs
    assert check_run.summary == render_summary(record, proofs=patches)
    assert check_run.summary is not None and HEADING in check_run.summary

    plain = FakeGitHub()
    handle = CheckRunHandle(check_run_id=plain.create_check_run(PR, "CrossGuard"), name="x")
    stages.conclude_check_run(handle, record, plain)
    assert plain.check_runs[0].summary == render_summary(record)

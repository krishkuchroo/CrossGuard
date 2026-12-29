"""The Check Run summary: what it shows, in which order, and that no text from a
pull request, a tool or a person is live in it."""

from __future__ import annotations

import ast
import dataclasses
import html
import importlib
import itertools
import re
import types
import typing
from collections.abc import Sequence
from enum import Enum
from pathlib import Path

import pytest
from pydantic import BaseModel

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Check,
    Conclusion,
    Eligibility,
    Evidence,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    IneligibleReason,
    LineRange,
    Manifest,
    Novelty,
    PatchProposal,
    PatchRelease,
    ResolutionReason,
    ReviewCommand,
    ReviewCommandKind,
    RunAttempt,
    RunRecord,
    ScaAdvisory,
    Severity,
    SubjectKind,
    Waiver,
)
from crossguard_pipeline import (
    CheckRunHandle,
    CorroborationResult,
    InMemoryAuditSink,
    PullRequestRef,
    ReviewContext,
    ScanResult,
    TriageResult,
    VerifyResult,
    run_review,
    stages,
)
from crossguard_pipeline.gating.commands import IgnoredReason
from crossguard_pipeline.patch_acceptance import NO_CONFIRMING_CHECK
from crossguard_pipeline.scanning import GITLEAKS_ALLOWLIST_NOTE, NOT_PYTHON_NOTE
from crossguard_pipeline.summary import (
    SUMMARY_MAX_BYTES,
    WHY_SUGGESTED,
    inert,
    render_summary,
    visible,
)
from crossguard_pipeline.types import CoverageEntry, NotSent, NotSentReason, PatchVerification
from crossguard_testkit import FakeGitHub, examples, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

LEDGER_HEAD = "cd" * 32
APPROVER = 1001
WHY = "## Why this result"
A, B, C, D, E = "aaaa:0", "bbbb:0", "cccc:0", "dddd:0", "eeee:0"
DIFF = (
    "--- a/app/db.py\n+++ b/app/db.py\n@@ -41 +41 @@\n"
    '-    cur.execute(f"SELECT * FROM t WHERE id = {item_id}")\n'
    '+    cur.execute("SELECT * FROM t WHERE id = %s", (item_id,))\n'
)

# ------------------------------------------------------------------ the Action's rule, copied

# A copy of ``neutralise`` and ``render_summary`` of action/src/crossguard_action/report.py.
# This lane does not import from ``action/``.
_ACTION_SPECIALS = frozenset("\\`*_[]()!#|~@")
_ACTION_LEADING_COMMAND = re.compile(r"(?m)^([ \t]*)::")
_ACTION_NOTICE = (
    "**CrossGuard (advisory).** This result is advisory and is not a merge gate. It does not "
    "replace the required CrossGuard check from the GitHub App. The workflow that produced it "
    "comes from the pull request and the pull request can edit it."
)


def _action_line(text: str) -> str:
    escaped = "".join(f"\\{c}" if c in _ACTION_SPECIALS else c for c in text)
    escaped = escaped.replace("://", ":\\/\\/")
    return _ACTION_LEADING_COMMAND.sub(r"\1:\\:", escaped)


def _action_copy(conclusion: Conclusion, summary: str) -> str:
    lines = [_ACTION_NOTICE, "", f"Advisory conclusion: `{conclusion.value}`", ""]
    lines.extend(_action_line(line) + "  " for line in summary.splitlines())
    return "\n".join(lines)


# ------------------------------------------------------------------ reading code spans

_TICKS = re.compile(r"`+")


def _split_spans(line: str) -> tuple[str, list[str]]:
    """The text of a line outside its code spans, and what the spans hold.

    As GitHub Markdown reads a line: a run of backticks opens a span that ends
    at the next run of the same length. A span left open fails the test.
    """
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


# ------------------------------------------------------------------ inert and visible

HOSTILE = {
    "html": "<img src=x onerror=alert(1)>",
    "link": "[a](https://example.invalid)",
    "image": "![x](https://example.invalid/x.png)",
    "mention": "@name",
    "ticks": "``` ``x` ```",
    "starts-with-a-tick": "`whoami`",
    "command": "::error::stop",
    "heading": "x\n## Injected\n::warning::y",
    "table": "a | b |\n|---|---|",
    "closing-tag": "</code></pre><script>alert(1)</script>",
    "entity": "&lt;b&gt; &#x3c;i&#x3e;",
    "quotes": "\" onmouseover='x'",
    "www": "www.example.invalid",
}


def test_inert_leaves_no_raw_angle_bracket() -> None:
    assert inert("<img src=x onerror=alert(1)>") == "`&lt;img src=x onerror=alert(1)&gt;`"
    for text in HOSTILE.values():
        assert "<" not in inert(text)
        assert ">" not in inert(text)


def test_inert_uses_a_fence_longer_than_any_run_inside() -> None:
    assert inert("a```b") == "````a```b````"
    assert inert("a`b``c") == "```a`b``c```"
    assert inert("plain") == "`plain`"


def test_inert_pads_text_that_starts_or_ends_with_a_backtick() -> None:
    assert inert("`a") == "`` `a ``"
    assert inert("a`") == "`` a` ``"
    assert inert("`") == "`` ` ``"


@pytest.mark.parametrize("name", list(HOSTILE))
def test_inert_text_is_one_code_span_with_nothing_outside(name: str) -> None:
    rendered = inert(HOSTILE[name])
    assert "\n" not in rendered
    outside, spans = _split_spans(rendered)
    assert outside == ""
    assert len(spans) == 1


NOT_SHOWN = {
    "newline": "\n",
    "carriage-return": "\r",
    "tab": "\t",
    "nul": "\x00",
    "vertical-tab": "\x0b",
    "escape": "\x1b",
    "next-line": "\x85",
    "line-separator": "\u2028",
    "paragraph-separator": "\u2029",
    "right-to-left-override": "\u202e",
    "zero-width-space": "\u200b",
    "byte-order-mark": "\ufeff",
    "lone-high-surrogate": "\ud800",
    "lone-low-surrogate": "\udfff",
    "private-use": "\ue000",
    "unassigned": "\u0378",
    "tag-character": "\U000e0001",
    "variation-selector": "\ufe0f",
    "grapheme-joiner": "\u034f",
    "hangul-filler": "\u3164",
    "braille-blank": "\u2800",
    "no-break-space": "\u00a0",
    "wide-space": "\u3000",
}


@pytest.mark.parametrize("name", list(NOT_SHOWN))
def test_a_character_nobody_sees_is_shown_as_its_number(name: str) -> None:
    char = NOT_SHOWN[name]
    number = f"{{U+{ord(char):04X}}}"
    assert visible(f"a{char}b") == f"a{number}b"
    assert inert(f"a{char}b") == f"`a{number}b`"


def test_long_text_is_cut_with_a_visible_mark() -> None:
    assert visible("x" * 1000, limit=200) == "x" * 200 + " [cut]"
    assert inert("x" * 1000, limit=200) == "`" + "x" * 200 + " [cut]`"
    assert inert("x" * 200, limit=200) == "`" + "x" * 200 + "`"
    assert visible("x" * 201) == "x" * 200 + " [cut]"
    assert visible("\n" * 300, limit=3) == "{U+000A}" * 3 + " [cut]"


def test_an_empty_string_is_a_literal_that_says_so() -> None:
    assert inert("") == "(empty)"
    assert visible("") == ""


@pytest.mark.parametrize("name", [n for n in HOSTILE if "`" not in HOSTILE[n]])
def test_inert_is_visible_then_html_escaping_then_the_code_span(name: str) -> None:
    text = HOSTILE[name]
    shown = visible(text)
    assert "`" not in shown
    assert inert(text) == "`" + html.escape(shown, quote=True) + "`"


def test_visible_neither_escapes_html_nor_adds_a_code_span() -> None:
    assert visible("<b>`x`</b> & co") == "<b>`x`</b> & co"


@pytest.mark.parametrize("name", list(HOSTILE))
def test_inert_text_holds_after_the_actions_rule(name: str) -> None:
    for line in (inert(HOSTILE[name]), f"- file {inert(HOSTILE[name])}"):
        copied = _action_copy(Conclusion.FAILURE, line)
        assert "<" not in copied
        assert ">" not in copied
        assert not any(row.lstrip(" \t").startswith("::") for row in copied.split("\n"))


def test_literal_takes_an_enum_or_an_integer_and_nothing_else() -> None:
    literal = importlib.import_module("crossguard_pipeline.summary")._literal
    assert literal(Conclusion.FAILURE) == "failure"
    assert literal(41) == "41"
    for refused in ("failure", "<b>", 1.5, None, True, b"x"):
        with pytest.raises(TypeError):
            literal(refused)


# ------------------------------------------------------------------ records to render

PR = PullRequestRef.from_pull_request_event(load_webhook())


def _finding(finding_id: str = A, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "fingerprint": finding_id.partition(":")[0] * 16,
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _policy(kind: FindingKind, finding_id: str, **update: object) -> Finding:
    return _finding(
        finding_id,
        finding_class=FindingClass.POLICY,
        kind=kind,
        source=FindingSource.MANIFEST_CHECK,
        tool="crossguard",
        **update,
    )


def _blocking(finding_id: str = A, **update: object) -> Finding:
    rule = {"rule_id": "route-auth.missing-dependency", "file": "app/routes/admin.py"}
    return _policy(FindingKind.ROUTE_AUTH_VIOLATION, finding_id, **{**rule, **update})


def _person(finding_id: str = B) -> Finding:
    return _policy(
        FindingKind.PROTECTED_FILE_CHANGED,
        finding_id,
        rule_id="protected-file..mcp.json",
        file=".mcp.json",
        lines=None,
        enclosing_function=None,
    )


def _advisory(finding_id: str = C) -> Finding:
    advisory = ScaAdvisory(package="demo", advisory_id="GHSA-demo", fix_available=True)
    return _finding(
        finding_id,
        finding_class=FindingClass.SCA,
        severity=Severity.LOW,
        sca=advisory,
        tool="osv-scanner",
        rule_id="GHSA-demo",
        file="requirements.txt",
    )


def _tightened(finding_id: str = D) -> Finding:
    return _policy(
        FindingKind.MANIFEST_TIGHTENED,
        finding_id,
        rule_id="manifest.gate.mode",
        file="security-arch.yaml",
        lines=None,
    )


def _secret(finding_id: str = E, **update: object) -> Finding:
    return _finding(
        finding_id,
        finding_class=FindingClass.SECRET,
        tool="gitleaks",
        rule_id="generic-api-key",
        file="app/settings.py",
        lines=LineRange(start=12, end=12),
        enclosing_function="load_settings",
        **update,
    )


def _manifest(mode: str = "enforce") -> Manifest:
    gate_part = {"mode": mode, "waiver_approvers": [APPROVER]}
    return Manifest.model_validate({**examples.manifest().model_dump(), "gate": gate_part})


def _gated(
    *findings: Finding,
    mode: str = "enforce",
    commands: Sequence[ReviewCommand] = (),
    patches: Sequence[PatchVerification] = (),
    files_not_analysed: Sequence[str] = (),
    ledger_head: str | None = None,
    eligibility: Eligibility | None = None,
) -> RunRecord:
    """A run record built by the gate itself from the findings given."""
    ctx = ReviewContext(pr=PR, manifest=_manifest(mode), commands=tuple(commands))
    eligibility = eligibility or Eligibility(eligible=True)
    result = stages.gate(
        ctx,
        TriageResult(findings=findings),
        eligibility,
        VerifyResult(),
        CorroborationResult(),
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
        files_not_analysed=list(files_not_analysed),
        ledger_head=ledger_head,
    )


def _patch(finding_id: str, diff: str = DIFF, *, suggestion: bool = False) -> PatchVerification:
    proposal = PatchProposal(target_finding_ids=[finding_id], unified_diff=diff)
    return PatchVerification(
        proposal=proposal, accepted=not suggestion, unverified_suggestion=suggestion
    )


def _waive(finding_id: str = A) -> ReviewCommand:
    return ReviewCommand(
        kind=ReviewCommandKind.WAIVE,
        finding_id=finding_id,
        approver_id=APPROVER,
        reason="accepted until the next release",
        comment_id=880001,
    )


COVERAGE = (
    CoverageEntry(file="app/routes/admin.py", scanned_by=("gitleaks", "semgrep", "bandit")),
    CoverageEntry(file="web/app.js", scanned_by=("gitleaks",), note=NOT_PYTHON_NOTE),
    CoverageEntry(
        file="assets/logo.png",
        scanned_by=(),
        skipped_by=("gitleaks",),
        note=GITLEAKS_ALLOWLIST_NOTE,
    ),
    CoverageEntry(
        file="vendor/lib.min.js",
        scanned_by=(),
        skipped_by=("gitleaks",),
        note=f"{GITLEAKS_ALLOWLIST_NOTE}; {NOT_PYTHON_NOTE}",
    ),
)


def _full_record() -> RunRecord:
    old = _finding("ffff:0", novelty=Novelty.PRE_EXISTING)
    return _gated(
        _finding(A),
        _person(),
        _advisory(),
        _tightened(),
        old,
        patches=[_patch(A)],
        files_not_analysed=["web/app.js", "vendor/lib.min.js", "docs/extra.rb"],
        ledger_head=LEDGER_HEAD,
    )


def _section(text: str, heading: str) -> list[str]:
    """The lines under the heading that starts with ``heading``, up to the next blank line."""
    lines = text.split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith(heading))
    body: list[str] = []
    for line in lines[start + 1 :]:
        if not line:
            break
        body.append(line)
    return body


# ------------------------------------------------------------------ order and sections


def test_a_full_record_is_rendered_in_the_order_of_the_decision() -> None:
    text = render_summary(_full_record(), coverage=COVERAGE)
    assert text.split("\n")[0] == WHY
    marks = [
        WHY,
        "## Blocking (1)",
        "## Needs a person (1)",
        "## Advisory (1)",
        "## OK (1)",
        "Pre-existing findings, not judged in this run: 1",
        "## Files not analysed by any SAST tool (3)",
        "## Files not scanned for secrets (2)",
        "## Patches written by the model (1)",
        "Audit ledger head before this run was added: ",
    ]
    places = [text.index(mark) for mark in marks]
    assert places == sorted(places)
    assert text.split("\n")[-1] == f"Audit ledger head before this run was added: `{LEDGER_HEAD}`"


def test_a_section_with_nothing_in_it_is_left_out_except_the_first() -> None:
    text = render_summary(_gated(), coverage=COVERAGE[:1])
    assert [line for line in text.split("\n") if line.startswith("## ")] == [WHY]
    assert "Pre-existing" not in text
    assert "Audit ledger head" not in text
    assert "- No new finding." in _section(text, WHY)


# ------------------------------------------------------------------ the ledger head


def test_a_record_with_a_ledger_head_shows_it_on_one_line() -> None:
    text = render_summary(_gated(ledger_head=LEDGER_HEAD))
    (line,) = [row for row in text.split("\n") if LEDGER_HEAD in row]
    assert line == f"Audit ledger head before this run was added: `{LEDGER_HEAD}`"
    assert LEDGER_HEAD not in render_summary(_gated())
    assert "ledger head" not in render_summary(_gated())


class _LedgerSink(InMemoryAuditSink):
    def ledger_head(self) -> str | None:
        return LEDGER_HEAD


@pytest.mark.parametrize("sink_type", [_LedgerSink, InMemoryAuditSink])
def test_the_published_summary_shows_the_ledger_head_only_from_a_sink_that_has_one(
    sink_type: type[InMemoryAuditSink],
) -> None:
    github = FakeGitHub()
    ports = dataclasses.replace(skeleton_ports(github=github), audit=sink_type())
    outcome = run_review(ReviewContext(pr=PR, manifest=None), ports)
    (check_run,) = github.check_runs
    assert check_run.summary is not None
    shown = "Audit ledger head before this run was added" in check_run.summary
    assert shown is (sink_type is _LedgerSink)
    assert (LEDGER_HEAD in check_run.summary) is shown
    assert outcome.record.ledger_head == (LEDGER_HEAD if shown else None)


# ------------------------------------------------------------------ why this result


def test_why_this_result_names_the_conclusion_the_rows_and_what_would_change_it() -> None:
    record = _gated(_blocking(A), _blocking("abab:0"), _finding("acac:0"), _person(), _advisory())
    why = _section(render_summary(record), "## Why")
    assert why[:2] == ["- Conclusion: `failure`", "- Gate mode: `enforce`"]
    assert "- Decided by row `gate.route-auth`, findings: 2" in why
    assert "- Decided by row `gate.sast-high-open`, findings: 1" in why
    assert not any("gate.protected-change" in line or "gate.sca-other" in line for line in why)
    run_record = record.decisions[-1]
    assert run_record.subject.kind is SubjectKind.RUN
    assert f"- This result would change if `{run_record.would_change_if}`" in why
    assert "- Model analysis: not obtained, reason `not_called_for`" in why
    assert "- Eligible for the model and sandbox stages: yes" in why


@pytest.mark.parametrize(
    ("findings", "conclusion", "row"),
    [
        ((_person(),), "action_required", "gate.protected-change"),
        ((_advisory(),), "neutral", "gate.sca-other"),
        ((_tightened(),), "success", "gate.manifest-tightened"),
    ],
)
def test_the_rows_that_decided_are_those_of_the_worst_resolution(
    findings: tuple[Finding, ...], conclusion: str, row: str
) -> None:
    why = _section(render_summary(_gated(*findings, _tightened("dada:0"))), "## Why")
    assert why[0] == f"- Conclusion: `{conclusion}`"
    decided = [line for line in why if line.startswith("- Decided by row")]
    expected = 2 if conclusion == "success" else 1
    assert decided == [f"- Decided by row `{row}`, findings: {expected}"]


def test_in_shadow_mode_the_summary_says_what_the_gate_would_have_concluded() -> None:
    record = _gated(_blocking(), mode="shadow")
    assert record.published_conclusion is Conclusion.NEUTRAL
    why = _section(render_summary(record), "## Why")
    assert why[:3] == [
        "- Published conclusion: `neutral`",
        "- Gate mode: `shadow`. The published conclusion is neutral whatever the gate finds.",
        "- The gate would have concluded: `failure`",
    ]


def test_why_this_result_says_why_a_run_is_not_eligible() -> None:
    reasons = [IneligibleReason.AUTHOR_NOT_ALLOWLISTED, IneligibleReason.HEAD_REPO_DIFFERS]
    record = _gated(_blocking(), eligibility=Eligibility(eligible=False, reasons=reasons))
    why = _section(render_summary(record), "## Why")
    assert "- Not eligible for the model and sandbox stages: `author_not_allowlisted`" in why
    assert "- Not eligible for the model and sandbox stages: `head_repo_differs`" in why


# ------------------------------------------------------------------ findings


def test_a_finding_shows_its_row_place_rule_tool_severity_id_checks_and_change() -> None:
    record = _gated(_finding(A))
    decided = record.decisions[0]
    body = _section(render_summary(record), "## Blocking (1)")
    assert body == [
        "- row `gate.sast-high-open`, id `aaaa:0`",
        "  - file `app/db.py`, lines 41 to 41, in `get_item`",
        "  - rule `python.sqlalchemy.security.sqlalchemy-execute-raw-query`, tool `semgrep`, "
        "severity `high`",
        "  - check `verdict.not_called_for`: not passed",
        f"  - would change if `{decided.would_change_if}`",
    ]


def test_a_waived_finding_shows_kind_approver_comment_and_reason() -> None:
    record = _gated(_blocking(), commands=[_waive()])
    assert record.findings[0].resolution_reason is ResolutionReason.WAIVED
    body = _section(render_summary(record), "## Advisory (1)")
    assert body[0] == "- row `gate.waived`, id `aaaa:0`"
    assert "  - check `gate.route-auth`: not passed" in body
    assert (
        "  - `waive` by user 1001 in comment 880001, reason `accepted until the next release`"
        in body
    )


def test_a_finding_without_a_record_is_still_listed() -> None:
    record = _gated(_blocking())
    record = record.model_copy(update={"decisions": record.decisions[-1:]})
    body = _section(render_summary(record), "## Blocking (1)")
    assert body[0] == "- no decision record, id `aaaa:0`"
    assert "  - file `app/routes/admin.py`, lines 41 to 41, in `get_item`" in body


def test_a_new_finding_without_a_resolution_is_listed_as_blocking() -> None:
    record = _gated(_blocking())
    unresolved = record.findings[0].model_copy(
        update={"resolution": None, "resolution_reason": None}
    )
    record = record.model_copy(update={"findings": [unresolved]})
    assert _section(render_summary(record), "## Blocking (1)")[0].endswith("id `aaaa:0`")


def test_a_secret_finding_shows_file_line_rule_and_a_fingerprint_prefix_only() -> None:
    marker = "zzsecretzz"
    secret = _secret(fingerprint="0123456789abcdef" + marker, tool_severity=marker)
    record = _gated(secret, patches=[_patch(E, f"+{marker}\n")])
    decided = record.decisions[0].model_copy(
        update={
            "checks": [Check(name="c1", passed=True, detail=marker)],
            "would_change_if": marker,
            "evidence": [
                Evidence(file="app/settings.py", lines=LineRange(start=1, end=1), quote=marker)
            ],
            "accepted_patch": PatchProposal(target_finding_ids=[E], unified_diff=f"+{marker}\n"),
            "patch_release": PatchRelease.AGENT,
        }
    )
    record = record.model_copy(update={"decisions": [decided, *record.decisions[1:]]})
    text = render_summary(record)
    assert _section(text, "## Blocking (1)") == [
        "- secret finding: file `app/settings.py`, line 12, rule `generic-api-key`, "
        "fingerprint starts `0123456789ab`"
    ]
    assert marker not in text
    assert E not in text
    assert "load_settings" not in text


# ------------------------------------------------------------------ files


def test_files_are_listed_under_the_gap_they_have() -> None:
    record = _gated(files_not_analysed=["web/app.js", "vendor/lib.min.js", "docs/extra.rb"])
    text = render_summary(record, coverage=COVERAGE)
    sast = _section(text, "## Files not analysed by any SAST tool (3)")
    secrets = _section(text, "## Files not scanned for secrets (2)")
    assert sast == ["- `web/app.js`", "- `vendor/lib.min.js`", "- `docs/extra.rb`"]
    assert secrets == [
        f"- `assets/logo.png`, note `{GITLEAKS_ALLOWLIST_NOTE}`",
        f"- `vendor/lib.min.js`, note `{GITLEAKS_ALLOWLIST_NOTE}; {NOT_PYTHON_NOTE}`",
    ]
    assert "app/routes/admin.py" not in text
    assert "was handed to this summary" not in text


def test_without_coverage_one_line_says_the_secret_scan_ledger_was_not_handed_over() -> None:
    record = _gated(files_not_analysed=["web/app.js"])
    text = render_summary(record)
    assert _section(text, "## Files not analysed by any SAST tool (1)") == ["- `web/app.js`"]
    assert "## Files not scanned for secrets" not in text
    (line,) = [row for row in text.split("\n") if "secret-scan ledger" in row]
    assert line == (
        "No entry of the secret-scan ledger was handed to this summary, so files that were "
        "not scanned for secrets are not listed."
    )


# ------------------------------------------------------------------ patches


def test_an_accepted_patch_is_shown_line_by_line_with_its_release() -> None:
    record = _gated(_finding(A), patches=[_patch(A)])
    assert record.decisions[0].patch_release is PatchRelease.AGENT
    body = _section(render_summary(record), "## Patches written by the model (1)")
    assert body[:2] == [
        "- accepted patch, written by the model, release `agent`",
        "  - for finding `aaaa:0`",
    ]
    assert body[2:] == [f"  - {inert(line)}" for line in DIFF.split("\n")[:-1]]
    assert "  - `--- a/app/db.py`" in body


def test_a_suggestion_is_labelled_as_unverified() -> None:
    record = _gated(_finding(A), patches=[_patch(A, suggestion=True)])
    assert record.decisions[0].suggested_patch is not None
    body = _section(render_summary(record), "## Patches written by the model (1)")
    assert body[0] == "- unverified suggestion, written by the model, checked by no test"
    assert "release" not in body[0]


def test_a_long_patch_shows_120_lines_and_the_number_left_out() -> None:
    record = _gated(_finding(A), patches=[_patch(A, "+x\n" * 150)])
    body = _section(render_summary(record), "## Patches written by the model (1)")
    assert body.count("  - `+x`") == 120
    assert body[-1] == "  - and 30 more lines"


# ------------------------------------------------------------------ size


def _counts(text: str, heading: str) -> tuple[int, int]:
    """Items shown under a heading, and the number its last line says were left out."""
    body = _section(text, heading)
    more = re.fullmatch(
        r"- and (\d+) more(, the highest severity among them `\w+`, reported by a scanner: \d+)?",
        body[-1],
    )
    shown = sum(1 for line in body if line.startswith("- ")) - (1 if more else 0)
    return shown, int(more.group(1)) if more else 0


def _check_size(record: RunRecord, text: str) -> None:
    assert len(text.encode("utf-8")) <= SUMMARY_MAX_BYTES
    assert len(_action_copy(record.published_conclusion, text)) <= 65_000
    for line in text.split("\n"):
        _split_spans(line)
        assert line.count("`") % 2 == 0


# ------------------------------------------------------------------ commands that did not count

OUTSIDER = 7
TYPED = "<img src=x> [click](http://evil.example) `typed`"


def _command(
    kind: ReviewCommandKind, finding_id: str = A, *, by: int = APPROVER, comment: int = 1
) -> ReviewCommand:
    return ReviewCommand(
        kind=kind, finding_id=finding_id, approver_id=by, reason=TYPED, comment_id=comment
    )


APPROVE, WAIVE = ReviewCommandKind.APPROVE, ReviewCommandKind.WAIVE


@pytest.mark.parametrize(
    ("finding", "command", "said"),
    [
        (
            _finding(),
            _command(APPROVE),
            "`approve`: 1, because this finding blocks. An approver can write `/crossguard waive` "
            "with its id and a reason",
        ),
        (
            _policy(FindingKind.PROTECTED_FILE_CHANGED, A),
            _command(WAIVE),
            "`waive`: 1, because this finding needs a person. An approver can write "
            "`/crossguard approve` with its id and a reason",
        ),
        (
            _finding(severity=Severity.LOW),
            _command(WAIVE),
            "`waive`: 1, because this finding waits for no command, so there is nothing to write",
        ),
        *(
            (
                _finding(finding_class=FindingClass.SECRET),
                _command(kind),
                f"`{kind.value}`: 1, because a secret is never approved or waived. Take the value "
                "out of the pull request and replace it",
            )
            for kind in (WAIVE, APPROVE)
        ),
    ],
    ids=["approve-blocks", "waive-person", "low", "waive-secret", "approve-secret"],
)
def test_a_command_that_did_not_count_is_named_with_what_to_write_instead(
    finding: Finding, command: ReviewCommand, said: str
) -> None:
    text = render_summary(_gated(finding, commands=[command]))
    assert f"  - commands that did not count, {said}" in text.split("\n")
    assert "evil.example" not in text and "typed" not in text
    assert "check `command-not-counted" not in text, "it is said once"


def test_a_waive_before_it_takes_nothing_from_an_approval_that_counts() -> None:
    changed = _policy(FindingKind.PROTECTED_FILE_CHANGED, A)
    record = _gated(changed, commands=[_command(WAIVE), _command(APPROVE, comment=2)])
    assert record.decisions[0].rule_id == "gate.approved"
    assert "`waive`: 1, because this finding waits for no command" in render_summary(record)


def test_a_command_for_an_id_two_findings_share_is_named_on_the_run() -> None:
    record = _gated(_finding(), _finding(severity=Severity.CRITICAL), commands=[_command(WAIVE)])
    noted = [[c.name for c in d.checks if "not-counted" in c.name] for d in record.decisions]
    assert noted == [[], [], ["command-not-counted.waive.wrong_resolution"]]


NO_APPROVER = (
    "not written by an approver. An approver writes `/crossguard waive` where a finding blocks, "
    "`/crossguard approve` where it needs a person, and nothing for a secret"
)
NO_ONE_FINDING = "- Commands that belong to no one finding:"


def _run_lines(text: str) -> list[str]:
    """The lines about commands in the first section, without their common start."""
    why = _section(text, WHY)
    start = "  - commands that did not count, "
    return [line.removeprefix(start) for line in why if line.startswith(start)]


def test_commands_that_belong_to_no_one_finding_are_counted_without_their_id() -> None:
    old = _finding(B, novelty=Novelty.PRE_EXISTING)
    commands = [
        _command(WAIVE, "typed-by-anyone", comment=1),
        _command(WAIVE, "typed-by-another", comment=2),
        _command(APPROVE, B, comment=3),
        _command(WAIVE, "typed", by=OUTSIDER, comment=4),
    ]
    text = render_summary(_gated(_finding(), old, commands=commands))
    assert NO_ONE_FINDING in _section(text, WHY)
    assert _run_lines(text) == [
        "`approve`: 1, because the finding is not new, or two findings have the id. No command "
        "counts then",
        f"`waive`: 1, because {NO_APPROVER}",
        "`waive`: 2, because it names no finding of this run. Copy the id of the finding from "
        "this summary",
    ]
    assert "typed" not in text


@pytest.mark.parametrize("kind", [WAIVE, APPROVE])
@pytest.mark.parametrize(
    "finding",
    [
        _finding(),
        _finding(finding_class=FindingClass.SECRET),
        _policy(FindingKind.PROTECTED_FILE_CHANGED, A),
        _finding(severity=Severity.LOW),
    ],
    ids=["blocks", "secret", "person", "low"],
)
def test_the_advice_to_someone_who_is_no_approver_fits_every_finding(
    finding: Finding, kind: ReviewCommandKind
) -> None:
    """It never says that an approver should write the same command."""
    text = render_summary(_gated(finding, commands=[_command(kind, by=OUTSIDER)]))
    assert _run_lines(text) == [f"`{kind.value}`: 1, because {NO_APPROVER}"]
    assert text.count("did not count") == 1, "and nothing at the finding"


def test_comments_by_anyone_do_not_change_which_findings_are_shown() -> None:
    findings = [_finding(f"{n:04d}:0") for n in range(90)]
    flood = [
        _command(kind, finding_id, by=OUTSIDER, comment=n + 1)
        for n, (finding_id, kind) in enumerate(
            itertools.product([*(f.finding_id for f in findings), "typed"], (WAIVE, APPROVE) * 3)
        )
    ]
    quiet = render_summary(_gated(*findings, ledger_head=LEDGER_HEAD))
    loud = render_summary(_gated(*findings, ledger_head=LEDGER_HEAD, commands=flood))
    heading = "## Blocking (90)"
    assert _counts(quiet, heading)[1] > 0, "there are more than fit"
    assert _section(loud, heading) == _section(quiet, heading)
    assert len(_run_lines(loud)) == 2 and _run_lines(quiet) == []


def test_the_room_kept_for_such_lines_is_enough_for_all_of_them() -> None:
    record = _gated(_finding())
    noted = [
        Check(name=f"command-not-counted.{kind.value}.{word}", passed=False, detail="9" * 9)
        for kind in ReviewCommandKind
        for word in ("not_an_approver", "unknown_finding", "wrong_resolution")
    ]
    run = record.decisions[-1].model_copy(update={"checks": noted})
    text = render_summary(record.model_copy(update={"decisions": [*record.decisions[:-1], run]}))
    why = _section(text, WHY)
    start = why.index(NO_ONE_FINDING)
    lines = why[start : start + 1 + len(noted)]
    assert all("did not count" in line for line in lines[1:])
    assert sum(len(line.encode()) + 1 for line in lines) <= 1_050


def test_a_command_that_counted_is_not_named_and_a_later_one_is() -> None:
    first, later = _command(WAIVE, comment=1), _command(WAIVE, comment=2)
    assert "did not count" not in render_summary(_gated(_finding(), commands=[first]))
    text = render_summary(_gated(_finding(), commands=[first, later]))
    said = "`waive`: 1, because an earlier command for this finding counts"
    assert f"  - commands that did not count, {said}" in text.split("\n")


def test_every_reason_has_words_of_its_own_for_the_summary() -> None:
    record = _gated(_finding())
    (decided, *_) = record.decisions
    seen: set[str] = set()
    for reason in IgnoredReason:
        line = Check(name=f"command-not-counted.waive.{reason.value}", passed=False, detail="3")
        noted = decided.model_copy(update={"checks": [*decided.checks, line]})
        text = render_summary(
            record.model_copy(update={"decisions": [noted, *record.decisions[1:]]})
        )
        (said,) = [each for each in text.split("\n") if "did not count" in each]
        seen.add(said)
    assert len(seen) == len(IgnoredReason)


def test_the_summary_names_the_files_a_model_did_not_see_or_could_not_cite() -> None:
    gone, moved = "app/gone.py", "app/moved.py"
    not_sent = [
        NotSent(None, NotSentReason.REMOVED_LINES, moved),
        NotSent(None, NotSentReason.CLAIM_WITHOUT_LINES, gone),
        NotSent(None, NotSentReason.CLAIM_WITHOUT_LINES, gone),
        NotSent(None, NotSentReason.NOTHING_TO_SEND),
    ]
    text = render_summary(_gated(_finding(A)), not_sent=not_sent)
    removed = "## Removed lines a model was not shown in full, by file (1)"
    claimed = "## Files with no lines left that a dropped finding of the model is about (1)"
    assert _section(text, removed) == [f"- `{moved}`"]
    assert _section(text, claimed) == [f"- `{gone}`"]
    assert claimed not in render_summary(_gated(_finding(A)))


def test_two_thousand_findings_fit_and_every_section_says_how_many_it_left_out() -> None:
    path = "_" * 300
    makers = [_blocking, _person, _advisory, _tightened]
    findings = [makers[n % 4](f"{n:04d}:0").model_copy(update={"file": path}) for n in range(2000)]
    old = [_finding(f"old{n}:0", novelty=Novelty.PRE_EXISTING) for n in range(40)]
    files = [f"{path}/{n}.js" for n in range(2000)]
    coverage = [
        CoverageEntry(file=f, scanned_by=(), skipped_by=("gitleaks",), note=NOT_PYTHON_NOTE)
        for f in files
    ]
    record = _gated(*findings, *old, files_not_analysed=files, ledger_head=LEDGER_HEAD)
    text = render_summary(record, coverage=coverage)
    _check_size(record, text)

    why = _section(text, WHY)
    assert why == [
        "- Conclusion: `failure`",
        "- Gate mode: `enforce`",
        "- Decided by row `gate.route-auth`, findings: 500",
        f"- This result would change if `{record.decisions[-1].would_change_if}`",
        "- Model analysis: not obtained, reason `not_called_for`",
        "- Eligible for the model and sandbox stages: yes",
    ]
    for heading, total in [
        ("## Blocking (500)", 500),
        ("## Needs a person (500)", 500),
        ("## Advisory (500)", 500),
        ("## OK (500)", 500),
        ("## Files not analysed by any SAST tool (2000)", 2000),
        ("## Files not scanned for secrets (2000)", 2000),
    ]:
        shown, left_out = _counts(text, heading)
        assert left_out > 0, heading
        assert shown + left_out == total, heading
    assert _counts(text, "## Blocking (500)")[0] > 10
    assert "Pre-existing findings, not judged in this run: 40" in text
    assert text.split("\n")[-1].endswith(f"`{LEDGER_HEAD}`")


def test_a_flood_cannot_push_a_grave_finding_out_of_the_summary() -> None:
    path = "_" * 300
    flood = [
        _advisory(f"{n:04d}:0").model_copy(update={"file": path, "severity": Severity.LOW})
        for n in range(1000)
    ]
    grave = _finding("ffff:0", severity=Severity.MEDIUM)
    text = render_summary(_gated(*flood, grave, ledger_head=LEDGER_HEAD))
    body = _section(text, "## Advisory (1001)")
    assert "`ffff:0`" in body[0]
    assert re.search(
        r" more, the highest severity among them `low`, reported by a scanner: \d+$", body[-1]
    )


def test_the_line_about_what_was_left_out_counts_what_a_scanner_reported() -> None:
    path = "_" * 300
    own = [
        _finding(
            f"{n:04d}:0",
            file=path,
            severity=Severity.MEDIUM,
            kind=FindingKind.LLM_NET_NEW,
            source=FindingSource.LLM,
        )
        for n in range(1000)
    ]
    tools = [_finding(f"f{n:03d}:0", file=path, severity=Severity.MEDIUM) for n in range(7)]
    body = _section(render_summary(_gated(*own, *tools)), "## Advisory (1007)")
    assert body[-1].endswith("`medium`, reported by a scanner: 7")


def test_the_line_about_what_was_left_out_names_the_highest_severity_among_it() -> None:
    path = "_" * 300
    many = [
        _finding(f"{n:04d}:0", file=path, severity=Severity.LOW if n % 2 else Severity.MEDIUM)
        for n in range(1000)
    ]
    text = render_summary(_gated(*many, ledger_head=LEDGER_HEAD))
    body = _section(text, "## Advisory (1000)")
    assert " more, the highest severity among them `medium`, reported by a scanner: " in body[-1]
    assert len(text.encode("utf-8")) <= SUMMARY_MAX_BYTES


def test_sixty_patches_fit_and_the_section_says_how_many_it_left_out() -> None:
    findings = [_finding(f"{n:04d}:0") for n in range(60)]
    patches = [_patch(f.finding_id, "_\n" * 400) for f in findings]
    record = _gated(*findings, patches=patches, ledger_head=LEDGER_HEAD)
    assert sum(d.accepted_patch is not None for d in record.decisions) == 60
    text = render_summary(record)
    _check_size(record, text)
    assert _counts(text, "## Blocking (60)") == (60, 0)
    shown, left_out = _counts(text, "## Patches written by the model (60)")
    assert shown >= 1
    assert left_out > 0
    assert shown + left_out == 60
    assert text.count("  - and 280 more lines") == shown
    assert _section(text, WHY)[0] == "- Conclusion: `failure`"
    assert text.split("\n")[-1].endswith(f"`{LEDGER_HEAD}`")


def test_an_item_larger_than_the_room_left_is_left_out_whole() -> None:
    record = _gated(_blocking(A, file="&" * 100_000), _blocking(B), ledger_head=LEDGER_HEAD)
    wide_check = Check.model_construct(name="&" * 300, passed=False, detail="&" * 300)
    wide = record.decisions[0].model_copy(
        update={"checks": [wide_check] * 400, "would_change_if": "&" * 5000}
    )
    record = record.model_copy(update={"decisions": [wide, *record.decisions[1:]]})
    text = render_summary(record)
    _check_size(record, text)
    assert _counts(text, "## Blocking (2)") == (0, 2)
    assert text.split("\n")[-1].endswith(f"`{LEDGER_HEAD}`")
    small = render_summary(record.model_copy(update={"decisions": record.decisions[1:]}))
    assert _counts(small, "## Blocking (2)") == (2, 0)


# ------------------------------------------------------------------ hostile text in every field


def _accepts_text(annotation: object) -> bool:
    if annotation is str:
        return True
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        return _accepts_text(typing.get_args(annotation)[0])
    if origin in (typing.Union, types.UnionType):
        return any(_accepts_text(arg) for arg in typing.get_args(annotation))
    return False


def _poisoned(value: object, marker: str) -> object:
    """``value`` with every string, and every empty place a string may stand in, set to the marker.

    The contract's own checks are not run: this is a record no gate would write.
    """
    if isinstance(value, Enum):
        return value
    if isinstance(value, str):
        return marker
    if isinstance(value, BaseModel):
        update: dict[str, object] = {}
        for name, field in type(value).model_fields.items():
            current = getattr(value, name)
            if current is None and _accepts_text(field.annotation):
                update[name] = marker
            else:
                update[name] = _poisoned(current, marker)
        return value.model_copy(update=update)
    if isinstance(value, list):
        return [_poisoned(item, marker) for item in typing.cast("list[object]", value)]
    if isinstance(value, tuple):
        return tuple(_poisoned(item, marker) for item in typing.cast("tuple[object, ...]", value))
    return value


def _rich_record() -> RunRecord:
    """A record with every part the summary reads, and every optional text set."""
    base = _gated(
        _finding(A),
        _blocking(B),
        _advisory(C),
        _secret(E),
        _finding("ffff:0", novelty=Novelty.PRE_EXISTING),
        commands=[_waive(B)],
        patches=[_patch(A), _patch(C, suggestion=True)],
        files_not_analysed=["web/app.js"],
        ledger_head=LEDGER_HEAD,
    )
    decisions = [
        d.model_copy(
            update={
                "checks": [*d.checks, Check(name="c2", passed=True, detail="a detail")],
                "evidence": [
                    Evidence(file="app/db.py", lines=LineRange(start=1, end=2), quote="a quote")
                ],
                "model_id": "example-model-1",
                "prompt_version": "verifier-0",
            }
        )
        for d in base.decisions
    ]
    return base.model_copy(
        update={"decisions": decisions, "verdict_envelopes": [examples.verdict_envelope()]}
    )


def _poisoned_record(marker: str) -> RunRecord:
    record = _poisoned(_rich_record(), marker)
    assert isinstance(record, RunRecord)
    return record


def _poisoned_coverage(marker: str) -> list[CoverageEntry]:
    return [
        CoverageEntry(
            file=marker, scanned_by=(marker,), skipped_by=("gitleaks", marker), note=marker
        ),
        CoverageEntry(
            file=marker,
            scanned_by=(marker,),
            skipped_by=(marker,),
            note=f"{NOT_PYTHON_NOTE}{marker}",
        ),
    ]


def test_the_rich_record_reaches_every_part_of_the_summary() -> None:
    record = _rich_record()
    assert any(d.waiver is not None for d in record.decisions)
    assert any(d.accepted_patch is not None for d in record.decisions)
    assert any(d.suggested_patch is not None for d in record.decisions)
    text = render_summary(record, coverage=COVERAGE)
    for part in ("by user 1001", "accepted patch", "unverified suggestion", "secret finding"):
        assert part in text


@pytest.mark.parametrize("name", list(HOSTILE))
def test_hostile_text_in_every_string_field_stays_inside_code_spans(name: str) -> None:
    marker = HOSTILE[name]
    record = _poisoned_record(marker)
    assert record.run_id == marker
    assert record.findings[0].file == marker
    waivers = [d.waiver for d in record.decisions if d.waiver is not None]
    assert waivers == [
        Waiver.model_construct(
            kind=ReviewCommandKind.WAIVE, approver_id=APPROVER, reason=marker, comment_id=880001
        )
    ]
    text = render_summary(record, coverage=_poisoned_coverage(marker))
    assert "<" not in text
    assert ">" not in text
    outside = _outside(text)
    assert "`" not in outside
    # What is outside the code spans is this module's own text: it is the same
    # for a harmless marker with the same line ends.
    harmless = "".join("\n" if char == "\n" else "p" for char in marker)
    plain = render_summary(_poisoned_record(harmless), coverage=_poisoned_coverage(harmless))
    assert outside == _outside(plain)
    copied = _action_copy(record.published_conclusion, text)
    assert "<" not in copied
    assert ">" not in copied
    assert not any(row.lstrip(" \t").startswith("::") for row in copied.split("\n"))
    spans = [span for line in text.split("\n") for span in _split_spans(line)[1]]
    assert any(html.escape(visible(marker), quote=True) in span for span in spans)


# ------------------------------------------------------------------ the stage and the driver


def test_conclude_check_run_publishes_the_summary_with_three_positional_arguments() -> None:
    record = _full_record()
    github = FakeGitHub()
    handle = CheckRunHandle(check_run_id=github.create_check_run(PR, "CrossGuard"), name="x")
    stages.conclude_check_run(handle, record, github)
    (check_run,) = github.check_runs
    assert check_run.conclusion is record.published_conclusion
    assert check_run.summary == render_summary(record)
    assert check_run.summary is not None
    assert check_run.summary.startswith(WHY)


def test_conclude_check_run_takes_the_coverage_ledger_by_keyword() -> None:
    record = _full_record()
    github = FakeGitHub()
    handle = CheckRunHandle(check_run_id=github.create_check_run(PR, "CrossGuard"), name="x")
    stages.conclude_check_run(handle, record, github, coverage=COVERAGE)
    (check_run,) = github.check_runs
    assert check_run.summary == render_summary(record, coverage=COVERAGE)


def test_run_review_passes_the_coverage_ledger_to_the_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def scan(ctx: ReviewContext, **_: object) -> ScanResult:
        return ScanResult(coverage=COVERAGE, files_not_analysed=("web/app.js",))

    monkeypatch.setattr("crossguard_pipeline.oneshot.stages.scan", scan)
    github = FakeGitHub()
    outcome = run_review(ReviewContext(pr=PR, manifest=None), skeleton_ports(github=github))
    (check_run,) = github.check_runs
    assert check_run.summary == render_summary(outcome.record, coverage=COVERAGE)
    assert check_run.summary is not None
    assert "## Files not scanned for secrets (2)" in check_run.summary
    assert "- `assets/logo.png`, note " in check_run.summary


# ------------------------------------------------------------------ the source


def _summary_tree() -> tuple[ast.Module, set[int]]:
    """The module's tree, and the ids of the nodes inside ``visible`` and ``inert``."""
    module = importlib.import_module("crossguard_pipeline.summary")
    assert module.__file__ is not None
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    exempt: set[int] = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ("visible", "inert"):
            exempt.update(id(inner) for inner in ast.walk(node))
    assert exempt
    return tree, exempt


def _called_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id
    return None


def test_every_interpolation_in_the_module_is_a_call_of_inert_or_literal() -> None:
    tree, exempt = _summary_tree()
    nodes = [node for node in ast.walk(tree) if id(node) not in exempt]
    interpolations = [node for node in nodes if isinstance(node, ast.FormattedValue)]
    assert len(interpolations) > 10
    for node in interpolations:
        assert _called_name(node.value) in ("inert", "_literal"), ast.unparse(node.value)
        assert node.format_spec is None
    for node in nodes:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in ("format", "format_map"), ast.unparse(node)
            if node.func.attr == "join":
                joiner = node.func.value
                assert isinstance(joiner, ast.Constant), ast.unparse(node)
                assert joiner.value == "\n", ast.unparse(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            left = node.left
            assert not isinstance(left, ast.JoinedStr), ast.unparse(node)
            assert not (isinstance(left, ast.Constant) and isinstance(left.value, str))
        assert _called_name(node) != "visible", "visible is for a terminal, never the summary"


def test_there_is_a_reason_in_words_for_every_way_a_patch_becomes_a_suggestion() -> None:
    assert set(WHY_SUGGESTED) == NO_CONFIRMING_CHECK
    assert len(set(WHY_SUGGESTED.values())) == len(WHY_SUGGESTED)

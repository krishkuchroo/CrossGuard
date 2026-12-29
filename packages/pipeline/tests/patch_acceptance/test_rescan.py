"""The re-scan of the patched tree (D-15): new findings anywhere, tool
failures, pins, evidence, and what the scanners are configured from.

The head scan's findings come from the recorded case ``python_findings``,
replayed. The patched tree is scanned by a scripted runner: no scanner runs.
"""

from __future__ import annotations

import dataclasses
import difflib
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind
from crossguard_pipeline import (
    TOOL_PINS,
    ChangedFile,
    ReplayRunner,
    ReviewContext,
    RunResult,
    ScanConfig,
    ToolCall,
    case_context,
    materialize_case,
    stages,
)
from crossguard_pipeline.patch_acceptance import Outcome, PatchedTree, apply_patch, rescan
from crossguard_pipeline.scanning.replay import secret_value

CASE = Path(__file__).resolve().parent.parent / "fixtures" / "recordings" / "python_findings"
PATH = "app/handlers.py"
OTHER_PATH = "tests/helper.py"
SHELL_RULE = "crossguard.python.subprocess-shell"
SHELL_LINE = 16
LAST_LINE = 28
SHELL_TEXT = "    return subprocess.call(cmd, shell=True)  # nosec\n"
ARGV_TEXT = '    return subprocess.call(["ls", cmd])  # nosec\n'
LAST_TEXT = "    return shared.load(data)\n"
TOOL_MARKER = "MARKER_TOOL_5518"
FILE_MARKER = "MARKER_FILE_6627"
PASSED = Outcome(True)
CWE_TAGS = {"CWE-78": "external/cwe/cwe-78", "CWE-502": "external/cwe/cwe-502"}


def _refused(detail: str) -> Outcome:
    return Outcome(False, detail)


@dataclass(frozen=True)
class Hit:
    """One result a scripted tool reports."""

    tool: str
    rule_id: str
    path: str
    start: int
    end: int
    cwe: str | None = None
    rating: str = "HIGH"


@dataclass
class Scripted:
    """Answers each tool call with well-formed output of that tool that holds
    ``hits``. ``broken`` names a way for one tool to fail; ``versions`` what a
    tool says its version is; ``unseen`` the tools that give no evidence for
    ``unseen_path``; ``skipped`` makes Semgrep list that path as skipped."""

    hits: tuple[Hit, ...] = ()
    broken: Mapping[str, str] = field(default_factory=dict[str, str])
    versions: Mapping[str, str] = field(default_factory=dict[str, str])
    unseen: tuple[str, ...] = ()
    unseen_path: str = f"tree/{PATH}"
    skipped: bool = False
    calls: list[ToolCall] = field(default_factory=list[ToolCall])
    trusted: list[list[str]] = field(default_factory=list[list[str]])

    def __call__(self, call: ToolCall) -> RunResult:
        tool = call.argv[0]
        self.calls.append(call)
        trusted = call.cwd.parent / "trusted"
        self.trusted.append(
            sorted(p.relative_to(trusted).as_posix() for p in trusted.rglob("*") if p.is_file())
        )
        version = self.versions.get(tool, TOOL_PINS.get(tool, "0"))
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=version.encode("ascii") + b"\n")
        how = self.broken.get(tool)
        if how == "raises":
            raise RuntimeError(TOOL_MARKER)
        if how == "not-found":
            return RunResult(exit_code=None, not_found=True)
        if how == "timeout":
            return RunResult(exit_code=None, timed_out=True)
        if how == "exit-code":
            return RunResult(exit_code=70, stderr=TOOL_MARKER.encode())
        if how == "unreadable":
            for out in call.outputs.values():
                out.write_text(f"{TOOL_MARKER} is not JSON", encoding="utf-8")
            return RunResult(exit_code=0)
        targets = [arg for arg in call.argv if arg.startswith("tree/")]
        seen = [t for t in targets if not (tool in self.unseen and t == self.unseen_path)]
        hits = [hit for hit in self.hits if hit.tool == tool]
        rules: dict[str, dict[str, object]] = {"r": {"id": "r"}}
        for hit in hits:
            tags = [CWE_TAGS[hit.cwe]] if hit.cwe in CWE_TAGS else []
            rules[hit.rule_id] = {"id": hit.rule_id, "properties": {"tags": tags}}
        results: list[dict[str, object]] = [
            {
                "ruleId": hit.rule_id,
                "message": {"text": TOOL_MARKER},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"tree/{hit.path}"},
                            "region": {"startLine": hit.start, "endLine": hit.end},
                        }
                    }
                ],
                "properties": {"issue_severity": hit.rating, "issue_confidence": "HIGH"},
            }
            for hit in hits
            if tool != "semgrep"
        ]
        sarif: dict[str, object] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": tool, "version": version, "rules": list(rules.values())}
                    },
                    "results": results,
                    "properties": {"metrics": {**{t: {} for t in seen}, "_totals": {}}},
                    "invocations": [{"executionSuccessful": True}],
                }
            ],
        }
        call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
        if tool == "semgrep":
            report: dict[str, object] = {
                "version": version,
                "results": [
                    {
                        "check_id": hit.rule_id,
                        "path": f"tree/{hit.path}",
                        "start": {"line": hit.start, "col": 1},
                        "end": {"line": hit.end},
                        "extra": {
                            "metadata": {"cwe": [f"{hit.cwe}: {TOOL_MARKER}"]},
                            "severity": "ERROR",
                            "lines": TOOL_MARKER,
                        },
                    }
                    for hit in hits
                ],
                "errors": [],
                "paths": {
                    "scanned": seen,
                    "skipped": [{"path": self.unseen_path, "reason": "too_big"}]
                    if self.skipped
                    else [],
                },
            }
            call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
        if not results:
            return RunResult(exit_code=0)
        return RunResult(exit_code=2 if tool == "gitleaks" else 1)


@dataclass(frozen=True)
class Head:
    ctx: ReviewContext
    findings: tuple[Finding, ...]
    text: str

    @property
    def target(self) -> Finding:
        (finding,) = [
            f for f in self.findings if f.rule_id == SHELL_RULE and f.file == PATH and f.lines
        ]
        return finding

    @property
    def hits(self) -> tuple[Hit, ...]:
        """What Semgrep and Bandit reported at the head, as scripted hits."""
        return tuple(
            Hit(f.tool, f.rule_id, f.file, f.lines.start, f.lines.end, f.cwe)
            for f in self.findings
            if f.kind is FindingKind.SCANNER_FINDING
            and f.tool in ("semgrep", "bandit")
            and f.file is not None
            and f.lines is not None
        )

    def without(self, *lines: int) -> tuple[Hit, ...]:
        return tuple(h for h in self.hits if not (h.path == PATH and h.start in lines))


@pytest.fixture
def head(tmp_path: Path) -> Head:
    case = materialize_case(CASE, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    ctx = case_context(case, artifact_dir=artifacts)
    replay = ReplayRunner(CASE)
    findings = stages.scan(ctx, config=ScanConfig(runner=replay, semgrep_rule_dirs=())).findings
    assert replay.mismatches == []
    assert ctx.head_dir is not None
    return Head(ctx, findings, (ctx.head_dir / PATH).read_text(encoding="utf-8"))


def _diff(before: str, after: str, path: str = PATH) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _applied(head: Head, after: str) -> PatchedTree:
    outcome, tree = apply_patch(head.ctx, _diff(head.text, after), head.target)
    assert outcome == PASSED
    assert tree is not None
    return tree


def _rescan(
    head: Head,
    after: str,
    runner: Scripted,
    *,
    enforce_pins: bool = True,
    ctx: ReviewContext | None = None,
    target: Finding | None = None,
) -> Outcome:
    tree = _applied(head, after)
    config = ScanConfig(runner=runner, semgrep_rule_dirs=(), enforce_pins=enforce_pins)
    try:
        return rescan(ctx or head.ctx, head.findings, tree, target or head.target, config=config)
    finally:
        tree.close()


def _fixed(head: Head) -> str:
    assert head.text.splitlines(keepends=True)[SHELL_LINE - 1] == SHELL_TEXT
    return head.text.replace(SHELL_TEXT, ARGV_TEXT)


def test_the_recorded_head_holds_the_target_and_findings_in_other_files(head: Head) -> None:
    assert head.target.lines is not None
    assert head.target.lines.start == SHELL_LINE
    assert head.text.splitlines(keepends=True)[LAST_LINE - 1] == LAST_TEXT
    assert {hit.path for hit in head.hits} == {PATH, OTHER_PATH, "tests/shared.py"}


def test_a_patch_that_changes_nothing_the_rules_read_passes(head: Head) -> None:
    after = head.text.replace(LAST_TEXT, "    return shared.load(bytes(data))\n")
    runner = Scripted(hits=head.hits)
    assert _rescan(head, after, runner) == PASSED
    assert {call.argv[0] for call in runner.calls} == {"gitleaks", "semgrep", "bandit"}


def test_a_fingerprint_that_is_there_less_often_than_at_the_head_passes(head: Head) -> None:
    assert _rescan(head, _fixed(head), Scripted(hits=head.without(SHELL_LINE))) == PASSED
    assert _rescan(head, _fixed(head), Scripted()) == PASSED


def test_a_rule_on_a_line_it_did_not_report_at_the_head_is_a_new_finding(head: Head) -> None:
    extra = Hit("semgrep", "crossguard.python.eval-exec", PATH, LAST_LINE, LAST_LINE, "CWE-95")
    runner = Scripted(hits=(*head.without(SHELL_LINE), extra))
    assert _rescan(head, _fixed(head), runner) == _refused("new-finding")


def test_a_new_finding_in_another_file_of_the_tree_refuses_the_patch(head: Head) -> None:
    extra = Hit("bandit", "B307", OTHER_PATH, 2, 2, "CWE-78")
    runner = Scripted(hits=(*head.without(SHELL_LINE), extra))
    assert _rescan(head, _fixed(head), runner) == _refused("new-finding")


def _listed(rule: str, line: int = SHELL_LINE, **update: object) -> Hit:
    """What Bandit says of a call of ``subprocess`` without a shell."""
    hit = Hit("bandit", rule, PATH, line, line, "CWE-78", "LOW")
    return dataclasses.replace(hit, **update)  # type: ignore[arg-type]


SAFE_FORM = _refused("reported-in-safe-form")


@pytest.mark.parametrize("rules", [("B603",), ("B607",), ("B603", "B607")])
def test_the_repaired_call_under_the_rule_for_its_safe_form_is_no_pass_and_no_refusal(
    head: Head, rules: tuple[str, ...]
) -> None:
    hits = (*head.without(SHELL_LINE), *(_listed(rule) for rule in rules))
    outcome = _rescan(head, _fixed(head), Scripted(hits))
    assert outcome == SAFE_FORM
    assert outcome.suggestion_only and not outcome.passed


@pytest.mark.parametrize(
    "more",
    [
        (_listed("B603"), _listed("B603")),
        (_listed("B603", rating="MEDIUM"),),
        (_listed("B603", rating="HIGH"),),
        (_listed("B604"),),
        (_listed("B603", tool="semgrep"),),
        (_listed("B603", line=SHELL_LINE - 1),),
        (_listed("B603", line=LAST_LINE),),
        (_listed("B603", end=SHELL_LINE + 1),),
        (_listed("B603", path=OTHER_PATH, start=1, end=1),),
        (_listed("B603"), _listed("B301", line=LAST_LINE)),
        (_listed("B603"), Hit("semgrep", "r9", OTHER_PATH, 1, 1, "CWE-78")),
    ],
)
def test_anything_else_that_is_new_refuses_as_before(head: Head, more: tuple[Hit, ...]) -> None:
    hits = (*head.without(SHELL_LINE), *more)
    assert _rescan(head, _fixed(head), Scripted(hits)) == _refused("new-finding")


def test_the_pair_holds_for_a_finding_about_a_shell_only(head: Head) -> None:
    hits = (*head.without(SHELL_LINE), _listed("B603"))
    for rule, outcome in (("B602", SAFE_FORM), ("B605", None), ("B608", None), ("B603", None)):
        target = head.target.model_copy(update={"tool": "bandit", "rule_id": rule})
        got = _rescan(head, _fixed(head), Scripted(hits), target=target)
        assert got == (outcome or _refused("new-finding")), rule


def test_a_second_occurrence_of_a_fingerprint_the_head_has_once_is_a_new_finding(
    head: Head,
) -> None:
    after = head.text.replace(LAST_TEXT, SHELL_TEXT)
    again = Hit("bandit", "B602", PATH, LAST_LINE, LAST_LINE, "CWE-78")
    assert _rescan(head, after, Scripted(hits=(*head.hits, again))) == _refused("new-finding")


def test_a_reported_call_that_only_moved_is_a_new_finding(head: Head) -> None:
    """The sink's line is replaced by a call in a confirmed form and the
    reported call is written again further down with the same text. Its
    fingerprint is the head's and is there once, as at the head; it does not
    stand where the head's finding went."""
    after = _fixed(head).replace(LAST_TEXT, SHELL_TEXT)
    moved = (
        Hit("bandit", "B602", PATH, LAST_LINE, LAST_LINE, "CWE-78"),
        Hit("semgrep", SHELL_RULE, PATH, LAST_LINE, LAST_LINE, "CWE-78"),
    )
    runner = Scripted(hits=(*head.without(SHELL_LINE), *moved))
    assert _rescan(head, after, runner) == _refused("new-finding")


def test_an_unchanged_finding_below_inserted_lines_is_not_new(head: Head) -> None:
    after = head.text.replace(SHELL_TEXT, "    cmd = str(cmd)\n" + SHELL_TEXT)
    shifted = tuple(
        dataclasses.replace(hit, start=hit.start + 1, end=hit.end + 1)
        if hit.path == PATH and hit.start >= SHELL_LINE
        else hit
        for hit in head.hits
    )
    assert _rescan(head, after, Scripted(hits=shifted)) == PASSED


def test_a_secret_the_patch_added_is_a_new_finding(head: Head) -> None:
    planted = secret_value("github_pat")
    after = head.text.replace(LAST_TEXT, f'    return shared.load(data, "{planted}")\n')
    leak = Hit("gitleaks", "github-pat", PATH, LAST_LINE, LAST_LINE)
    outcome = _rescan(head, after, Scripted(hits=(*head.hits, leak)))
    assert outcome == _refused("new-finding")


@pytest.mark.parametrize("tool", ["gitleaks", "semgrep", "bandit"])
@pytest.mark.parametrize("how", ["not-found", "exit-code", "unreadable", "raises"])
def test_a_tool_that_fails_refuses_the_patch(head: Head, tool: str, how: str) -> None:
    runner = Scripted(hits=head.without(SHELL_LINE), broken={tool: how})
    assert _rescan(head, _fixed(head), runner) == _refused("tool-error")


@pytest.mark.parametrize("tool", ["gitleaks", "semgrep", "bandit"])
def test_a_tool_that_times_out_refuses_the_patch(head: Head, tool: str) -> None:
    runner = Scripted(broken={tool: "timeout"})
    assert _rescan(head, _fixed(head), runner) == _refused("tool-timeout")
    both = Scripted(broken={tool: "timeout", "bandit" if tool != "bandit" else "semgrep": "raises"})
    assert _rescan(head, _fixed(head), both) == _refused("tool-timeout")


@pytest.mark.parametrize("tool", ["gitleaks", "semgrep", "bandit"])
def test_another_version_than_the_pin_refuses_only_when_pins_are_enforced(
    head: Head, tool: str
) -> None:
    runner = Scripted(versions={tool: "0.0.1"})
    assert _rescan(head, _fixed(head), runner) == _refused("version-mismatch")
    assert _rescan(head, _fixed(head), Scripted(versions={tool: "0.0.1"}), enforce_pins=False) == (
        PASSED
    )
    prefixed = Scripted(versions={tool: "v" + TOOL_PINS[tool]})
    assert _rescan(head, _fixed(head), prefixed) == PASSED


@pytest.mark.parametrize("tool", ["semgrep", "bandit"])
def test_a_patched_file_without_positive_evidence_is_not_analysed(head: Head, tool: str) -> None:
    assert _rescan(head, _fixed(head), Scripted(unseen=(tool,))) == _refused("not-analysed")


def test_a_patched_file_semgrep_lists_as_skipped_is_not_analysed(head: Head) -> None:
    assert _rescan(head, _fixed(head), Scripted(skipped=True)) == _refused("not-analysed")


def test_missing_evidence_for_another_file_does_not_refuse(head: Head) -> None:
    runner = Scripted(unseen=("semgrep",), unseen_path=f"tree/{OTHER_PATH}")
    assert _rescan(head, _fixed(head), runner) == PASSED


def test_a_file_that_was_no_target_of_the_head_scan_cannot_be_compared(head: Head) -> None:
    others = tuple(c for c in head.ctx.changed_files if c.path != PATH)
    narrowed = dataclasses.replace(head.ctx, changed_files=others)
    runner = Scripted()
    outcome = _rescan(head, _fixed(head), runner, ctx=narrowed)
    assert outcome == _refused("file-not-scanned-at-head")
    assert runner.calls == []


def test_osv_is_never_called_and_no_proxy_variable_reaches_a_tool(head: Head) -> None:
    runner = Scripted()
    tree = _applied(head, _fixed(head))
    config = ScanConfig(
        runner=runner,
        semgrep_rule_dirs=(),
        osv_proxy={"HTTPS_PROXY": "http://proxy.invalid:3128", "NO_PROXY": "localhost"},
    )
    try:
        assert rescan(head.ctx, head.findings, tree, head.target, config=config) == PASSED
    finally:
        tree.close()
    assert "osv-scanner" not in {call.argv[0] for call in runner.calls}
    for call in runner.calls:
        assert not {name for name in call.env if "PROXY" in name.upper()}


def test_nothing_is_left_in_the_runs_artifact_directory_or_the_workspace(head: Head) -> None:
    assert head.ctx.artifact_dir is not None
    before = sorted(p.name for p in head.ctx.artifact_dir.iterdir())
    tree = _applied(head, _fixed(head))
    config = ScanConfig(runner=Scripted(hits=head.without(SHELL_LINE)), semgrep_rule_dirs=())
    try:
        assert rescan(head.ctx, head.findings, tree, head.target, config=config) == PASSED
        stored = [p for p in tree.dirs.out.rglob("*") if p.is_file()]
        assert stored
        assert all(tree.dirs.root in p.parents for p in stored)
    finally:
        tree.close()
    assert sorted(p.name for p in head.ctx.artifact_dir.iterdir()) == before
    assert not tree.dirs.root.exists()


def test_the_tools_are_configured_from_the_default_branch_not_from_the_head(
    head: Head, tmp_path: Path
) -> None:
    assert head.ctx.head_dir is not None
    default = tmp_path / "default"
    rule = "rules: []\n"
    for root, name in ((head.ctx.head_dir, "head-rule.yml"), (default, "trusted.yml")):
        (root / ".semgrep").mkdir(parents=True)
        (root / ".semgrep" / name).write_text(rule, encoding="utf-8")
    (head.ctx.head_dir / ".gitleaks.toml").write_text("# head\n", encoding="utf-8")
    (default / ".gitleaks.toml").write_text("# default\n", encoding="utf-8")
    changed = (
        *head.ctx.changed_files,
        ChangedFile(path=".semgrep/head-rule.yml", status="added"),
        ChangedFile(path=".gitleaks.toml", status="added"),
    )
    ctx = dataclasses.replace(head.ctx, changed_files=changed, default_branch_dir=default)
    seen: list[bytes] = []

    class Reading(Scripted):
        def __call__(self, call: ToolCall) -> RunResult:
            if call.argv[0] == "gitleaks" and "--config" in call.argv:
                config_path = Path(call.argv[call.argv.index("--config") + 1])
                seen.append(config_path.read_bytes())
                assert (call.cwd / "tree" / ".gitleaks.toml").read_bytes() == b"# head\n"
                assert (call.cwd / "tree" / ".semgrep" / "head-rule.yml").is_file()
            return super().__call__(call)

    runner = Reading()
    outcome, tree = apply_patch(ctx, _diff(head.text, _fixed(head)), head.target)
    assert outcome == PASSED
    assert tree is not None
    try:
        config = ScanConfig(runner=runner, semgrep_rule_dirs=())
        assert rescan(ctx, head.findings, tree, head.target, config=config) == PASSED
    finally:
        tree.close()
    assert seen == [b"# default\n"]
    semgrep = [
        (call, files)
        for call, files in zip(runner.calls, runner.trusted, strict=True)
        if call.argv[0] == "semgrep"
    ]
    assert semgrep
    for call, files in semgrep:
        assert any(name.endswith("trusted.yml") for name in files)
        assert not any("head-rule" in name for name in files)
        configs = [call.argv[i + 1] for i, arg in enumerate(call.argv) if arg == "--config"]
        assert configs
        assert all("/trusted/" in config for config in configs)
        assert not any("head-rule" in arg for arg in call.argv)


def test_rescan_returns_an_outcome_when_everything_around_it_is_broken(
    head: Head, tmp_path: Path
) -> None:
    tree = _applied(head, _fixed(head))
    config = ScanConfig(runner=Scripted(broken={"semgrep": "raises"}), semgrep_rule_dirs=())
    try:
        no_file = head.target.model_copy(update={"file": None})
        assert rescan(head.ctx, head.findings, tree, no_file, config=config) == _refused(
            "file-not-scanned-at-head"
        )
        gone = dataclasses.replace(head.ctx, head_dir=tmp_path / "absent")
        assert not rescan(gone, head.findings, tree, head.target, config=config).passed
        assert rescan(head.ctx, head.findings, tree, head.target, config=config) == _refused(
            "tool-error"
        )
    finally:
        tree.close()
    closed = rescan(
        head.ctx, head.findings, tree, head.target, config=ScanConfig(runner=Scripted())
    )
    assert not closed.passed


def test_no_text_of_a_tool_or_of_the_patched_file_is_in_an_outcome_or_a_log(
    head: Head, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    after = _fixed(head).replace(LAST_TEXT, f"    return shared.load(data)  # {FILE_MARKER}\n")
    extra = Hit("semgrep", "crossguard.python.eval-exec", PATH, LAST_LINE, LAST_LINE, "CWE-95")
    runners = [
        Scripted(hits=head.without(SHELL_LINE)),
        Scripted(hits=(*head.without(SHELL_LINE), extra)),
        Scripted(broken={"bandit": "unreadable"}),
        Scripted(broken={"gitleaks": "exit-code"}),
        Scripted(broken={"semgrep": "raises"}),
    ]
    outcomes = [_rescan(head, after, runner) for runner in runners]
    assert [outcome.detail for outcome in outcomes] == [
        "",
        "new-finding",
        "tool-error",
        "tool-error",
        "tool-error",
    ]
    seen = repr(outcomes) + caplog.text
    assert TOOL_MARKER not in seen
    assert FILE_MARKER not in seen

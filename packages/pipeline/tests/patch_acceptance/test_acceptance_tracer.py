"""One SQL finding and its parameterised patch through every acceptance check.

The scanners are a scripted runner behind ``ScanConfig.runner``: no scanner
runs. ``git`` itself runs, in a workspace of ``apply_patch``.
"""

from __future__ import annotations

import ast
import dataclasses
import difflib
import hashlib
import json
import logging
import re
from pathlib import Path

import pytest

from crossguard_contracts import Check, Finding, FindingClass, Manifest, Novelty, ReasonCode
from crossguard_pipeline import (
    TOOL_PINS,
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    RunResult,
    ScanConfig,
    ToolCall,
    stages,
)
from crossguard_pipeline.patch_acceptance import (
    Outcome,
    PatchCheck,
    PatchDetail,
    PatchedTree,
    apply_patch,
    check_added_lines,
    check_available,
    check_place,
    check_shape,
    map_lines,
    recheck_scanner_finding,
    rescan,
)

PATH = "app/users.py"
RULE = "crossguard.python.sql-string-build"
HEAD_MARKER = "MARKER_HEAD_7731"
DIFF_MARKER = "MARKER_DIFF_9942"
BUILT = """    cur.execute("select * from users where name = '" + name + "'")\n"""
HEAD = (
    f"# {HEAD_MARKER}\n"
    "def find_user(cur, name):\n"
    f"{BUILT}"
    "    return cur.fetchall()\n"
    "\n"
    "\n"
    "def count_users(cur):\n"
    '    cur.execute("select count(*) from users")\n'
    "    return cur.fetchone()\n"
)
SINK_LINE = 3
PARAMETERISED = '    cur.execute("select * from users where name = %s", (name,))\n'
FIXED = HEAD.replace(BUILT, PARAMETERISED)
OTHER = {"app/__init__.py": "", "app/other.py": "VALUE = 1\n"}


class Scripted:
    """Well-formed output of the pinned version of each tool. Semgrep reports
    the SQL rule on every ``execute`` call of a target whose first argument is
    not one plain string literal; Gitleaks and Bandit report nothing."""

    def __init__(self) -> None:
        self.tools: list[str] = []

    def __call__(self, call: ToolCall) -> RunResult:
        tool = call.argv[0]
        self.tools.append(tool)
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
        targets = [arg for arg in call.argv if arg.startswith("tree/")]
        sarif: dict[str, object] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": tool, "version": TOOL_PINS[tool], "rules": [{"id": "r"}]}
                    },
                    "results": [],
                    "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                    "invocations": [{"executionSuccessful": True}],
                }
            ],
        }
        call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
        if tool == "semgrep":
            results = [hit for target in targets for hit in _sql_hits(call.cwd, target)]
            report: dict[str, object] = {
                "version": TOOL_PINS[tool],
                "results": results,
                "errors": [],
                "paths": {"scanned": targets},
            }
            call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=0)


def _sql_hits(cwd: Path, target: str) -> list[dict[str, object]]:
    try:
        module = ast.parse((cwd / target).read_bytes())
    except SyntaxError:
        return []
    hits: list[dict[str, object]] = []
    for node in ast.walk(module):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "execute" or not node.args:
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            continue
        hits.append(
            {
                "check_id": RULE,
                "path": target,
                "start": {"line": node.lineno, "col": 1},
                "end": {"line": node.end_lineno or node.lineno},
                "extra": {"metadata": {"cwe": ["CWE-89: SQL injection"]}, "severity": "WARNING"},
            }
        )
    return hits


def _config(runner: Scripted | None = None) -> ScanConfig:
    return ScanConfig(runner=runner or Scripted(), semgrep_rule_dirs=())


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(tmp_path: Path, head: str = HEAD) -> ReviewContext:
    zeros = "0" * 40
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/tracer",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=Manifest(),
        head_dir=_write(tmp_path / "head", OTHER | {PATH: head}),
        merge_base_dir=_write(tmp_path / "base", OTHER),
        default_branch_dir=_write(tmp_path / "default", OTHER),
        changed_files=(ChangedFile(path=PATH, status="added"),),
        artifact_dir=artifacts,
    )


def _scan(ctx: ReviewContext) -> tuple[Finding, ...]:
    return stages.scan(ctx, config=_config()).findings


def _target(findings: tuple[Finding, ...]) -> Finding:
    (finding,) = [
        f for f in findings if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
    ]
    return finding


def _diff(after: str, before: str = HEAD, path: str = PATH) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _digests(root: Path) -> dict[str, tuple[str, int]]:
    return {
        path.relative_to(root).as_posix(): (
            hashlib.sha256(path.read_bytes()).hexdigest(),
            path.stat().st_mode,
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _applied(ctx: ReviewContext, diff: str, finding: Finding) -> PatchedTree:
    outcome, tree = apply_patch(ctx, diff, finding)
    assert outcome == Outcome(True)
    assert tree is not None
    return tree


def test_the_scripted_scan_gives_one_new_sql_finding_on_the_sink_line(tmp_path: Path) -> None:
    finding = _target(_scan(_ctx(tmp_path)))
    assert (finding.tool, finding.rule_id, finding.cwe) == ("semgrep", RULE, "CWE-89")
    assert finding.file == PATH
    assert finding.lines is not None
    assert (finding.lines.start, finding.lines.end) == (SINK_LINE, SINK_LINE)


def test_check_shape_passes_for_the_parameterised_patch(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    outcome = check_shape(_diff(FIXED), finding, manifest=ctx.manifest, head_dir=ctx.head_dir)
    assert outcome == Outcome(True)


def test_apply_patch_writes_a_private_tree_and_leaves_the_head_checkout_alone(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    assert ctx.head_dir is not None
    before = _digests(ctx.head_dir)
    tree = _applied(ctx, _diff(FIXED), finding)
    try:
        assert (tree.root / PATH).read_text(encoding="utf-8") == FIXED
        assert _digests(ctx.head_dir) == before
        assert ctx.head_dir.resolve() not in tree.root.resolve().parents
        assert tree.files == {PATH, "app/__init__.py", "app/other.py"}
        workspace = tree.dirs.root
        assert workspace.is_dir()
    finally:
        tree.close()
    assert not workspace.exists()


def test_check_place_passes_and_the_findings_line_maps_to_the_new_call(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    tree = _applied(ctx, _diff(FIXED), finding)
    try:
        assert check_place(ctx, tree, finding) == Outcome(True)
        patched = (tree.root / PATH).read_bytes()
    finally:
        tree.close()
    mapped = map_lines(HEAD.encode(), patched, (SINK_LINE, SINK_LINE))
    assert mapped == (SINK_LINE, SINK_LINE)
    assert patched.splitlines()[SINK_LINE - 1] == PARAMETERISED.rstrip("\n").encode()


def test_check_added_lines_passes_for_the_parameterised_patch() -> None:
    assert check_added_lines(PATH, HEAD.encode(), FIXED.encode()) == Outcome(True)


def test_rescan_passes_and_runs_three_scanners_but_never_osv(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    finding = _target(findings)
    assert [f.fingerprint for f in findings].count(finding.fingerprint) == 1
    runner = Scripted()
    tree = _applied(ctx, _diff(FIXED), finding)
    try:
        outcome = rescan(ctx, findings, tree, finding, config=_config(runner))
    finally:
        tree.close()
    assert outcome == Outcome(True)
    assert set(runner.tools) == {"gitleaks", "semgrep", "bandit"}
    assert "osv-scanner" not in runner.tools


def test_the_recheck_passes_with_the_confirming_reason_code_as_detail(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    tree = _applied(ctx, _diff(FIXED), finding)
    try:
        outcome = recheck_scanner_finding(ctx, finding, tree)
    finally:
        tree.close()
    assert outcome == Outcome(True, ReasonCode.PARAMETERIZED_QUERY.value)
    assert not outcome.suggestion_only


def test_a_check_is_available_only_for_a_rule_of_the_sink_table(tmp_path: Path) -> None:
    finding = _target(_scan(_ctx(tmp_path)))
    unknown = finding.model_copy(update={"rule_id": "repository.own-rule"})
    assert check_available(finding)
    assert not check_available(unknown)


def test_a_rule_outside_the_table_is_no_refusal_but_no_check(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    unknown = finding.model_copy(update={"rule_id": "repository.own-rule"})
    tree = _applied(ctx, _diff(FIXED), finding)
    try:
        outcome = recheck_scanner_finding(ctx, unknown, tree)
    finally:
        tree.close()
    assert outcome == Outcome(False, "no-check-available")
    assert outcome.suggestion_only


def test_a_diff_that_names_another_file_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    diff = _diff("VALUE = 2\n", before="VALUE = 1\n", path="app/other.py")
    outcome = check_shape(diff, finding, manifest=ctx.manifest, head_dir=ctx.head_dir)
    assert outcome == Outcome(False, "other-file")
    assert not outcome.suggestion_only


def test_a_diff_whose_context_does_not_match_the_head_file_does_not_apply(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    elsewhere = HEAD.replace("find_user", "find_account")
    diff = _diff(elsewhere.replace(BUILT, PARAMETERISED), before=elsewhere)
    assert ctx.head_dir is not None
    before = _digests(ctx.head_dir)
    outcome, tree = apply_patch(ctx, diff, finding)
    assert outcome == Outcome(False, "does-not-apply")
    assert tree is None
    assert _digests(ctx.head_dir) == before


def test_a_patch_that_adds_an_import_is_refused() -> None:
    patched = "import os\n" + FIXED
    assert check_added_lines(PATH, HEAD.encode(), patched.encode()) == Outcome(False, "adds-import")


def test_a_patch_that_brings_the_rule_on_a_second_line_is_a_new_finding(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    finding = _target(findings)
    second = """    cur.execute("delete from log where name = '" + name + "'")\n"""
    tree = _applied(ctx, _diff(HEAD.replace(BUILT, PARAMETERISED + second)), finding)
    try:
        outcome = rescan(ctx, findings, tree, finding, config=_config())
    finally:
        tree.close()
    assert outcome == Outcome(False, "new-finding")


def test_a_patch_that_removes_the_call_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    tree = _applied(ctx, _diff(HEAD.replace(BUILT, "    del name\n")), finding)
    try:
        outcome = recheck_scanner_finding(ctx, finding, tree)
    finally:
        tree.close()
    assert outcome == Outcome(False, "sink-gone")
    assert not outcome.suggestion_only


def test_a_patch_that_still_builds_the_query_cannot_be_confirmed(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding = _target(_scan(ctx))
    still = """    cur.execute("select * from users where name = '%s'" % name)\n"""
    tree = _applied(ctx, _diff(HEAD.replace(BUILT, still)), finding)
    try:
        outcome = recheck_scanner_finding(ctx, finding, tree)
    finally:
        tree.close()
    assert outcome == Outcome(False, "cannot-confirm")
    assert not outcome.suggestion_only


def test_an_outcome_is_a_check_line_with_a_closed_detail() -> None:
    line = Outcome(False, PatchDetail.OTHER_FILE).check(PatchCheck.SHAPE)
    assert line == Check(name="patch.shape", passed=False, detail="other-file")
    assert Outcome(True).check(PatchCheck.PLACE) == Check(name="patch.place", passed=True)
    assert [Check(name=name.value, passed=True).name for name in PatchCheck] == [
        "patch.target",
        "patch.shape",
        "patch.applies",
        "patch.place",
        "patch.added-lines",
        "patch.manifest",
        "patch.rescan",
        "patch.original-finding",
        "patch.protection",
        "patch.sandbox",
    ]


DETAILS = """
paths-not-readable not-plain-diff other-file no-location protected-path
not-production-surface secret-path dependency-file startup-file too-large too-many-lines
no-head-checkout file-not-copied git-not-available apply-timeout does-not-apply
changed-other-file nothing-changed not-comparable outside-window
not-python head-not-parsed patched-not-parsed adds-import adds-dynamic-access
adds-code-execution adds-io-call adds-exit-or-test-hook adds-decorator
adds-scope-statement adds-definition
adds-suppression changes-trust-anchor
file-not-scanned-at-head tool-error tool-timeout version-mismatch not-analysed new-finding
reported-in-safe-form
no-check-available excluded-form sink-not-found-at-head sink-gone callee-changed
cannot-confirm route-gone route-still-violates new-route-violation route-check-error
adds-risky-call
changes-a-guard changes-the-query adds-unlisted-call changes-other-code changes-a-comment
too-much-to-compare
not-one-target unknown-finding not-new not-patchable secret-file
left-out-by-cap not-applied tests-not-passed proof-did-not-fail-before
proof-did-not-pass-after sandbox-error
check-error
"""


def test_the_details_are_one_closed_list() -> None:
    values = [detail.value for detail in PatchDetail]
    assert values == DETAILS.split()
    assert all(re.fullmatch(r"[a-z]+(-[a-z]+)*", value) for value in values)


def test_ten_details_mean_that_no_check_could_confirm() -> None:
    unconfirmed = [d.value for d in PatchDetail if Outcome(False, d.value).suggestion_only]
    assert unconfirmed == [
        "reported-in-safe-form",
        *("no-check-available", "excluded-form", "route-gone"),
        *("changes-a-guard", "changes-the-query", "adds-unlisted-call", "changes-other-code"),
        *("changes-a-comment", "too-much-to-compare"),
    ]
    assert not Outcome(True, ReasonCode.PARAMETERIZED_QUERY.value).suggestion_only
    assert not Outcome(True, "no-check-available").suggestion_only


def test_no_text_of_the_diff_or_the_file_is_in_a_detail_or_a_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    finding = _target(findings)
    marked = PARAMETERISED.rstrip("\n") + f"  # {DIFF_MARKER}\n"
    good = _diff(HEAD.replace(BUILT, marked))
    bad = _diff(HEAD.replace(BUILT, f"    import os  # {DIFF_MARKER}\n"))
    outcomes: list[Outcome] = []
    for diff in (good, bad, good.replace("find_user", "find_account")):
        outcomes.append(check_shape(diff, finding, manifest=ctx.manifest, head_dir=ctx.head_dir))
        applied, tree = apply_patch(ctx, diff, finding)
        outcomes.append(applied)
        if tree is None:
            continue
        try:
            patched = (tree.root / PATH).read_bytes()
            outcomes.append(check_place(ctx, tree, finding))
            outcomes.append(check_added_lines(PATH, HEAD.encode(), patched))
            outcomes.append(rescan(ctx, findings, tree, finding, config=_config()))
            outcomes.append(recheck_scanner_finding(ctx, finding, tree))
        finally:
            tree.close()
    seen = " ".join(str(dataclasses.astuple(outcome)) for outcome in outcomes) + caplog.text
    assert HEAD_MARKER not in seen
    assert DIFF_MARKER not in seen
    known = {detail.value for detail in PatchDetail} | {code.value for code in ReasonCode} | {""}
    assert {outcome.detail for outcome in outcomes} <= known
    assert {outcome.passed for outcome in outcomes} == {True, False}

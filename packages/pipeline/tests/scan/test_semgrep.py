"""Semgrep over explicit Python targets, replayed from recordings of the pinned binary."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from crossguard_contracts import FindingClass
from crossguard_pipeline.scanning import (
    FileEvidence,
    ReplayRunner,
    RunResult,
    RunStatus,
    ScanConfig,
    Scanner,
    ScannerRun,
    ToolCall,
    case_context,
    make_run_dirs,
    materialize_case,
    remove_run_dirs,
)
from crossguard_pipeline.scanning.semgrep import (
    ERROR,
    NOT_SCANNED,
    SKIPPED,
    parse_semgrep,
    prepare_semgrep_rules,
)
from crossguard_pipeline.stages import scan_one
from crossguard_pipeline.types import ChangedFile, ReviewContext

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
FINDINGS = RECORDINGS / "python_findings"
HANDED_ON = RECORDINGS / "python_handed_on"
COVERAGE = RECORDINGS / "python_coverage"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())


def _ctx(case_dir: Path, tmp_path: Path) -> ReviewContext:
    case = materialize_case(case_dir, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return case_context(case, artifact_dir=artifacts)


def _semgrep(ctx: ReviewContext, case_dir: Path) -> tuple[ScannerRun, ReplayRunner]:
    replay = ReplayRunner(case_dir)
    config = dataclasses.replace(NO_EXTRA_RULES, runner=replay)
    return scan_one(ctx, Scanner.SEMGREP, config=config), replay


class _Capture:
    """Records each call and a listing of the trusted directory at call time."""

    def __init__(self) -> None:
        self.calls: list[ToolCall] = []
        self.trusted: list[str] = []

    def __call__(self, call: ToolCall) -> RunResult:
        self.calls.append(call)
        trusted = call.cwd.parent / "trusted"
        self.trusted = sorted(
            p.relative_to(trusted).as_posix() for p in trusted.rglob("*") if p.is_file()
        )
        return RunResult(exit_code=None, not_found=True)


def test_argv_names_trusted_rules_and_explicit_targets_only(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    (ctx.head_dir or tmp_path).joinpath(".semgrep.yml").write_text("rules: []\n")
    capture = _Capture()
    config = dataclasses.replace(NO_EXTRA_RULES, runner=capture)
    run = scan_one(ctx, Scanner.SEMGREP, config=config)
    assert run.head is not None and run.head.status is RunStatus.TOOL_ERROR
    head_call = next(c for c in capture.calls if "--json-output" in c.argv)
    argv = list(head_call.argv)
    root = str(head_call.cwd.parent)
    assert argv[:4] == ["semgrep", "scan", "--config", f"{root}/trusted/semgrep/crossguard"]
    assert argv[4:17] == [
        "--no-rewrite-rule-ids",
        "--metrics",
        "off",
        "--disable-version-check",
        "--oss-only",
        "--disable-nosem",
        "--scan-unknown-extensions",
        "--max-target-bytes",
        "4096",
        "--verbose",
        "--json-output",
        f"{root}/out/head-semgrep-0.json",
        "--sarif-output",
    ]
    assert argv[17] == f"{root}/out/head-semgrep-0.sarif.json"
    assert argv[18:] == ["tree/app/handlers.py", "tree/tests/helper.py", "tree/tests/shared.py"]
    assert "--quiet" not in argv and "--error" not in argv
    assert not any(str(ctx.head_dir) in arg for arg in argv)
    assert head_call.cwd == Path(root) / "ws"
    env = dict(head_call.env)
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    assert env["HOME"].startswith(root)
    assert env["SEMGREP_SETTINGS_FILE"].startswith(root)
    assert env["SEMGREP_LOG_FILE"].startswith(root)
    assert set(env) == {
        "PATH",
        "HOME",
        "TMPDIR",
        "SEMGREP_SEND_METRICS",
        "SEMGREP_ENABLE_VERSION_CHECK",
        "SEMGREP_SETTINGS_FILE",
        "SEMGREP_LOG_FILE",
    }
    assert capture.trusted == ["semgrep/crossguard/crossguard-python.yaml"]


def test_rules_come_from_package_data_and_default_branch_only(tmp_path: Path) -> None:
    default = tmp_path / "default"
    (default / ".semgrep" / "sub").mkdir(parents=True)
    (default / ".semgrep" / "rules.yml").write_text("rules: []\n")
    (default / ".semgrep" / "sub" / "more.yaml").write_text("rules: []\n")
    (default / ".semgrep" / "notes.txt").write_text("not a rule file\n")
    (default / ".semgrep.yml").write_text("rules: []\n")
    (default / ".semgrepignore").write_text("*.py\n")
    (default / ".semgrep" / "linked.yml").symlink_to(default / ".semgrep.yml")
    extra = tmp_path / "image-rules"
    extra.mkdir()
    dirs = make_run_dirs("crossguard-test-")
    try:
        rule_dirs = prepare_semgrep_rules(dirs, default, (extra,))
        trusted = dirs.trusted / "semgrep"
        assert rule_dirs == (
            trusted / "crossguard",
            trusted / "default-branch",
            trusted / "default-branch-file",
            extra,
        )
        copied = sorted(
            p.relative_to(trusted).as_posix() for p in trusted.rglob("*") if p.is_file()
        )
        assert copied == [
            "crossguard/crossguard-python.yaml",
            "default-branch-file/.semgrep.yml",
            "default-branch/rules.yml",
            "default-branch/sub/more.yaml",
        ]
        assert prepare_semgrep_rules(dirs, None, ()) == (trusted / "crossguard",)
        empty = tmp_path / "empty-default"
        (empty / ".semgrep").mkdir(parents=True)
        assert prepare_semgrep_rules(dirs, empty, ()) == (trusted / "crossguard",)
    finally:
        remove_run_dirs(dirs)


def test_recorded_findings_ignore_nosemgrep_and_keep_cwe_order(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    run, replay = _semgrep(ctx, FINDINGS)
    assert replay.mismatches == []
    assert run.head is not None and run.head.status is RunStatus.OK
    assert run.head.version == "1.190.0"
    found = sorted(
        (r.file, r.lines, r.rule_id.removeprefix("crossguard.python.")) for r in run.head.results
    )
    assert found == [
        ("app/handlers.py", (12, 12), "pickle-deserialisation"),
        ("app/handlers.py", (16, 16), "subprocess-shell"),
        ("app/handlers.py", (20, 20), "eval-exec"),
        ("app/handlers.py", (24, 24), "yaml-load"),
        ("tests/helper.py", (5, 5), "pickle-deserialisation"),
        ("tests/shared.py", (5, 5), "pickle-deserialisation"),
    ]
    by_rule = {r.rule_id.removeprefix("crossguard.python."): r for r in run.head.results}
    assert by_rule["eval-exec"].cwes == ("CWE-95", "CWE-94")
    assert by_rule["yaml-load"].cwes == ("CWE-502",)
    assert by_rule["subprocess-shell"].cwes == ("CWE-78",)
    for raw in run.head.results:
        assert raw.finding_class is FindingClass.SAST
        assert raw.tool_rating == "warning"
        assert raw.sarif_ref is not None and "#/runs/0/results/" in raw.sarif_ref
        assert raw.sarif_ref.split("#", 1)[0] in run.head.sarif_refs
    assert len(run.head.artifact_refs) == 1
    assert {e.path: e.analysed for e in run.head.evidence} == {
        "app/handlers.py": True,
        "tests/helper.py": True,
        "tests/shared.py": True,
    }
    assert run.base is not None and run.base.status is RunStatus.OK
    assert [r.lines for r in run.base.results] == [(5, 5)]


def test_a_loader_or_a_runner_that_is_handed_on_is_reported_once(tmp_path: Path) -> None:
    """Not reported: what is inside a call that is reported itself (line 18), a constant that is
    looked up, the annotation, the ``isinstance`` and ``pickle.dumps``."""
    run, replay = _semgrep(_ctx(HANDED_ON, tmp_path), HANDED_ON)
    assert replay.mismatches == []
    assert run.head is not None and run.head.status is RunStatus.OK
    found = sorted(
        (r.lines, r.rule_id.removeprefix("crossguard.python."), r.cwes) for r in run.head.results
    )
    assert found == [
        ((10, 10), "loader-as-value", ("CWE-502",)),
        ((14, 14), "runner-as-value", ("CWE-78",)),
        ((22, 22), "runner-as-value", ("CWE-78",)),
        ((26, 26), "loader-as-value", ("CWE-502",)),
        ((30, 30), "async-shell", ("CWE-78",)),
        ((33, 33), "loader-as-value", ("CWE-502",)),
        ((37, 37), "runner-as-value", ("CWE-78",)),
        ((42, 42), "runner-as-value", ("CWE-78",)),
    ]


def test_sarif_refs_point_at_the_matching_result(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    run, _ = _semgrep(ctx, FINDINGS)
    assert run.head is not None and ctx.artifact_dir is not None
    for raw in run.head.results:
        assert raw.sarif_ref is not None
        ref, pointer = raw.sarif_ref.split("#", 1)
        sarif = json.loads(
            (ctx.artifact_dir / f"{ref.removeprefix('sha256:')}.sarif.json").read_text()
        )
        index = int(pointer.rsplit("/", 1)[-1])
        result = sarif["runs"][0]["results"][index]
        region = result["locations"][0]["physicalLocation"]["region"]
        assert raw.lines is not None
        assert result["ruleId"] == raw.rule_id
        assert region["startLine"] == raw.lines[0]


def test_recorded_coverage_case_evidence(tmp_path: Path) -> None:
    ctx = _ctx(COVERAGE, tmp_path)
    run, replay = _semgrep(ctx, COVERAGE)
    assert replay.mismatches == []
    assert run.head is not None and run.head.status is RunStatus.OK
    evidence = {e.path: e for e in run.head.evidence}
    lazy = evidence["syntax/lazy.py"]
    assert not lazy.analysed and lazy.reason in (SKIPPED, ERROR)
    assert lazy.detail in ("", "analysis_failed_parser_or_internal_error")
    for path in ("scripts/tool.pyw", "scripts/runner", ".tox/a.py", ".eggs/b.py"):
        assert evidence[path].analysed, path
    assert {r.file for r in run.head.results} >= {"scripts/tool.pyw", "scripts/runner"}


def _report(**fields: object) -> str:
    report: dict[str, object] = {
        "version": "1.190.0",
        "results": [],
        "errors": [],
        "paths": {"scanned": ["tree/big.py", "tree/ok.py"], "skipped": []},
    }
    report.update(fields)
    return json.dumps(report)


EMPTY_SARIF = json.dumps({"runs": [{"tool": {"driver": {"rules": []}}, "results": []}]})


def test_per_file_errors_and_list_shaped_types_are_evidence() -> None:
    timeout = {"type": "Timeout", "level": "warn", "path": "tree/big.py", "rule_id": "r"}
    parsed = parse_semgrep(
        _report(errors=[timeout]), EMPTY_SARIF, targets=["tree/big.py", "tree/ok.py"]
    )
    assert parsed.evidence == (
        FileEvidence("tree/big.py", False, ERROR),
        FileEvidence("tree/ok.py", True),
    )
    assert not parsed.scan_error
    partial = {
        "type": ["PartialParsing", [{"path": "tree/ok.py"}]],
        "level": "warn",
        "path": "tree/ok.py",
    }
    parsed = parse_semgrep(
        _report(errors=[partial]), EMPTY_SARIF, targets=["tree/ok.py", "tree/x.py"]
    )
    assert parsed.evidence == (
        FileEvidence("tree/ok.py", False, ERROR),
        FileEvidence("tree/x.py", False, NOT_SCANNED),
    )
    skipped = {"path": "tree/ok.py", "reason": "Weird Reason!"}
    parsed = parse_semgrep(
        _report(paths={"scanned": ["tree/ok.py"], "skipped": [skipped]}),
        EMPTY_SARIF,
        targets=["tree/ok.py"],
    )
    assert parsed.evidence == (FileEvidence("tree/ok.py", False, SKIPPED, ""),)
    fatal = {"type": "SemgrepError", "level": "error"}
    assert parse_semgrep(_report(errors=[fatal]), EMPTY_SARIF).scan_error


def test_scan_level_error_is_a_tool_error(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)

    def run(call: ToolCall) -> RunResult:
        if call.argv[0] == "semgrep":
            fatal = {"type": "SemgrepError", "level": "error"}
            call.outputs["json"].write_text(_report(errors=[fatal]))
            call.outputs["sarif"].write_text(EMPTY_SARIF)
        return RunResult(exit_code=0)

    result = scan_one(ctx, Scanner.SEMGREP, config=dataclasses.replace(NO_EXTRA_RULES, runner=run))
    assert result.head is not None
    assert (result.head.status, result.head.reason) == (RunStatus.TOOL_ERROR, "scan-error")


def test_over_cap_file_is_never_handed_to_semgrep(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    assert ctx.head_dir is not None and ctx.manifest is not None
    assert ctx.manifest.gate.limits.max_file_bytes == 4096
    big = "import pickle\n" + "x = 1\n" * 1000 + "pickle.loads(b'')\n"
    (ctx.head_dir / "app" / "big.py").write_text(big)
    ctx = dataclasses.replace(
        ctx, changed_files=(*ctx.changed_files, ChangedFile("app/big.py", "added"))
    )
    run, replay = _semgrep(ctx, FINDINGS)
    assert replay.mismatches == []
    assert run.head is not None and run.head.status is RunStatus.OK
    assert "app/big.py" not in run.head.targets
    evidence = {e.path: e for e in run.head.evidence}
    assert evidence["app/big.py"] == FileEvidence("app/big.py", False, "over-size-cap")
    assert run.cap_skipped == ("app/big.py",)
    assert not any(r.file == "app/big.py" for r in run.head.results)

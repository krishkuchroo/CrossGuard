"""OSV-Scanner over changed dependency files: applicability, argv, trusted
config, advisory groups as sca findings and fix availability."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import FindingClass, FindingKind, Novelty, ScaAdvisory, Severity
from crossguard_pipeline.scanning import (
    ReplayRunner,
    RunResult,
    ScanConfig,
    ToolCall,
    case_context,
    make_run_dirs,
    materialize_case,
    remove_run_dirs,
)
from crossguard_pipeline.scanning.findings import severity_for
from crossguard_pipeline.scanning.osv import (
    is_osv_dependency_file,
    looks_like_dependency_file,
    parse_osv,
    prepare_osv_config,
)
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ChangedFile, ReviewContext, ScanResult

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
OSV_BUMP = RECORDINGS / "osv_bump"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())


@pytest.mark.parametrize(
    "path",
    [
        "requirements.txt",
        "requirements-dev.txt",
        "dev-requirements.txt",
        ".requirements.txt",
        "poetry.lock",
        "uv.lock",
        "pylock.toml",
        "pylock.dev.toml",
        "sub/dir/requirements_test.txt",
    ],
)
def test_recognised_dependency_files(path: str) -> None:
    assert is_osv_dependency_file(path)
    assert not looks_like_dependency_file(path)


@pytest.mark.parametrize(
    "path",
    ["requirements.in", "constraints.txt", "requirements/prod.txt", "Pipfile", "pyproject.toml"],
)
def test_unrecognised_dependency_like_files(path: str) -> None:
    assert not is_osv_dependency_file(path)
    assert looks_like_dependency_file(path)


def test_ordinary_files_are_neither() -> None:
    for path in ("app/main.py", "README.md", "notes.txt"):
        assert not is_osv_dependency_file(path)
        assert not looks_like_dependency_file(path)


def _ctx(case_dir: Path, tmp_path: Path) -> ReviewContext:
    case = materialize_case(case_dir, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return case_context(case, artifact_dir=artifacts)


def _replay(tmp_path: Path) -> ScanResult:
    replay = ReplayRunner(OSV_BUMP)
    result = scan(
        _ctx(OSV_BUMP, tmp_path), config=dataclasses.replace(NO_EXTRA_RULES, runner=replay)
    )
    assert replay.mismatches == []
    return result


def test_replayed_bump_gives_one_sca_finding_per_advisory_group(tmp_path: Path) -> None:
    result = _replay(tmp_path)
    sca = [f for f in result.findings if f.finding_class is FindingClass.SCA]
    assert {f.rule_id for f in sca} == {"CVE-2020-1747", "CVE-2020-14343"}
    for finding in sca:
        assert finding.kind is FindingKind.SCANNER_FINDING
        assert finding.tool == "osv-scanner"
        assert finding.file == "requirements.txt"
        assert finding.lines is None
        assert finding.cwe is None
        assert finding.novelty is Novelty.NEW
        assert finding.tool_severity == "9.8"
        assert finding.severity is Severity.CRITICAL
        assert finding.sca == ScaAdvisory(
            package="pyyaml", advisory_id=finding.rule_id, fix_available=True
        )
        assert finding.sarif_ref is not None and "#/runs/0/results/" in finding.sarif_ref
    assert [f for f in result.findings if f.finding_class is not FindingClass.SCA] == []


def test_replayed_bump_ledger(tmp_path: Path) -> None:
    result = _replay(tmp_path)
    ledger = {e.file: e for e in result.coverage}
    assert ledger["requirements.txt"].scanned_by == ("gitleaks", "osv-scanner")
    assert ledger["requirements-dev.txt"].scanned_by == ("gitleaks", "osv-scanner")
    assert ledger["constraints.txt"].scanned_by == ("gitleaks",)
    assert "dependency-like file not analysed by osv-scanner" in ledger["constraints.txt"].note
    assert "requirements.txt" not in result.files_not_analysed
    assert "requirements-dev.txt" not in result.files_not_analysed
    assert "constraints.txt" in result.files_not_analysed


def _write_outputs(call: ToolCall, sarif: str, report: str) -> None:
    for name, path in call.outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(sarif if name == "sarif" else report, encoding="utf-8")


def _fake(
    exit_code: int, sarif: str, report: str, calls: list[ToolCall]
) -> Callable[[ToolCall], RunResult]:
    def runner(call: ToolCall) -> RunResult:
        calls.append(call)
        if call.argv[0] != "osv-scanner":
            return RunResult(exit_code=None, not_found=True)
        if exit_code in (0, 1):
            _write_outputs(call, sarif, report)
        return RunResult(exit_code=exit_code)

    return runner


EMPTY_SARIF = json.dumps(
    {"runs": [{"tool": {"driver": {"name": "osv-scanner", "version": "2.4.0"}}, "results": []}]}
)


def _tree_ctx(tmp_path: Path, *, toml_at_default: bytes | None) -> ReviewContext:
    head = tmp_path / "head"
    (head / "sub").mkdir(parents=True)
    (head / "sub" / "requirements.txt").write_text("six==1.17.0\n", encoding="utf-8")
    (head / "osv-scanner.toml").write_text(
        '[[IgnoredVulns]]\nid = "CVE-0000-0000"\n', encoding="utf-8"
    )
    default = tmp_path / "default"
    default.mkdir()
    if toml_at_default is not None:
        (default / "osv-scanner.toml").write_bytes(toml_at_default)
    ctx = _ctx(OSV_BUMP, tmp_path / "unused")
    return dataclasses.replace(
        ctx,
        head_dir=head,
        merge_base_dir=None,
        default_branch_dir=default,
        changed_files=(
            ChangedFile(path="sub/requirements.txt", status="added"),
            ChangedFile(path="osv-scanner.toml", status="added"),
        ),
    )


def test_argv_and_trusted_config(tmp_path: Path) -> None:
    trusted = b'[[IgnoredVulns]]\nid = "CVE-2020-1747"\n'
    calls: list[ToolCall] = []
    seen_config: list[bytes] = []
    inner = _fake(0, EMPTY_SARIF, json.dumps({"results": []}), calls)

    def runner(call: ToolCall) -> RunResult:
        if call.argv[0] == "osv-scanner":
            config = Path(call.argv[call.argv.index("--config") + 1])
            seen_config.append(config.read_bytes())
            assert not (call.cwd / "tree" / "osv-scanner.toml").exists()
        return inner(call)

    ctx = _tree_ctx(tmp_path, toml_at_default=trusted)
    scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=runner))
    osv = [c for c in calls if c.argv[0] == "osv-scanner"]
    assert len(osv) == 2
    sarif_call, json_call = osv
    run = str(sarif_call.cwd.parent)
    config = f"{run}/trusted/osv-scanner.toml"
    common = [
        "osv-scanner",
        "scan",
        "source",
        "-r",
        "--no-resolve",
        "--no-ignore",
        "--verbosity",
        "error",
        "--config",
        config,
    ]
    assert list(sarif_call.argv) == [
        *common,
        "--format",
        "sarif",
        "--output-file",
        f"{run}/out/head-osv.sarif.json",
        "tree",
    ]
    assert list(json_call.argv) == [
        *common,
        "--all-packages",
        "--format",
        "json",
        "--output-file",
        f"{run}/out/head-osv.json",
        "tree",
    ]
    for call in osv:
        assert "-L" not in call.argv
        assert call.cwd == sarif_call.cwd
        assert set(call.env) == {"PATH", "HOME", "TMPDIR"}
    assert seen_config == [trusted, trusted]


PROXY = {
    "HTTPS_PROXY": "http://proxy.invalid:8888",
    "HTTP_PROXY": "http://proxy.invalid:8889",
    "NO_PROXY": "localhost",
}
BASE_NAMES = {"PATH", "HOME", "TMPDIR"}


@pytest.mark.parametrize(
    "given",
    [{}, {"HTTPS_PROXY": PROXY["HTTPS_PROXY"]}, PROXY, {**PROXY, "NO_PROXY": ""}],
    ids=["none", "https-only", "all", "empty-value"],
)
def test_proxy_variables_reach_osv_scanner_and_no_other_scanner(
    given: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://inherited.invalid:1")
    monkeypatch.setenv("DATABASE_URL", "inherited")
    calls: list[ToolCall] = []
    ctx = _tree_ctx(tmp_path, toml_at_default=None)
    (tmp_path / "head" / "app.py").write_text("x = 1\n", encoding="utf-8")
    ctx = dataclasses.replace(
        ctx, changed_files=(*ctx.changed_files, ChangedFile(path="app.py", status="added"))
    )
    fake = _fake(0, EMPTY_SARIF, json.dumps({"results": []}), calls)
    scan(ctx, config=ScanConfig(runner=fake, semgrep_rule_dirs=(), osv_proxy=given))

    expected = {name: value for name, value in given.items() if value}
    osv = [call for call in calls if call.argv[0] == "osv-scanner"]
    others = [call for call in calls if call.argv[0] != "osv-scanner"]
    assert len(osv) == 2
    for call in osv:
        assert set(call.env) == BASE_NAMES | set(expected)
        assert {name: call.env[name] for name in expected} == expected
    assert {call.argv[0] for call in others} == {"gitleaks", "semgrep", "bandit"}
    for call in others:
        assert not {name for name in call.env if name.upper().endswith("_PROXY")}
        assert "DATABASE_URL" not in call.env


@pytest.mark.parametrize("name", ["ALL_PROXY", "https_proxy", "PATH", "DATABASE_URL"])
def test_any_other_variable_is_refused(name: str) -> None:
    with pytest.raises(ValueError, match="HTTPS_PROXY, HTTP_PROXY and NO_PROXY only") as caught:
        ScanConfig(osv_proxy={name: "planted-value"})
    assert "planted-value" not in str(caught.value)


def test_the_proxy_address_is_not_in_the_repr_and_later_changes_do_not_count() -> None:
    given = {"HTTPS_PROXY": "http://planted-value.invalid"}
    config = ScanConfig(osv_proxy=given)
    given["DATABASE_URL"] = "added later"
    assert "planted-value" not in repr(config)
    assert set(config.osv_proxy) == {"HTTPS_PROXY"}


def test_config_is_empty_without_a_regular_default_branch_file(tmp_path: Path) -> None:
    dirs = make_run_dirs("crossguard-test-osv-")
    try:
        assert prepare_osv_config(dirs, None).read_bytes() == b""
        default = tmp_path / "default"
        default.mkdir()
        (tmp_path / "elsewhere.toml").write_text("x = 1\n", encoding="utf-8")
        (default / "osv-scanner.toml").symlink_to(tmp_path / "elsewhere.toml")
        assert prepare_osv_config(dirs, default).read_bytes() == b""
    finally:
        remove_run_dirs(dirs)


def test_no_network_exit_is_a_tool_error(tmp_path: Path) -> None:
    calls: list[ToolCall] = []
    ctx = _tree_ctx(tmp_path, toml_at_default=None)
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=_fake(127, "", "", calls)))
    errors = [f for f in result.findings if f.tool == "osv-scanner"]
    assert [(f.kind, f.rule_id) for f in errors] == [(FindingKind.TOOL_ERROR, "exit-code")]
    ledger = {e.file: e for e in result.coverage}
    assert "osv-scanner" in ledger["sub/requirements.txt"].skipped_by


def _report(tree: Path, affected: Sequence[object], severity: str = "7.5") -> str:
    return json.dumps(
        {
            "results": [
                {
                    "source": {"path": f"{tree}/requirements.txt", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "Demo", "version": "1.0", "ecosystem": "PyPI"},
                            "vulnerabilities": [{"id": "PYSEC-1", "affected": affected}],
                            "groups": [
                                {
                                    "ids": ["PYSEC-1"],
                                    "aliases": ["PYSEC-1"],
                                    "max_severity": severity,
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )


def test_fix_available_shapes(tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    no_fix: list[object] = [
        {
            "package": {"name": "demo", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
        }
    ]
    fixed: list[object] = [
        {
            "package": {"name": "DEMO"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
        }
    ]
    other_package: list[object] = [
        {"package": {"name": "other"}, "ranges": [{"events": [{"introduced": "0"}]}]}
    ]
    cases: list[tuple[Sequence[object], bool]] = [
        (no_fix, False),
        (fixed, True),
        (other_package, True),
        ([], True),
    ]
    for affected, expected in cases:
        parsed = parse_osv(EMPTY_SARIF, _report(tree, affected), tree_root=tree)
        assert [r.fix_available for r in parsed.results] == [expected]
        assert parsed.results[0].advisory_id == "PYSEC-1"
        assert parsed.results[0].package == "Demo"
        assert parsed.results[0].sarif_index is None
        assert [(e.path, e.analysed) for e in parsed.evidence] == [("requirements.txt", True)]
        assert parsed.version == "2.4.0"


def test_empty_score_is_unknown_and_outside_paths_are_flagged(tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    parsed = parse_osv(EMPTY_SARIF, _report(tree, [], severity=""), tree_root=tree)
    assert parsed.results[0].rating == "unknown"
    severity, cwe = severity_for(FindingClass.SCA, (), "unknown", on_production=True)
    assert (severity, cwe) == (Severity.HIGH, None)
    outside = parse_osv(EMPTY_SARIF, _report(tmp_path / "other", []), tree_root=tree)
    assert outside.outside
    assert outside.results == ()

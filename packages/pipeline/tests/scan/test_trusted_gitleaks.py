"""Gitleaks configuration and ignores come only from package data or the default branch."""

from __future__ import annotations

import dataclasses
from importlib import resources
from pathlib import Path

from crossguard_contracts import FindingKind
from crossguard_pipeline.scanning import (
    ReplayRunner,
    RunResult,
    ScanConfig,
    ToolCall,
    case_context,
    materialize_case,
)
from crossguard_pipeline.scanning.gitleaks import rewrite_gitleaksignore
from crossguard_pipeline.scanning.model import gitleaks_allowlisted
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ChangedFile, ReviewContext

CASE = Path(__file__).resolve().parent.parent / "fixtures" / "recordings" / "gitleaks_secrets"
HIDE_EVERYTHING = b"[allowlist]\npaths = ['''.*''']\n"


def _package_config() -> bytes:
    return (resources.files("crossguard_pipeline.scanning") / "data" / "gitleaks.toml").read_bytes()


def _ctx(tmp_path: Path) -> ReviewContext:
    case = materialize_case(CASE, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    return case_context(case, artifact_dir=artifacts)


def _flag(argv: tuple[str, ...], name: str) -> Path:
    return Path(argv[argv.index(name) + 1])


class TrustedInputs:
    """Records the config and ignore file Gitleaks was pointed at, then defers or fails."""

    def __init__(self, inner: ReplayRunner | None = None) -> None:
        self.inner = inner
        self.configs: list[bytes] = []
        self.ignores: list[bytes | None] = []

    def __call__(self, call: ToolCall) -> RunResult:
        if "--config" in call.argv:
            self.configs.append(_flag(call.argv, "--config").read_bytes())
            ignore = _flag(call.argv, "--gitleaks-ignore-path") / ".gitleaksignore"
            self.ignores.append(ignore.read_bytes() if ignore.exists() else None)
        if self.inner is not None:
            return self.inner(call)
        return RunResult(exit_code=None, not_found=True)


def test_head_side_config_is_not_used(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    (ctx.head_dir / ".gitleaks.toml").write_bytes(HIDE_EVERYTHING)
    (ctx.head_dir / ".gitleaksignore").write_bytes(b"config/app.cfg:github-pat:5\n")
    ctx = dataclasses.replace(
        ctx,
        changed_files=(
            *ctx.changed_files,
            ChangedFile(".gitleaks.toml", "added"),
            ChangedFile(".gitleaksignore", "added"),
        ),
    )
    replay = ReplayRunner(CASE)
    runner = TrustedInputs(replay)
    result = scan(ctx, config=ScanConfig(runner=runner))
    assert replay.mismatches == []
    assert runner.configs and all(c == _package_config() for c in runner.configs)
    assert runner.ignores and all(i is None for i in runner.ignores)
    assert len([f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]) == 6


def test_default_branch_config_and_ignore_are_used(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    default = tmp_path / "default"
    default.mkdir()
    config = b'title = "default branch"\n[extend]\nuseDefault = true\n'
    (default / ".gitleaks.toml").write_bytes(config)
    (default / ".gitleaksignore").write_bytes(b"# reviewed\nconfig/app.cfg:github-pat:5\n\n")
    ctx = dataclasses.replace(ctx, default_branch_dir=default)
    runner = TrustedInputs()
    scan(ctx, config=ScanConfig(runner=runner))
    assert runner.configs and all(c == config for c in runner.configs)
    assert runner.ignores
    for ignore in runner.ignores:
        assert ignore is not None
        assert b"tree/config/app.cfg:github-pat:5" in ignore.splitlines()
        assert b"# reviewed" in ignore.splitlines()


def test_default_branch_symlinked_config_is_not_followed(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    default = tmp_path / "default"
    default.mkdir()
    elsewhere = tmp_path / "elsewhere.toml"
    elsewhere.write_bytes(HIDE_EVERYTHING)
    (default / ".gitleaks.toml").symlink_to(elsewhere)
    runner = TrustedInputs()
    scan(dataclasses.replace(ctx, default_branch_dir=default), config=ScanConfig(runner=runner))
    assert runner.configs and all(c == _package_config() for c in runner.configs)


def test_ignore_entries_are_prefixed_for_the_workspace() -> None:
    assert rewrite_gitleaksignore(b"a.py:rule:3\r\n  # note\nb/c.txt:other:1") == (
        b"tree/a.py:rule:3\n  # note\ntree/b/c.txt:other:1\n"
    )


def test_default_allowlisted_paths_are_listed_not_scanned(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    (ctx.head_dir / "logo.png").write_bytes(b"not really a picture\n")
    (ctx.head_dir / "node_modules" / "pkg").mkdir(parents=True)
    (ctx.head_dir / "node_modules" / "pkg" / "index.js").write_bytes(b"module.exports = 1\n")
    hidden = ("logo.png", "node_modules/pkg/index.js")
    ctx = dataclasses.replace(
        ctx,
        changed_files=(*ctx.changed_files, *(ChangedFile(p, "added") for p in hidden)),
    )
    replay = ReplayRunner(CASE)
    result = scan(ctx, config=ScanConfig(runner=replay))
    assert replay.mismatches == []
    ledger = {entry.file: entry for entry in result.coverage}
    for path in hidden:
        entry = ledger[path]
        assert "gitleaks" in entry.skipped_by
        assert "gitleaks" not in entry.scanned_by
        assert "default allowlist" in entry.note
        assert path in result.files_not_analysed
        assert not [f for f in result.findings if f.file == path]
    assert "default allowlist" not in ledger["config/app.cfg"].note
    assert "gitleaks" in ledger["config/app.cfg"].scanned_by


def test_allowlist_mirror_covers_the_documented_classes() -> None:
    hidden = [
        ".gitleaks.toml",
        "img/a.JPG",
        "fonts/x.woff2",
        "docs/spec.pdf",
        "go.sum",
        "vendor/modules.txt",
        "vendor/github.com/x/y.go",
        "gradlew",
        "mvnw.cmd",
        "web/node_modules/a/b.js",
        "bower_components/x.js",
        "package-lock.json",
        "yarn.lock",
        "Pipfile.lock",
        "poetry.lock",
        "venv/lib/python3.12/site-packages/x.py",
        "lib/python3.12/x.py",
        "pkg-1.0.dist-info/METADATA",
        "a.gem",
        "vendor/bundle/x.rb",
    ]
    scanned = ["uv.lock", "requirements.txt", ".env", "a.ipynb", "tests/x.py", "LICENSE"]
    assert all(gitleaks_allowlisted(p) for p in hidden)
    assert not any(gitleaks_allowlisted(p) for p in scanned)

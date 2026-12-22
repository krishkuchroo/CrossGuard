"""``crossguard review --event E --repo-dir CLONE``: from a clone to a printed conclusion.

The clone is built in ``tmp_path`` with fixed author data and no global git
configuration. Its default branch holds an enforcing ``security-arch.yaml``
(rule ``/admin/**`` requires ``zzapp.auth.deps.require_admin``) and a guarded
``zzapp``; the head commit adds ``/admin/audit`` without the dependency. No
scanner runs: a scripted runner answers every tool call with empty output.
"""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from crossguard_contracts import Conclusion, FindingKind, Novelty
from crossguard_pipeline import (
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    RunResult,
    ScanConfig,
    ToolCall,
    review,
    run_review,
)
from crossguard_pipeline.local_clone import CloneError, local_clone
from crossguard_testkit import FakeGitHub, RecordingAuditSink, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + """from fastapi import FastAPI
from zzapp.routes.admin import router

app = FastAPI()
app.include_router(router)
"""
)
ADMIN = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def list_users(user=Depends(require_admin)):
    return []
"""
)
UNGUARDED = ADMIN + '\n\n@router.get("/audit")\ndef audit_log():\n    return []\n'
ADMIN_PATH = "zzapp/routes/admin.py"
MANIFEST_PATH = "security-arch.yaml"
MANIFEST = """schema_version: "1"
routes:
  rules:
    - {id: admin, pattern: "/admin/**", requires: zzapp.auth.deps.require_admin}
gate:
  mode: enforce
"""
NO_RULE_MANIFEST = 'schema_version: "1"\ngate:\n  mode: enforce\n'
SHADOW_NO_RULE_MANIFEST = 'schema_version: "1"\ngate:\n  mode: shadow\n'
BASE = {
    MANIFEST_PATH: MANIFEST,
    "zzapp/auth/deps.py": DEPS,
    "zzapp/main.py": MAIN,
    ADMIN_PATH: ADMIN,
}
HEAD_MESSAGE = "add the audit route"


def _git(cwd: Path, *args: str) -> str:
    """Run git in a test repository with fixed author data and no outside configuration."""
    home = cwd.parent / "git-home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "author@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "author@example.invalid",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    }
    done = subprocess.run(
        ["git", *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True
    )
    return done.stdout.decode("utf-8").strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for rel, text in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


@dataclass(frozen=True)
class Clone:
    path: Path
    fork_point: str
    """The commit the pull request's branch started from."""
    default: str
    """The tip of ``refs/remotes/origin/main``."""
    head: str


def _clone(
    tmp_path: Path,
    *,
    head_files: dict[str, str] | None = None,
    default_moves_on: bool = False,
    origin_head: bool = True,
) -> Clone:
    repo = tmp_path / "clone"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    fork_point = _commit(repo, BASE, "the guarded application")
    _git(repo, "checkout", "-q", "-b", "feature")
    head = _commit(repo, head_files or {ADMIN_PATH: UNGUARDED}, HEAD_MESSAGE)
    default = fork_point
    if default_moves_on:
        _git(repo, "checkout", "-q", "main")
        default = _commit(repo, {"README.md": "the ledger\n"}, "describe the project")
    _git(repo, "update-ref", "refs/remotes/origin/main", default)
    if origin_head:
        _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    return Clone(path=repo, fork_point=fork_point, default=default, head=head)


def _payload(clone: Clone) -> dict[str, Any]:
    payload: dict[str, Any] = dict(load_webhook())
    payload["pull_request"]["head"]["sha"] = clone.head
    payload["pull_request"]["base"]["sha"] = clone.default
    return payload


def _pr(clone: Clone) -> PullRequestRef:
    return PullRequestRef.from_pull_request_event(_payload(clone))


def _event(tmp_path: Path, clone: Clone) -> Path:
    path = tmp_path / "event.json"
    path.write_text(json.dumps(_payload(clone)), encoding="utf-8")
    return path


def _args(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    review.add_arguments(parser)
    return parser.parse_args(list(argv))


def _scripted(call: ToolCall) -> RunResult:
    """Every tool call answered with well-formed output that holds no result."""
    tool = call.argv[0]
    if call.argv[1:] == ("version",):
        return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
    targets = [arg for arg in call.argv if arg.startswith("tree/")]
    sarif: dict[str, object] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": tool, "version": TOOL_PINS[tool], "rules": [{"id": "r1"}]}
                },
                "results": [],
                "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }
    call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
    if tool == "semgrep":
        report: dict[str, object] = {
            "version": TOOL_PINS[tool],
            "results": [],
            "errors": [],
            "paths": {"scanned": targets},
        }
        call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
    return RunResult(exit_code=0)


def _scan_config() -> ScanConfig:
    return ScanConfig(runner=_scripted, semgrep_rule_dirs=())


@pytest.fixture
def driver_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the driver and the scan stage make their temporary directories."""
    root = tmp_path / "driver-tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def _listing(root: Path) -> dict[str, tuple[int, int, str]]:
    """Size, modification time and digest (or link target) of everything under ``root``."""
    found: dict[str, tuple[int, int, str]] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        for name in (*dirnames, *filenames):
            path = Path(current, name)
            info = path.lstat()
            if path.is_symlink():
                content = "link:" + os.readlink(path)
            elif path.is_dir():
                content = "dir"
            else:
                content = hashlib.sha256(path.read_bytes()).hexdigest()
            found[str(path.relative_to(root))] = (info.st_size, info.st_mtime_ns, content)
    return found


def _files(root: Path | None) -> dict[str, str]:
    assert root is not None
    return {
        str(path.relative_to(root)): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _last_line(out: str) -> str:
    return out.rstrip().splitlines()[-1]


def test_an_event_and_a_clone_end_in_a_printed_conclusion(
    tmp_path: Path, driver_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clone = _clone(tmp_path)
    github = FakeGitHub()
    args = _args("--event", str(_event(tmp_path, clone)), "--repo-dir", str(clone.path))
    args_named = _args(
        "--event",
        str(_event(tmp_path, clone)),
        "--repo-dir",
        str(clone.path),
        "--default-branch",
        "main",
    )

    code = review.run(args, lambda: skeleton_ports(github=github), scan_config=_scan_config())

    out = capsys.readouterr().out
    assert code == 0
    (check_run,) = github.check_runs
    assert check_run.conclusion is Conclusion.FAILURE
    assert check_run.summary is not None
    assert check_run.summary in out, "what is printed is what was published"
    assert "`gate.route-auth`" in check_run.summary
    lines = out.rstrip().splitlines()
    assert lines[-2] == "would conclude: failure"
    assert lines[-1] == "conclusion: failure"
    assert out.index(check_run.summary) < out.index("would conclude: ")

    assert review.run(args_named, skeleton_ports, scan_config=_scan_config()) == 0
    assert _last_line(capsys.readouterr().out) == "conclusion: failure"


def test_a_head_manifest_that_drops_the_rule_does_not_judge(
    tmp_path: Path, driver_tmp: Path
) -> None:
    clone = _clone(tmp_path, head_files={ADMIN_PATH: UNGUARDED, MANIFEST_PATH: NO_RULE_MANIFEST})
    github, sink = FakeGitHub(), RecordingAuditSink()

    with local_clone(clone.path, _pr(clone)) as ctx:
        ports = skeleton_ports(github=github, audit=sink)
        record = run_review(ctx, ports, scan_config=_scan_config()).record

    assert record.published_conclusion is Conclusion.FAILURE
    (violation,) = [
        f
        for f in record.findings
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    ]
    assert violation.rule_id == "route-auth.missing-dependency"
    (decided,) = [d for d in record.decisions if d.subject.id == violation.finding_id]
    assert decided.rule_id == "gate.route-auth"
    loosened = [f for f in record.findings if f.kind is FindingKind.MANIFEST_LOOSENED]
    assert loosened, "the change to the manifest is a finding of its own"
    assert all(f.file == MANIFEST_PATH for f in loosened)


def test_the_context_holds_three_trees_the_change_and_the_message(
    tmp_path: Path, driver_tmp: Path
) -> None:
    clone = _clone(tmp_path, default_moves_on=True)
    assert len({clone.fork_point, clone.default, clone.head}) == 3

    with local_clone(clone.path, _pr(clone)) as ctx:
        assert ctx.merge_base_sha == clone.fork_point
        assert ctx.changed_files == (ChangedFile(path=ADMIN_PATH, status="modified"),)
        assert ctx.commit_messages == (HEAD_MESSAGE,)
        assert _files(ctx.head_dir) == {**BASE, ADMIN_PATH: UNGUARDED}
        assert _files(ctx.merge_base_dir) == BASE
        assert _files(ctx.default_branch_dir) == {**BASE, "README.md": "the ledger\n"}
        assert len({ctx.head_dir, ctx.merge_base_dir, ctx.default_branch_dir}) == 3
        assert ctx.manifest is not None
        assert [rule.id for rule in ctx.manifest.routes.rules] == ["admin"]
        assert ctx.artifact_dir is not None and ctx.artifact_dir.is_dir()
        (root,) = driver_tmp.iterdir()
        assert root.stat().st_mode & 0o777 == 0o700
        for path in (ctx.head_dir, ctx.merge_base_dir, ctx.default_branch_dir, ctx.artifact_dir):
            assert path is not None and path.is_relative_to(root.resolve())


def test_equal_commits_share_one_directory(tmp_path: Path, driver_tmp: Path) -> None:
    clone = _clone(tmp_path)
    assert clone.default == clone.fork_point

    with local_clone(clone.path, _pr(clone)) as ctx:
        assert ctx.merge_base_sha == clone.default
        assert ctx.merge_base_dir == ctx.default_branch_dir
        assert ctx.head_dir != ctx.merge_base_dir


def test_a_run_leaves_the_clone_and_the_temporary_directory_as_they_were(
    tmp_path: Path, driver_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clone = _clone(tmp_path, default_moves_on=True)
    args = _args("--event", str(_event(tmp_path, clone)), "--repo-dir", str(clone.path))
    before = _listing(clone.path)
    assert any(name.startswith(".git/objects/") for name in before)

    assert review.run(args, skeleton_ports, scan_config=_scan_config()) == 0

    assert _last_line(capsys.readouterr().out) == "conclusion: failure"
    assert _listing(clone.path) == before
    assert list(driver_tmp.iterdir()) == []


@pytest.mark.parametrize("named", ["main", "origin/main", "refs/remotes/origin/main", None])
def test_a_tag_named_like_the_default_branch_never_chooses_the_manifest(
    tmp_path: Path, driver_tmp: Path, capsys: pytest.CaptureFixture[str], named: str | None
) -> None:
    """The head's manifest drops the rule and asks for shadow mode, and two tags
    with the branch's names point at the head. Were either tag taken for the
    default branch, the run would publish ``neutral`` and name no rule."""
    clone = _clone(
        tmp_path, head_files={ADMIN_PATH: UNGUARDED, MANIFEST_PATH: SHADOW_NO_RULE_MANIFEST}
    )
    _git(clone.path, "tag", "main", clone.head)
    _git(clone.path, "tag", "origin/main", clone.head)
    argv = ["--event", str(_event(tmp_path, clone)), "--repo-dir", str(clone.path)]
    if named is not None:
        argv += ["--default-branch", named]

    assert review.run(_args(*argv), skeleton_ports, scan_config=_scan_config()) == 0

    out = capsys.readouterr().out
    assert "`route-auth.missing-dependency`" in out
    assert "gate mode:  enforce" in out
    assert _last_line(out) == "conclusion: failure"


def test_a_relative_repo_dir_names_the_clone(
    tmp_path: Path, driver_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clone = _clone(tmp_path, default_moves_on=True)

    def seen(repo_dir: Path) -> tuple[object, ...]:
        with local_clone(repo_dir, _pr(clone)) as ctx:
            return (
                ctx.merge_base_sha,
                ctx.changed_files,
                ctx.commit_messages,
                ctx.manifest,
                _files(ctx.head_dir),
                _files(ctx.merge_base_dir),
                _files(ctx.default_branch_dir),
            )

    absolute = seen(clone.path)
    monkeypatch.chdir(clone.path)
    assert seen(Path(".")) == absolute


def test_without_origin_head_the_default_branch_must_be_named(
    tmp_path: Path, driver_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clone = _clone(tmp_path, origin_head=False)
    event = str(_event(tmp_path, clone))
    github = FakeGitHub()

    unnamed = _args("--event", event, "--repo-dir", str(clone.path))
    code = review.run(unnamed, lambda: skeleton_ports(github=github), scan_config=_scan_config())

    captured = capsys.readouterr()
    assert code == 2
    assert captured.err.startswith("crossguard review: ")
    assert "--default-branch" in captured.err
    assert captured.err.count("\n") == 1
    assert str(clone.path) not in captured.err
    assert github.check_runs == []
    assert list(driver_tmp.iterdir()) == []

    with pytest.raises(CloneError, match="--default-branch"), local_clone(clone.path, _pr(clone)):
        pytest.fail("the block must not run")

    named = _args("--event", event, "--repo-dir", str(clone.path), "--default-branch", "main")
    assert review.run(named, skeleton_ports, scan_config=_scan_config()) == 0
    assert _last_line(capsys.readouterr().out) == "conclusion: failure"


def test_the_flags_that_do_not_go_together_are_usage_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clone = _clone(tmp_path)
    event = str(_event(tmp_path, clone))
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    with_manifest = _args(
        "--event", event, "--repo-dir", str(clone.path), "--manifest", str(manifest)
    )
    without_clone = _args("--event", event, "--default-branch", "main")

    for args, word in ((with_manifest, "--manifest"), (without_clone, "--default-branch")):
        assert review.run(args, skeleton_ports, scan_config=_scan_config()) == 2
        err = capsys.readouterr().err
        assert err.startswith("crossguard review: ") and word in err
        assert err.count("\n") == 1


def test_run_review_without_the_new_keyword_behaves_as_before() -> None:
    parameters = inspect.signature(run_review).parameters
    assert list(parameters)[:3] == ["ctx", "ports", "scan_config"]
    assert parameters["scan_config"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["scan_config"].default is None
    later = list(parameters.values())[3:]
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in later)
    assert all(p.default is not inspect.Parameter.empty for p in later)

    github = FakeGitHub()
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    outcome = run_review(ReviewContext(pr=pr, manifest=None), skeleton_ports(github=github))

    assert outcome.stages_run == STAGE_ORDER
    assert outcome.conclusion is Conclusion.FAILURE
    assert [f.kind for f in outcome.record.findings] == [FindingKind.MANIFEST_MISSING]
    assert github.check_runs[0].conclusion is Conclusion.FAILURE


def _subcommand(argv: list[str]) -> str:
    """The git subcommand of an argv, past the options that come before it."""
    position = 1
    while argv[position] in ("-C", "-c"):
        position += 2
    while argv[position].startswith("--"):
        position += 1
    return argv[position]


def test_the_clone_is_asked_only_questions_that_read_no_object(
    tmp_path: Path,
    driver_tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clone = _clone(tmp_path, default_moves_on=True)
    pr = _pr(clone)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("CROSSGUARD_TEST_VALUE", "not for git")
    calls: list[tuple[list[str], dict[str, str]]] = []
    real_run = subprocess.run

    def recording_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append((list(argv), dict(kwargs["env"])))
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert list(Path(kwargs["cwd"]).iterdir()) == [], "git runs in an empty directory"
        return cast("subprocess.CompletedProcess[bytes]", real_run(argv, **kwargs))

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", recording_run)
        with local_clone(clone.path, pr):
            pass

    assert calls
    in_clone = [argv for argv, _ in calls if "-C" in argv]
    assert {_subcommand(argv) for argv in in_clone} == {"rev-parse", "symbolic-ref", "for-each-ref"}
    for argv in in_clone:
        assert argv[1:7] == [
            "-C",
            str(clone.path),
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ]
    rev_parses = [argv for argv, _ in calls if _subcommand(argv) == "rev-parse"]
    assert sorted(argv[8:] for argv in rev_parses) == [
        ["--path-format=absolute", "--git-path", "objects"],
        ["--show-object-format"],
    ]
    assert all("-C" in argv for argv in rev_parses)
    assert not any("^{" in part for argv, _ in calls for part in argv)
    content = {"cat-file", "merge-base", "read-tree", "checkout-index", "diff-tree", "log"}
    assert content <= {_subcommand(argv) for argv, _ in calls if "-C" not in argv}
    for argv, env in calls:
        assert argv[0] == "git"
        assert set(env) <= {
            "PATH",
            "HOME",
            "XDG_CONFIG_HOME",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_ATTR_NOSYSTEM",
            "GIT_TERMINAL_PROMPT",
            "GIT_OPTIONAL_LOCKS",
            "GIT_NO_LAZY_FETCH",
            "LC_ALL",
            "GIT_INDEX_FILE",
        }
        assert env["GIT_CONFIG_GLOBAL"] == "/dev/null" and env["GIT_NO_LAZY_FETCH"] == "1"
        assert Path(env["HOME"]).is_relative_to(driver_tmp.resolve())
        if _subcommand(argv) in ("read-tree", "checkout-index"):
            assert any(part.startswith("--attr-source=") for part in argv)
            assert Path(env["GIT_INDEX_FILE"]).is_relative_to(driver_tmp.resolve())
    assert list(driver_tmp.iterdir()) == []

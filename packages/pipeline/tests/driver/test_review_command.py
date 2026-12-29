"""``crossguard review``: its two entries, ``--json``, the banner and every usage error.

The command is driven through ``review.add_arguments`` and ``review.run`` with
fake ports. The clone is built once in a temporary directory with fixed author
data and no global git configuration, and no test changes it. No scanner
runs: a scripted runner answers every tool call with empty output.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
import unicodedata
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Conclusion, FindingKind, RunRecord, Verdict
from crossguard_pipeline import (
    REAL_STAGES,
    TOOL_PINS,
    EntryPoint,
    LLMRequest,
    LLMResponse,
    PatchSandboxRequest,
    PatchSandboxResult,
    Ports,
    PullRequestLocator,
    PullRequestRef,
    ReviewContext,
    ReviewOutcome,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    ToolCall,
    review,
    run_review,
)
from crossguard_pipeline.local_clone import local_clone
from crossguard_pipeline.patch_requests import LineEdit, PatchAnswer
from crossguard_pipeline.stages import STUB_STAGES
from crossguard_testkit import FakeGitHub, FakeLLM, FakePatchSandbox, skeleton_ports
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST, PULL_REQUEST_OPENED, load_webhook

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
MANIFEST = """schema_version: "1"
routes:
  rules:
    - {id: admin, pattern: "/admin/**", requires: zzapp.auth.deps.require_admin}
gate:
  mode: enforce
"""
BASE = {
    "security-arch.yaml": MANIFEST,
    "zzapp/auth/deps.py": DEPS,
    "zzapp/main.py": MAIN,
    ADMIN_PATH: ADMIN,
}
REPO = "example-org/acme-ledger"
LEVELS = 60
NESTED = "x: &x aaaaaaaaaa\nl0: &l0 [*x, *x]\n" + "".join(
    f"l{i}: &l{i} [*l{i - 1}, *l{i - 1}]\n" for i in range(1, LEVELS)
)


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
    default: str
    head: str
    """Adds an admin route without its dependency: the run ends ``failure``."""
    protected_head: str
    """Adds ``.mcp.json`` and nothing else: the run ends ``action_required``."""


@pytest.fixture(scope="module")
def clone(tmp_path_factory: pytest.TempPathFactory) -> Clone:
    repo = tmp_path_factory.mktemp("command") / "clone"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    default = _commit(repo, BASE, "the guarded application")
    _git(repo, "checkout", "-q", "-b", "feature")
    head = _commit(repo, {ADMIN_PATH: UNGUARDED}, "add the audit route")
    _git(repo, "checkout", "-q", "-b", "tools", default)
    protected_head = _commit(repo, {".mcp.json": "{}\n"}, "configure a tool server")
    _git(repo, "update-ref", "refs/remotes/origin/main", default)
    _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    return Clone(path=repo, default=default, head=head, protected_head=protected_head)


def _payload(head: str, base: str) -> dict[str, Any]:
    payload: dict[str, Any] = dict(load_webhook())
    payload["pull_request"]["head"]["sha"] = head
    payload["pull_request"]["base"]["sha"] = base
    return payload


def _event(tmp_path: Path, payload: dict[str, Any]) -> str:
    path = tmp_path / "event.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _clone_event(tmp_path: Path, clone: Clone) -> str:
    return _event(tmp_path, _payload(clone.head, clone.default))


def _args(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="crossguard review")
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


def _run(args: argparse.Namespace, ports: Ports | None = None) -> int:
    made = ports or skeleton_ports()
    return review.run(
        args, lambda: made, scan_config=ScanConfig(runner=_scripted, semgrep_rule_dirs=())
    )


def _no_ports() -> Ports:
    raise AssertionError("the ports were built before the usage error was found")


def _refused(args: argparse.Namespace, capsys: pytest.CaptureFixture[str]) -> str:
    """The one line on standard error of a run that ends as a usage error before
    any port is built."""
    capsys.readouterr()
    assert review.run(args, _no_ports) == 2
    return _one_line(capsys.readouterr().err)


def _one_line(err: str) -> str:
    assert err.startswith("crossguard review: ")
    assert err.endswith("\n") and err.count("\n") == 1
    assert "Traceback" not in err
    shown = err.removesuffix("\n")
    assert not any(unicodedata.category(ch) in ("Cc", "Cf", "Cs") for ch in shown)
    return shown


def _last_line(out: str) -> str:
    return out.rstrip().splitlines()[-1]


@pytest.fixture(autouse=True)
def driver_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the driver and the scan stage make their temporary directories."""
    root = tmp_path / "driver-tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


class _RecordingGitHub(FakeGitHub):
    """A ``FakeGitHub`` that keeps every locator it was asked about."""

    def __init__(self) -> None:
        super().__init__()
        self.locators: list[PullRequestLocator] = []

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        self.locators.append(locator)
        return super().pull_request(locator, attempt=attempt)


def _known_pull_request(clone: Clone, **changes: Any) -> PullRequestRef:
    pr = PullRequestRef.from_pull_request_event(_payload(clone.head, clone.default))
    return replace(pr, **changes)


# --- --pr and --repo ---------------------------------------------------------------


def test_pr_and_repo_ask_the_github_port_and_run_on_the_clone(
    clone: Clone, capsys: pytest.CaptureFixture[str]
) -> None:
    github = _RecordingGitHub()
    github.add_pull_request(_known_pull_request(clone))
    args = _args("--pr", "7", "--repo", REPO, "--repo-dir", str(clone.path))

    assert _run(args, skeleton_ports(github=github)) == 0

    (locator,) = github.locators
    assert locator.entry is EntryPoint.ONE_SHOT
    assert (locator.repo, locator.pr_number) == (REPO, 7)
    assert locator.repo_id == 0 and locator.installation_id is None
    (check_run,) = github.check_runs
    assert check_run.head_sha == clone.head
    assert check_run.conclusion is Conclusion.FAILURE
    assert check_run.summary is not None and "`gate.route-auth`" in check_run.summary
    out = capsys.readouterr().out
    assert check_run.summary in out
    assert _last_line(out) == "conclusion: failure"


def test_a_port_that_does_not_know_the_pull_request_is_a_usage_error(
    clone: Clone, capsys: pytest.CaptureFixture[str]
) -> None:
    github = _RecordingGitHub()
    args = _args("--pr", "7", "--repo", REPO, "--repo-dir", str(clone.path))

    assert _run(args, skeleton_ports(github=github)) == 2

    captured = capsys.readouterr()
    shown = _one_line(captured.err)
    assert "7" in shown and REPO in shown
    assert captured.out == ""
    assert len(github.locators) == 1
    assert github.check_runs == []


@pytest.mark.parametrize("field", ["head_sha", "base_sha"])
@pytest.mark.parametrize("value", ["", "abc\ud800", "main", "A" * 40])
def test_a_pull_request_of_the_port_that_cannot_be_used_is_a_usage_error(
    clone: Clone, capsys: pytest.CaptureFixture[str], field: str, value: str
) -> None:
    github = FakeGitHub()
    github.add_pull_request(_known_pull_request(clone, **{field: value}))
    args = _args("--pr", "7", "--repo", REPO, "--repo-dir", str(clone.path))

    assert _run(args, skeleton_ports(github=github)) == 2

    _one_line(capsys.readouterr().err)
    assert github.check_runs == []


@pytest.mark.parametrize(
    "argv",
    [
        ["--event", "e.json", "--pr", "7", "--repo", REPO, "--repo-dir", "c"],
        ["--repo-dir", "c"],
        [],
        ["--pr", "0", "--repo", REPO, "--repo-dir", "c"],
        ["--pr", "-1", "--repo", REPO, "--repo-dir", "c"],
        ["--pr", "x", "--repo", REPO, "--repo-dir", "c"],
        ["--pr", "1.5", "--repo", REPO, "--repo-dir", "c"],
        ["--pr", "", "--repo", REPO, "--repo-dir", "c"],
    ],
)
def test_the_parser_refuses(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        _args(*argv)
    assert stopped.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_the_help_lists_every_flag() -> None:
    parser = argparse.ArgumentParser(prog="crossguard review")
    review.add_arguments(parser)
    text = parser.format_help()
    for flag in (
        "--event",
        "--pr",
        "--repo",
        "--repo-dir",
        "--default-branch",
        "--manifest",
        "--json",
    ):
        assert flag in text
    assert "GitHub port" in text


@pytest.mark.parametrize(
    ("argv", "word"),
    [
        (["--pr", "7", "--repo-dir", "CLONE"], "--repo"),
        (["--pr", "7", "--repo", REPO], "--repo-dir"),
        (["--event", "EVENT", "--repo", REPO], "--repo"),
        (["--pr", "7", "--repo", "no-slash", "--repo-dir", "CLONE"], "owner/name"),
        (["--pr", "7", "--repo", "a/b/c", "--repo-dir", "CLONE"], "owner/name"),
        (["--pr", "7", "--repo", "/b", "--repo-dir", "CLONE"], "owner/name"),
        (["--pr", "7", "--repo", "a/", "--repo-dir", "CLONE"], "owner/name"),
        (["--pr", "7", "--repo", "a b/c", "--repo-dir", "CLONE"], "owner/name"),
        (["--pr", "7", "--repo", "a/b\n", "--repo-dir", "CLONE"], "owner/name"),
        (["--pr", "7", "--repo", "a/b\x1b[2J", "--repo-dir", "CLONE"], "owner/name"),
        (["--event", "EVENT", "--manifest", "MANIFEST", "--repo-dir", "CLONE"], "--manifest"),
        (["--event", "EVENT", "--default-branch", "main"], "--default-branch"),
    ],
)
def test_flags_that_do_not_go_together_are_usage_errors(
    clone: Clone,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    word: str,
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    real = {
        "EVENT": _clone_event(tmp_path, clone),
        "CLONE": str(clone.path),
        "MANIFEST": str(manifest),
    }
    shown = _refused(_args(*[real.get(part, part) for part in argv]), capsys)
    assert word in shown


# --- --json ------------------------------------------------------------------------


def test_json_writes_the_run_record(
    clone: Clone,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    outcomes: list[ReviewOutcome] = []

    def keeping(ctx: ReviewContext, ports: Ports, **kwargs: Any) -> ReviewOutcome:
        outcomes.append(run_review(ctx, ports, **kwargs))
        return outcomes[-1]

    monkeypatch.setattr(review, "run_review", keeping)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    target = out_dir / "record.json"
    target.write_text("an older record", encoding="utf-8")
    args = _args(
        "--event",
        _clone_event(tmp_path, clone),
        "--repo-dir",
        str(clone.path),
        "--json",
        str(target),
    )

    assert _run(args) == 0

    (outcome,) = outcomes
    written = RunRecord.model_validate_json(target.read_text(encoding="utf-8"))
    assert written == outcome.record
    assert written.published_conclusion is Conclusion.FAILURE
    assert list(out_dir.iterdir()) == [target], "no temporary file is left beside it"
    assert _last_line(capsys.readouterr().out) == "conclusion: failure"


@pytest.mark.parametrize("target", ["missing/record.json", "a-directory"])
def test_a_json_path_that_cannot_be_written_ends_before_any_stage(
    clone: Clone, tmp_path: Path, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    (tmp_path / "a-directory").mkdir()
    args = _args(
        "--event",
        _clone_event(tmp_path, clone),
        "--repo-dir",
        str(clone.path),
        "--json",
        str(tmp_path / target),
    )
    assert "--json" in _refused(args, capsys)
    assert not (tmp_path / "missing").exists()


def test_without_a_completed_run_no_json_file_appears(
    clone: Clone, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "record.json"
    bad_event = tmp_path / "bad.json"
    bad_event.write_text("{not json", encoding="utf-8")
    assert "cannot read event" in _refused(
        _args("--event", str(bad_event), "--json", str(target)), capsys
    )
    assert not target.exists()

    not_a_clone = tmp_path / "not-a-clone"
    not_a_clone.mkdir()
    args = _args(
        "--event",
        _clone_event(tmp_path, clone),
        "--repo-dir",
        str(not_a_clone),
        "--json",
        str(target),
    )
    assert _run(args) == 2
    _one_line(capsys.readouterr().err)
    assert sorted(p.name for p in tmp_path.iterdir() if p.suffix == ".json") == [
        "bad.json",
        "event.json",
    ]


def test_a_record_that_cannot_be_written_after_the_run_is_status_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "record.json"

    def refuse(*args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device", "/secret/place")

    monkeypatch.setattr(os, "replace", refuse)
    args = _args("--event", str(PULL_REQUEST_OPENED), "--json", str(target))

    assert _run(args) == 2

    captured = capsys.readouterr()
    shown = _one_line(captured.err)
    assert "--json" in shown and "/secret/place" not in shown
    assert "conclusion: " not in captured.out
    assert [p.name for p in tmp_path.iterdir() if p.name != "driver-tmp"] == []


# --- files that cannot be read -------------------------------------------------------


def test_an_event_that_is_not_utf8_cannot_be_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    event = tmp_path / "event.json"
    event.write_bytes(b'{"action": "opened\xff"}')
    assert "cannot read event" in _refused(_args("--event", str(event)), capsys)
    assert "cannot read event" in _refused(_args("--event", str(tmp_path / "absent.json")), capsys)
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000, encoding="utf-8")
    assert "cannot read event" in _refused(_args("--event", str(deep)), capsys)


@pytest.mark.parametrize(
    ("data", "type_name"),
    [
        (b"routes: {rules: [\n", "Error"),
        (b"a: !!bool nope\n", "KeyError"),
        (f"{NESTED}gate: {{mode: *l{LEVELS - 1}}}\n".encode(), "ValueError"),
        (b"gate: {mode: louder}\n", "ValidationError"),
        (b"gate: {mode: \xff}\n", "UnicodeDecodeError"),
        (None, "FileNotFoundError"),
    ],
)
def test_a_manifest_that_cannot_be_read_names_the_type_of_the_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], data: bytes | None, type_name: str
) -> None:
    manifest = tmp_path / "security-arch.yaml"
    if data is not None:
        manifest.write_bytes(data)
    args = _args("--event", str(PULL_REQUEST_OPENED), "--manifest", str(manifest))
    shown = _refused(args, capsys)
    assert "cannot read manifest: " in shown
    assert f"{type_name}: " in shown
    assert len(shown) < 400


def _altered(change: str) -> dict[str, Any]:
    payload: dict[str, Any] = dict(load_webhook())
    if change == "number 0":
        payload["pull_request"]["number"] = 0
    elif change == "number -1":
        payload["pull_request"]["number"] = -1
    elif change == "empty repository name":
        payload["repository"]["full_name"] = ""
    elif change == "surrogate in the repository name":
        payload["repository"]["full_name"] = "example-org/acme\ud800"
    elif change == "surrogate in the head commit":
        payload["pull_request"]["head"]["sha"] = "1" * 39 + "\udfff"
    elif change == "empty head commit":
        payload["pull_request"]["head"]["sha"] = ""
    elif change == "action with an escape sequence":
        payload["action"] = "opened\x1b[31m\nconclusion: success"
    else:
        raise AssertionError(change)
    return payload


@pytest.mark.parametrize(
    "change",
    [
        "number 0",
        "number -1",
        "empty repository name",
        "surrogate in the repository name",
        "surrogate in the head commit",
        "empty head commit",
        "action with an escape sequence",
    ],
)
def test_an_event_a_run_could_not_record_is_refused_before_any_port_is_built(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], change: str
) -> None:
    event = _event(tmp_path, _altered(change))
    assert "cannot read event" in _refused(_args("--event", event), capsys)


def test_a_repository_name_with_control_characters_is_printed_on_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    payload: dict[str, Any] = dict(load_webhook())
    payload["repository"]["full_name"] = "evil\x1b[2J\nconclusion: success\u202e/x"
    args = _args("--event", _event(tmp_path, payload))

    assert _run(args) == 0

    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out
    (run_line,) = [line for line in out.splitlines() if line.startswith("run:")]
    assert "evil{U+001B}[2J{U+000A}conclusion: success{U+202E}/x" in run_line
    assert [line for line in out.splitlines() if line.startswith("conclusion: ")] == [
        "conclusion: failure"
    ]
    assert _last_line(out) == "conclusion: failure"


# --- the banner and the four conclusions ----------------------------------------------


def test_the_banner_names_every_stage_as_real_and_none_as_a_stub(
    clone: Clone, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert len(REAL_STAGES) == 12 and len(STUB_STAGES) == 0

    assert _run(_args("--event", str(PULL_REQUEST_OPENED))) == 0
    without = capsys.readouterr().out
    first, second = without.splitlines()[:2]
    assert f"real stages: {', '.join(REAL_STAGES)}" in first
    assert "stub stages: none;" in first
    assert "a model is called only through the caller's provider" in first
    assert "a patch is run only through the caller's sandbox port" in first
    assert "no patch is run" not in first
    assert "no checkout was given" in second
    assert "nothing to read" in second
    assert _last_line(without) == "conclusion: failure", "no manifest is a blocking finding"
    assert "fakes" not in without

    args = _args("--event", _clone_event(tmp_path, clone), "--repo-dir", str(clone.path))
    assert _run(args) == 0
    with_clone = capsys.readouterr().out
    assert with_clone.splitlines()[0] == first
    assert "--repo-dir" in with_clone.splitlines()[1]
    assert "no checkout" not in with_clone
    assert str(clone.path) not in with_clone


def test_a_completed_run_exits_0_for_each_of_the_four_conclusions(
    clone: Clone, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    enforcing = tmp_path / "enforcing.yaml"
    enforcing.write_text('schema_version: "1"\ngate:\n  mode: enforce\n', encoding="utf-8")
    fixture = str(PULL_REQUEST_OPENED)
    protected = _event(tmp_path, _payload(clone.protected_head, clone.default))
    runs = {
        "failure": ["--event", fixture],
        "success": ["--event", fixture, "--manifest", str(enforcing)],
        "neutral": ["--event", fixture, "--manifest", str(EXAMPLE_MANIFEST)],
        "action_required": ["--event", protected, "--repo-dir", str(clone.path)],
    }
    for conclusion, argv in runs.items():
        assert _run(_args(*argv)) == 0, conclusion
        out = capsys.readouterr().out
        assert _last_line(out) == f"conclusion: {conclusion}"
        assert out.rstrip().splitlines()[-2].startswith("would conclude: ")


# --- an eligible run that reaches the sandbox port ----------------------------------------

RAISED = "MARKER_RAISED_4410"
GUARDED_AUDIT = UNGUARDED.replace("def audit_log():", "def audit_log(user=Depends(require_admin)):")


class _ByPurpose(FakeLLM):
    """A provider that answers a patch request with ``patch`` and every other
    request with a verdict that says nothing. It never fails, so no run waits."""

    def __init__(self, patch: PatchAnswer) -> None:
        super().__init__()
        self._patch = patch

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        answer = self._patch if request.purpose == "patch" else Verdict()
        return LLMResponse(
            raw_output=answer.model_dump_json(), model_id=request.model_id, provider=self.provider
        )


class _RaisingSandbox(FakePatchSandbox):
    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        self.requests.append(request)
        raise RuntimeError(RAISED)


def _route_patch(clone: Clone, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> PatchAnswer:
    """An answer that attaches the rule's dependency to the new route of the
    clone's head. The finding's id is read from the record of a first run."""
    stored = tmp_path / "first.json"
    args = _args(
        "--event",
        _clone_event(tmp_path, clone),
        "--repo-dir",
        str(clone.path),
        "--json",
        str(stored),
    )
    assert _run(args) == 0
    capsys.readouterr()
    record = RunRecord.model_validate_json(stored.read_bytes())
    (violation,) = [f for f in record.findings if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    old, new = UNGUARDED.splitlines(), GUARDED_AUDIT.splitlines()
    (at,) = [n for n, (a, b) in enumerate(zip(old, new, strict=True), start=1) if a != b]
    edit = LineEdit(first_line=at, last_line=at, new_lines=[new[at - 1]])
    return PatchAnswer(finding_id=violation.finding_id, edits=[edit])


def _make_eligible(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give the context the command builds the allowlist of a service. The
    command's own context has none, so its own runs are never eligible."""

    @contextmanager
    def eligible(
        repo_dir: Path, pr: PullRequestRef, *, default_branch: str | None = None
    ) -> Generator[ReviewContext]:
        assert pr.installation_id is not None
        allowlist = ServiceAllowlist(
            installation_ids=frozenset({pr.installation_id}),
            repository_ids=frozenset({pr.repo_id}),
            user_ids=frozenset({pr.author_id}),
        )
        with local_clone(repo_dir, pr, default_branch=default_branch) as ctx:
            yield replace(ctx, allowlist=allowlist)

    monkeypatch.setattr("crossguard_pipeline.review.local_clone", eligible)


def test_the_commands_own_run_is_not_eligible_and_reaches_no_model_and_no_sandbox(
    clone: Clone, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    llm = _ByPurpose(_route_patch(clone, tmp_path, capsys))
    sandbox = _RaisingSandbox()
    args = _args("--event", _clone_event(tmp_path, clone), "--repo-dir", str(clone.path))

    assert _run(args, skeleton_ports(llm=llm, sandbox=sandbox)) == 0

    out = capsys.readouterr().out
    assert llm.requests == [] and sandbox.requests == []
    assert "Not eligible for the model and sandbox stages" in out
    assert _last_line(out) == "conclusion: failure"


def test_a_sandbox_port_that_raises_ends_the_command_with_its_conclusion_and_no_traceback(
    clone: Clone,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    llm = _ByPurpose(_route_patch(clone, tmp_path, capsys))
    sandbox = _RaisingSandbox()
    _make_eligible(monkeypatch)
    args = _args("--event", _clone_event(tmp_path, clone), "--repo-dir", str(clone.path))

    assert _run(args, skeleton_ports(llm=llm, sandbox=sandbox)) == 0

    captured = capsys.readouterr()
    assert len(sandbox.requests) == 1, "the command reached the sandbox port"
    assert "patch" in [request.purpose for request in llm.requests]
    assert "Eligible for the model and sandbox stages: yes" in captured.out
    assert _last_line(captured.out) == "conclusion: failure"
    assert [line for line in captured.out.splitlines() if line.startswith("conclusion: ")] == [
        "conclusion: failure"
    ]
    everything = captured.out + captured.err
    assert "Traceback" not in everything and RAISED not in everything
    assert "RuntimeError" not in everything
    assert "accepted patch" not in captured.out and "unverified suggestion" not in captured.out
    assert captured.err == ""


def test_with_a_sandbox_port_that_answers_the_same_run_shows_the_accepted_patch(
    clone: Clone,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    llm = _ByPurpose(_route_patch(clone, tmp_path, capsys))
    passing = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=True)
    sandbox = FakePatchSandbox(passing)
    _make_eligible(monkeypatch)
    args = _args("--event", _clone_event(tmp_path, clone), "--repo-dir", str(clone.path))

    assert _run(args, skeleton_ports(llm=llm, sandbox=sandbox)) == 0

    out = capsys.readouterr().out
    assert len(sandbox.requests) == 1
    assert "- accepted patch, written by the model, release `agent`" in out
    assert _last_line(out) == "conclusion: failure", "a patch changes no resolution"

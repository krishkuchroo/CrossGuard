"""``local_clone`` against hostile repositories, every change status and every failure path.

Every repository is built in a temporary directory with fixed author data and
no global git configuration. Where a test needs a tree git would not write
from a work tree as it is (attributes that rewrite bytes, two names that
differ only in case, a submodule entry), the blobs are stored with
``hash-object --no-filters`` and the tree is built with ``update-index
--cacheinfo``. No scanner runs: a scripted runner answers every tool call.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from crossguard_contracts import Conclusion, FindingKind, Novelty, Resolution, RunRecord
from crossguard_pipeline import (
    TOOL_PINS,
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    RunResult,
    ScanConfig,
    ToolCall,
    run_review,
)
from crossguard_pipeline.local_clone import (
    MAX_COMMIT_MESSAGES,
    CloneError,
    local_clone,
    parse_changed_files,
    parse_messages,
)
from crossguard_pipeline.scanning.fs import validate_repo_path
from crossguard_testkit import skeleton_ports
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
BASE = {
    MANIFEST_PATH: MANIFEST,
    "zzapp/auth/deps.py": DEPS,
    "zzapp/main.py": MAIN,
    ADMIN_PATH: ADMIN,
}
HEAD_MESSAGE = "add the audit route"
ORIGIN_MAIN = "refs/remotes/origin/main"

LEVELS = 60
NESTED = "x: &x aaaaaaaaaa\nl0: &l0 [*x, *x]\n" + "".join(
    f"l{i}: &l{i} [*l{i - 1}, *l{i - 1}]\n" for i in range(1, LEVELS)
)
BAD_MANIFESTS = {
    "bool": "a: !!bool nope\n",
    "timestamp": "version: !!timestamp nope\n",
    "aliases": f"{NESTED}gate: {{mode: *l{LEVELS - 1}}}\n",
}


def _git(
    cwd: Path, *args: str, stdin: bytes | None = None, env: Mapping[str, str] | None = None
) -> str:
    """Run git in a test repository with fixed author data and no outside configuration."""
    home = cwd.parent / "git-home"
    home.mkdir(exist_ok=True)
    full_env = {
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
        **(env or {}),
    }
    done = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=full_env,
        input=stdin,
        stdin=subprocess.DEVNULL if stdin is None else None,
        capture_output=True,
        check=True,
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


def _blob_id(data: bytes, algorithm: str = "sha1") -> str:
    """The id git gives a blob, computed here and not asked of git."""
    return hashlib.new(algorithm, b"blob %d\x00" % len(data) + data).hexdigest()


def _commit_entries(
    repo: Path, parent: str, blobs: dict[str, bytes], links: dict[str, str], message: str
) -> str:
    """A child of ``parent`` whose tree adds ``blobs`` byte for byte and ``links``
    as submodule entries, built in the index without the work tree."""
    _git(repo, "read-tree", parent)
    entries: list[str] = []
    for path, data in blobs.items():
        _git(repo, "hash-object", "-w", "--no-filters", "--stdin", stdin=data)
        entries += ["--cacheinfo", f"100644,{_blob_id(data)},{path}"]
    for path, commit in links.items():
        entries += ["--cacheinfo", f"160000,{commit},{path}"]
    _git(repo, "update-index", "--add", *entries)
    tree = _git(repo, "write-tree")
    return _git(repo, "commit-tree", tree, "-p", parent, "-m", message)


@dataclass(frozen=True)
class Clone:
    path: Path
    fork_point: str
    default: str
    head: str


def _clone(
    parent: Path,
    *,
    default_moves_on: bool = False,
    object_format: str = "sha1",
    base_files: dict[str, str] | None = None,
) -> Clone:
    repo = parent / "clone"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main", f"--object-format={object_format}")
    fork_point = _commit(repo, {**BASE, **(base_files or {})}, "the guarded application")
    _git(repo, "checkout", "-q", "-b", "feature")
    head = _commit(repo, {ADMIN_PATH: UNGUARDED}, HEAD_MESSAGE)
    default = fork_point
    if default_moves_on:
        _git(repo, "checkout", "-q", "main")
        default = _commit(repo, {"README.md": "the ledger\n"}, "describe the project")
    _git(repo, "update-ref", ORIGIN_MAIN, default)
    _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", ORIGIN_MAIN)
    return Clone(path=repo, fork_point=fork_point, default=default, head=head)


def _pr(head: str, base: str) -> PullRequestRef:
    payload: dict[str, Any] = dict(load_webhook())
    payload["pull_request"]["head"]["sha"] = head
    payload["pull_request"]["base"]["sha"] = base
    return PullRequestRef.from_pull_request_event(payload)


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


def _review(ctx: ReviewContext) -> RunRecord:
    config = ScanConfig(runner=_scripted, semgrep_rule_dirs=())
    return run_review(ctx, skeleton_ports(), scan_config=config).record


def _rows(record: RunRecord, kind: FindingKind) -> list[tuple[str, str, Resolution | None]]:
    """Rule id, deciding row and resolution of every new finding of ``kind``."""
    rows = {d.subject.id: d.rule_id for d in record.decisions}
    return [
        (f.rule_id, rows[f.finding_id], f.resolution)
        for f in record.findings
        if f.kind is kind and f.novelty is Novelty.NEW
    ]


@pytest.fixture
def driver_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the driver and the scan stage make their temporary directories."""
    root = tmp_path / "driver-tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


@pytest.fixture(scope="module")
def plain(tmp_path_factory: pytest.TempPathFactory) -> Clone:
    """One clone shared by the tests that only read it. Besides the usual refs it
    has a branch pushed as ``origin/main`` at another commit, a tag called
    ``refs/remotes/origin/gone``, a tag ``v1`` and a branch with its own history."""
    clone = _clone(tmp_path_factory.mktemp("plain"))
    _git(clone.path, "update-ref", "refs/remotes/origin/origin/main", clone.head)
    _git(clone.path, "tag", "refs/remotes/origin/gone", clone.fork_point)
    _git(clone.path, "tag", "v1", clone.fork_point)
    _git(clone.path, "checkout", "-q", "--orphan", "other")
    _commit(clone.path, {"other.txt": "another history\n"}, "start again")
    return clone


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


def _files(root: Path | None) -> dict[str, bytes]:
    assert root is not None
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def _portable(ctx: ReviewContext) -> tuple[object, ...]:
    """What a context holds apart from commit ids and directory names."""
    return (
        ctx.changed_files,
        ctx.commit_messages,
        ctx.manifest,
        _files(ctx.head_dir),
        _files(ctx.merge_base_dir),
        _files(ctx.default_branch_dir),
        ctx.merge_base_dir == ctx.default_branch_dir,
    )


def _subcommand(argv: list[str]) -> str:
    position = 1
    while argv[position] in ("-C", "-c"):
        position += 2
    while argv[position].startswith("--"):
        position += 1
    return argv[position]


def _script(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


# --- hostile repositories ------------------------------------------------------

ATTRIBUTES = b"""crlf.txt text eol=crlf
wide.txt text working-tree-encoding=UTF-16LE
ident.txt ident
filtered.txt filter=evil
"""
HOSTILE_BLOBS = {
    ".gitattributes": ATTRIBUTES,
    "crlf.txt": b"one\ntwo\n",
    "wide.txt": b"plain text\n",
    "ident.txt": b"$Id$\n",
    "filtered.txt": b"as committed\n",
}


def test_attributes_filters_hooks_and_replace_refs_change_no_written_byte(
    tmp_path: Path, driver_tmp: Path
) -> None:
    clone = _clone(tmp_path)
    repo = clone.path
    head = _commit_entries(repo, clone.fork_point, HOSTILE_BLOBS, {}, "attributes of every kind")
    marker = tmp_path / "marker"
    evil = _script(tmp_path / "evil.sh", f"#!/bin/sh\necho ran >> '{marker}'\ncat\n")
    hostile_attributes = b"* text eol=crlf\n*.txt filter=evil ident\n*.py filter=evil\n"
    (tmp_path / "attributes").write_bytes(hostile_attributes)
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_bytes(hostile_attributes)
    _git(repo, "replace", head, clone.fork_point)
    for key, value in {
        "core.attributesFile": str(tmp_path / "attributes"),
        "filter.evil.smudge": str(evil),
        "filter.evil.clean": str(evil),
        "filter.evil.required": "true",
        "diff.external": str(evil),
        "core.fsmonitor": str(evil),
    }.items():
        _git(repo, "config", key, value)
    hooks = repo / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    for name in ("post-checkout", "post-index-change", "reference-transaction", "pre-auto-gc"):
        _script(hooks / name, f"#!/bin/sh\necho ran >> '{marker}'\n")

    # Without the driver's measures this configuration does change bytes and run a program.
    naive = tmp_path / "naive"
    private_index = {"GIT_INDEX_FILE": str(tmp_path / "naive-index"), "GIT_NO_REPLACE_OBJECTS": "1"}
    _git(repo, "read-tree", head, env=private_index)
    _git(repo, "checkout-index", "-a", f"--prefix={naive}/", env=private_index)
    assert (naive / "crlf.txt").read_bytes() == b"one\r\ntwo\r\n"
    assert marker.exists()
    marker.unlink()
    before = _listing(repo)

    with local_clone(repo, _pr(head, clone.fork_point)) as ctx:
        assert ctx.head_dir is not None
        written = _files(ctx.head_dir)
        assert {p: _blob_id(data) for p, data in written.items() if p in HOSTILE_BLOBS} == {
            p: _blob_id(data) for p, data in HOSTILE_BLOBS.items()
        }
        assert written[ADMIN_PATH] == ADMIN.encode()
        assert {c.path for c in ctx.changed_files} == set(HOSTILE_BLOBS)
        assert all(c.status == "added" for c in ctx.changed_files)

    assert not marker.exists()
    assert _listing(repo) == before
    assert list(driver_tmp.iterdir()) == []


def test_a_partial_clone_with_a_missing_commit_fetches_nothing(
    tmp_path: Path, driver_tmp: Path
) -> None:
    clone = _clone(tmp_path)
    repo = clone.path
    marker = tmp_path / "marker"
    fetcher = _script(tmp_path / "ssh.sh", f"#!/bin/sh\necho ran >> '{marker}'\nexit 1\n")
    missing = "1234567890" * 4
    (repo / ".git" / "refs" / "remotes" / "origin" / "main").write_text(missing + "\n")
    for key, value in {
        "core.repositoryformatversion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.url": "ssh://example.invalid/repo.git",
        "remote.origin.promisor": "true",
        "remote.origin.partialclonefilter": "blob:none",
        "core.sshCommand": str(fetcher),
    }.items():
        _git(repo, "config", key, value)

    # git's own way to look at that commit starts the program the clone names.
    with pytest.raises(subprocess.CalledProcessError):
        _git(repo, "cat-file", "-t", missing)
    assert marker.exists()
    marker.unlink()
    before = _listing(repo)

    with (
        pytest.raises(CloneError) as caught,
        local_clone(repo, _pr(clone.head, clone.fork_point)),
    ):
        pytest.fail("the block must not run")

    assert missing not in str(caught.value)
    assert not marker.exists()
    assert _listing(repo) == before
    assert list(driver_tmp.iterdir()) == []


# --- which ref is the default branch ---------------------------------------------


def test_a_name_that_fits_two_remote_branches_needs_the_full_name(
    plain: Clone, driver_tmp: Path
) -> None:
    pr = _pr(plain.head, plain.fork_point)
    with (
        pytest.raises(CloneError, match="full ref name"),
        local_clone(plain.path, pr, default_branch="origin/main"),
    ):
        pytest.fail("the block must not run")
    with local_clone(plain.path, pr, default_branch=ORIGIN_MAIN) as ctx:
        assert _files(ctx.default_branch_dir)[ADMIN_PATH] == ADMIN.encode()
    with local_clone(plain.path, pr, default_branch="refs/remotes/origin/origin/main") as ctx:
        assert _files(ctx.default_branch_dir)[ADMIN_PATH] == UNGUARDED.encode()


@pytest.mark.parametrize(
    "named",
    [
        "refs/remotes/origin/gone",
        "refs/tags/v1",
        "v1",
        "the-fork-point",
        "ma*",
        "refs/heads/ma*",
        "refs/remotes/origin",
        "refs/remotes/origin/",
        "refs/remotes/",
        "",
        "main\n",
        "ma\x00in",
        "main\ud800",
        "no-such-branch",
    ],
)
def test_a_value_that_names_no_branch_is_an_unknown_default_branch(
    plain: Clone, driver_tmp: Path, named: str
) -> None:
    value = plain.fork_point if named == "the-fork-point" else named
    pr = _pr(plain.head, plain.fork_point)
    with (
        pytest.raises(CloneError, match="not a branch of the clone"),
        local_clone(plain.path, pr, default_branch=value),
    ):
        pytest.fail("the block must not run")
    assert list(driver_tmp.iterdir()) == []


# --- the manifest of the default branch -------------------------------------------


@pytest.fixture(scope="module")
def manifests(tmp_path_factory: pytest.TempPathFactory) -> tuple[Clone, dict[str, str]]:
    """A clone with one commit per unusable manifest text, each also a branch of origin."""
    clone = _clone(tmp_path_factory.mktemp("manifests"))
    commits: dict[str, str] = {}
    for name, text in BAD_MANIFESTS.items():
        _git(clone.path, "checkout", "-q", "-B", f"bad-{name}", clone.fork_point)
        commits[name] = _commit(clone.path, {MANIFEST_PATH: text}, f"manifest {name}")
        _git(clone.path, "update-ref", f"refs/remotes/origin/bad-{name}", commits[name])
    return clone, commits


@pytest.mark.parametrize("name", list(BAD_MANIFESTS))
def test_an_unusable_default_branch_manifest_is_invalid_and_the_run_fails(
    manifests: tuple[Clone, dict[str, str]], driver_tmp: Path, name: str
) -> None:
    clone, commits = manifests
    pr = _pr(commits[name], commits[name])
    with local_clone(clone.path, pr, default_branch=f"refs/remotes/origin/bad-{name}") as ctx:
        assert ctx.manifest is None
        assert ctx.changed_files == ()
        record = _review(ctx)
    assert record.published_conclusion is Conclusion.FAILURE
    assert _rows(record, FindingKind.MANIFEST_INVALID) == [
        ("manifest-invalid", "gate.manifest-invalid", Resolution.BLOCKING)
    ]


@pytest.mark.parametrize("name", list(BAD_MANIFESTS))
def test_an_unusable_head_manifest_is_a_loosening_and_no_exception(
    manifests: tuple[Clone, dict[str, str]], driver_tmp: Path, name: str
) -> None:
    clone, commits = manifests
    with local_clone(clone.path, _pr(commits[name], clone.fork_point)) as ctx:
        assert ctx.manifest is not None, "the default branch's manifest judges"
        assert ctx.changed_files == (ChangedFile(path=MANIFEST_PATH, status="modified"),)
        record = _review(ctx)
    assert _rows(record, FindingKind.MANIFEST_LOOSENED) == [
        ("manifest.document", "gate.protected-change", Resolution.NEEDS_PERSON)
    ]
    assert not _rows(record, FindingKind.MANIFEST_INVALID)


# --- what is written is what git stores --------------------------------------------


@pytest.fixture
def after_checkout(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[Any]]:
    """Runs the one function put into the list after each ``checkout-index``,
    with the directory that was written."""
    hook: list[Any] = []
    real_run = subprocess.run

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        done = cast("subprocess.CompletedProcess[bytes]", real_run(argv, **kwargs))
        if argv[0] == "git" and _subcommand(argv) == "checkout-index" and hook:
            prefix = next(part for part in argv if part.startswith("--prefix="))
            hook[0](Path(prefix.removeprefix("--prefix=")))
        return done

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", run)
        yield hook


def _alter(tree: Path) -> None:
    with (tree / "zzapp" / "main.py").open("ab") as handle:
        handle.write(b"\n")


def _remove(tree: Path) -> None:
    (tree / "zzapp" / "main.py").unlink()


def _swap_for_a_link(tree: Path) -> None:
    target = tree / "zzapp" / "main.py"
    kept = tree.parent / "kept-main.py"
    shutil.copyfile(target, kept)
    target.unlink()
    target.symlink_to(kept)


def _swap_a_directory_for_a_link(tree: Path) -> None:
    kept = tree.parent / "kept-zzapp"
    if kept.exists():
        shutil.rmtree(kept)
    shutil.move(tree / "zzapp", kept)
    (tree / "zzapp").symlink_to(kept)


@pytest.mark.parametrize(
    "change", [_alter, _remove, _swap_for_a_link, _swap_a_directory_for_a_link]
)
def test_a_file_that_differs_from_its_blob_ends_the_run(
    plain: Clone, driver_tmp: Path, after_checkout: list[Any], change: Any
) -> None:
    after_checkout.append(change)
    with (
        pytest.raises(CloneError, match="ls-tree"),
        local_clone(plain.path, _pr(plain.head, plain.fork_point), default_branch=ORIGIN_MAIN),
    ):
        pytest.fail("the block must not run")
    assert list(driver_tmp.iterdir()) == []


def test_two_names_that_differ_only_in_case(tmp_path: Path, driver_tmp: Path) -> None:
    probe = tmp_path / "CaseProbe"
    probe.write_text("x", encoding="utf-8")
    if not (tmp_path / "caseprobe").exists():
        pytest.skip("this file system keeps both names")
    clone = _clone(tmp_path)
    _git(clone.path, "config", "core.ignorecase", "false")
    blobs = {"Notes.txt": b"upper\n", "notes.txt": b"lower\n"}
    head = _commit_entries(clone.path, clone.fork_point, blobs, {}, "two names, one file")
    listed = _git(clone.path, "ls-tree", "-r", "--name-only", head).splitlines()
    assert {"Notes.txt", "notes.txt"} <= set(listed)

    with pytest.raises(CloneError), local_clone(clone.path, _pr(head, clone.fork_point)):
        pytest.fail("the block must not run")
    assert list(driver_tmp.iterdir()) == []


def test_a_new_submodule_is_an_added_entry_whatever_gitmodules_says(
    tmp_path: Path, driver_tmp: Path
) -> None:
    clone = _clone(tmp_path)
    gitmodules = b'[submodule "sub"]\n\tpath = sub\n\turl = ./elsewhere\n\tignore = all\n'
    head = _commit_entries(
        clone.path,
        clone.fork_point,
        {".gitmodules": gitmodules},
        {"sub": clone.fork_point},
        "vendor a module",
    )

    with local_clone(clone.path, _pr(head, clone.fork_point)) as ctx:
        assert ChangedFile(path="sub", status="added") in ctx.changed_files
        assert ctx.head_dir is not None
        assert (ctx.head_dir / "sub").is_dir() and not any((ctx.head_dir / "sub").iterdir())
        record = _review(ctx)

    assert record.published_conclusion is Conclusion.FAILURE
    assert ("submodule-or-directory", "gate.coverage-gap", Resolution.BLOCKING) in _rows(
        record, FindingKind.UNSCANNABLE_CONTENT
    )


def test_a_type_change_a_rename_a_deletion_and_an_executable_file(
    tmp_path: Path, driver_tmp: Path
) -> None:
    extra = {
        "old.txt": "moved as it is\n" * 4,
        "gone.txt": "to be deleted\n",
        "link.txt": "a file for now\n",
    }
    clone = _clone(tmp_path, base_files=extra)
    repo = clone.path
    _git(repo, "checkout", "-q", "--detach", clone.fork_point)
    _git(repo, "mv", "old.txt", "new.txt")
    _git(repo, "rm", "-q", "gone.txt")
    (repo / "link.txt").unlink()
    (repo / "link.txt").symlink_to("zzapp/main.py")
    _script(repo / "run.sh", "#!/bin/sh\nexit 0\n")
    head = _commit(repo, {}, "four kinds of change")

    with local_clone(repo, _pr(head, clone.fork_point)) as ctx:
        assert set(ctx.changed_files) == {
            ChangedFile(path="gone.txt", status="removed"),
            ChangedFile(path="link.txt", status="modified"),
            ChangedFile(path="new.txt", status="renamed", previous_path="old.txt"),
            ChangedFile(path="run.sh", status="added"),
        }
        assert ctx.head_dir is not None
        assert os.readlink(ctx.head_dir / "link.txt") == "zzapp/main.py"
        assert os.access(ctx.head_dir / "run.sh", os.X_OK)
        assert not (ctx.head_dir / "gone.txt").exists()
        assert ctx.merge_base_dir is not None
        assert (ctx.merge_base_dir / "gone.txt").read_text(encoding="utf-8") == extra["gone.txt"]


def test_the_change_list_parser() -> None:
    parsed = parse_changed_files(b"R100\x00a.txt\x00b.txt\x00T\x00c\x00")
    assert [(f.status, f.path, f.previous_path) for f in parsed] == [
        ("renamed", "b.txt", "a.txt"),
        ("modified", "c", None),
    ]
    assert parse_changed_files(b"") == ()
    assert parse_changed_files(b"A\x00x\x00M\x00y\x00D\x00z\x00R087\x00p\x00q\x00") == (
        ChangedFile(path="x", status="added"),
        ChangedFile(path="y", status="modified"),
        ChangedFile(path="z", status="removed"),
        ChangedFile(path="q", status="renamed", previous_path="p"),
    )


@pytest.mark.parametrize(
    "data",
    [
        b"X\x00a\x00",
        b"C100\x00a\x00b\x00",
        b"U\x00a\x00",
        b"R\x00a\x00b\x00",
        b"Rxx\x00a\x00b\x00",
        b"AM\x00a\x00",
        b"\x00a\x00",
        b"M\x00a",
        b"M\x00",
        b"M",
        b"M\x00\x00",
        b"R100\x00a\x00",
        b"R100\x00a\x00\x00",
        b"M\x00a\x00extra\x00",
    ],
)
def test_an_unknown_status_or_a_truncated_list_is_refused(data: bytes) -> None:
    with pytest.raises(CloneError, match="diff-tree"):
        parse_changed_files(data)


def test_a_path_that_is_not_utf8_keeps_its_bytes_as_an_escape() -> None:
    (changed,) = parse_changed_files(b"A\x00caf\xe9.py\x00")
    assert changed.path == "caf\\xe9.py"
    assert not validate_repo_path(changed.path), "the scan stage reports it under invalid-path"
    (renamed,) = parse_changed_files(b"R100\x00old\xff\x00new\x00")
    assert renamed.previous_path == "old\\xff"


# --- other kinds of repository ------------------------------------------------------


def test_a_sha256_repository_a_bare_clone_and_a_linked_worktree(
    tmp_path: Path, driver_tmp: Path
) -> None:
    ordinary = _clone(tmp_path, default_moves_on=True)
    pr = _pr(ordinary.head, ordinary.default)
    with local_clone(ordinary.path, pr) as ctx:
        expected = _portable(ctx)
        merge_base = ctx.merge_base_sha
    assert merge_base == ordinary.fork_point

    (tmp_path / "wide").mkdir()
    wide = _clone(tmp_path / "wide", default_moves_on=True, object_format="sha256")
    assert len(wide.head) == 64
    with local_clone(wide.path, _pr(wide.head, wide.default)) as ctx:
        assert _portable(ctx) == expected
        assert ctx.merge_base_sha == wide.fork_point

    bare = tmp_path / "bare.git"
    _git(ordinary.path, "clone", "-q", "--bare", str(ordinary.path), str(bare))
    assert not (bare / "refs" / "remotes").exists()
    with local_clone(bare, pr, default_branch="main") as ctx:
        assert _portable(ctx) == expected
        assert ctx.merge_base_sha == merge_base

    linked = tmp_path / "linked"
    _git(ordinary.path, "worktree", "add", "-q", "--detach", str(linked), ordinary.head)
    with local_clone(linked, pr) as ctx:
        assert _portable(ctx) == expected
        assert ctx.merge_base_sha == merge_base
    assert list(driver_tmp.iterdir()) == []


# --- commit messages -----------------------------------------------------------------


def test_at_most_a_hundred_messages_and_no_undecodable_one(
    tmp_path: Path, driver_tmp: Path
) -> None:
    clone = _clone(tmp_path)
    stamp = b"committer Test Author <author@example.invalid> 1767225600 +0000\n"
    stream = b""
    messages = [f"commit {n}".encode() for n in range(MAX_COMMIT_MESSAGES + 1)] + [b"caf\xe9"]
    for number, message in enumerate(messages):
        stream += b"commit refs/heads/many\n" + stamp
        stream += b"data %d\n%s\n" % (len(message), message)
        if number == 0:
            stream += b"from %s\n" % clone.fork_point.encode("ascii")
        stream += b"\n"
    _git(clone.path, "fast-import", "--quiet", stdin=stream)
    head = _git(clone.path, "rev-parse", "refs/heads/many")

    with local_clone(clone.path, _pr(head, clone.fork_point)) as ctx:
        assert len(ctx.commit_messages) == MAX_COMMIT_MESSAGES
        assert ctx.commit_messages[0] == "caf\ufffd"
        assert ctx.commit_messages[1] == f"commit {MAX_COMMIT_MESSAGES}"
        assert ctx.changed_files == ()


def test_the_message_parser() -> None:
    assert parse_messages(b"") == ()
    assert parse_messages(b"two\nbody line\n\x00\none\n\x00\n") == ("two\nbody line", "one")
    assert parse_messages(b"caf\xe9\n\x00\n") == ("caf\ufffd",)
    many = b"".join(b"m%d\n\x00\n" % n for n in range(MAX_COMMIT_MESSAGES + 5))
    assert len(parse_messages(many)) == MAX_COMMIT_MESSAGES


# --- every failure path ----------------------------------------------------------------


def _failure(
    driver_tmp: Path,
    repo_dir: Path,
    pr: PullRequestRef,
    *,
    default_branch: str | None = ORIGIN_MAIN,
    timeout_s: float = 60.0,
) -> str:
    """The message of the ``CloneError`` this call ends in, after checking that it
    is one line with nothing of the repository in it and that nothing is left."""
    with (
        pytest.raises(CloneError) as caught,
        local_clone(repo_dir, pr, default_branch=default_branch, timeout_s=timeout_s),
    ):
        pytest.fail("the block must not run")
    message = str(caught.value)
    assert message and "\n" not in message
    foreign = [str(repo_dir), str(driver_tmp), pr.head_sha, pr.base_sha, "fatal", "usage:"]
    foreign.append(default_branch or "")
    for text in foreign:
        assert len(text) < 4 or text not in message
    assert list(driver_tmp.iterdir()) == []
    return message


def test_every_failure_has_its_own_fixed_line_and_leaves_nothing(
    plain: Clone, tmp_path: Path, driver_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, head, base = plain.path, plain.head, plain.fork_point
    tree = _git(repo, "rev-parse", f"{head}^{{tree}}")
    other = _git(repo, "rev-parse", "refs/heads/other")
    empty = tmp_path / "not-a-repository"
    empty.mkdir()
    real_git = shutil.which("git")
    assert real_git is not None
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    messages = {
        "not a repository": _failure(driver_tmp, empty, _pr(head, base)),
        "a commit the clone does not hold": _failure(driver_tmp, repo, _pr("ab" * 20, base)),
        "a tree": _failure(driver_tmp, repo, _pr(tree, base)),
        "no merge base": _failure(driver_tmp, repo, _pr(head, other)),
        "an unknown default branch": _failure(
            driver_tmp, repo, _pr(head, base), default_branch="no-such-branch"
        ),
        "a default branch that starts with a dash": _failure(
            driver_tmp, repo, _pr(head, base), default_branch="--upload-pack=x"
        ),
    }
    bad_ids = {
        _failure(driver_tmp, repo, _pr(bad, base))
        for bad in (head.upper(), head[:39], "-" + head[1:], head + "0" * 24, head + "\n", "")
    }
    assert len(bad_ids) == 1
    messages["an id that is not one"] = bad_ids.pop()
    assert "base" in _failure(driver_tmp, repo, _pr(head, base[:12]))

    with monkeypatch.context() as patch:
        patch.setenv("PATH", str(bin_dir))
        messages["git not on PATH"] = _failure(driver_tmp, repo, _pr(head, base))
    with monkeypatch.context() as patch:
        _script(bin_dir / "git", "#!/bin/sh\nexec /bin/sleep 20\n")
        patch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        messages["a git process past the timeout"] = _failure(
            driver_tmp, repo, _pr(head, base), timeout_s=0.3
        )
    with monkeypatch.context() as patch:
        old = (
            '#!/bin/sh\nfor a in "$@"; do\n  case "$a" in --attr-source=*) exit 129;; esac\ndone\n'
            f'exec "{real_git}" "$@"\n'
        )
        _script(bin_dir / "git", old)
        patch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        messages["a git without --attr-source"] = _failure(driver_tmp, repo, _pr(head, base))

    assert len(set(messages.values())) == len(messages), messages
    assert "current user owns" in messages["not a repository"]
    assert "deepen" not in messages["no merge base"]
    assert "fetch" in messages["a commit the clone does not hold"]
    assert "--default-branch" in messages["an unknown default branch"]
    assert "2.41" in messages["a git without --attr-source"]
    assert "PATH" in messages["git not on PATH"]
    for name in ("a tree", "no merge base", "a git process past the timeout"):
        assert "git " in messages[name], "the message names the subcommand"


def test_a_shallow_clone_without_the_merge_base_asks_to_deepen(
    tmp_path: Path, driver_tmp: Path
) -> None:
    upstream = _clone(tmp_path, default_moves_on=True)
    shallow = tmp_path / "shallow"
    url = f"file://{upstream.path}"
    _git(upstream.path, "clone", "-q", "--depth", "1", "--no-single-branch", url, str(shallow))
    with pytest.raises(subprocess.CalledProcessError):
        _git(shallow, "cat-file", "-e", upstream.fork_point)

    message = _failure(
        driver_tmp, shallow, _pr(upstream.head, upstream.default), default_branch=None
    )
    assert "deepen" in message and "merge-base" in message


def test_an_os_error_while_building_is_a_clone_error(
    plain: Clone, driver_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pr = _pr(plain.head, plain.fork_point)

    def no_directory(*args: object, **kwargs: object) -> str:
        raise OSError(28, "No space left on device", "/secret/place")

    with monkeypatch.context() as patch:
        patch.setattr(tempfile, "mkdtemp", no_directory)
        with pytest.raises(CloneError) as caught, local_clone(plain.path, pr):
            pytest.fail("the block must not run")
    assert "/secret/place" not in str(caught.value) and "space" not in str(caught.value)

    real_write = Path.write_bytes

    def no_alternates(self: Path, data: bytes) -> int:
        if self.name == "alternates":
            raise OSError(28, "No space left on device", str(self))
        return real_write(self, data)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_bytes", no_alternates)
        message = _failure(driver_tmp, plain.path, pr)
    assert message == str(caught.value)


def test_what_the_block_raises_comes_out_untouched(plain: Clone, driver_tmp: Path) -> None:
    pr = _pr(plain.head, plain.fork_point)
    error = OSError("raised by the run")
    with pytest.raises(OSError) as caught, local_clone(plain.path, pr, default_branch=ORIGIN_MAIN):
        assert any(driver_tmp.iterdir())
        raise error
    assert caught.value is error
    assert list(driver_tmp.iterdir()) == []

    with (
        pytest.raises(KeyboardInterrupt),
        local_clone(plain.path, pr, default_branch=ORIGIN_MAIN),
    ):
        raise KeyboardInterrupt
    assert list(driver_tmp.iterdir()) == []


def test_an_interrupt_inside_a_git_call_stays_an_interrupt(
    plain: Clone, driver_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_run = subprocess.run
    seen: list[str] = []

    def interrupted(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen.append(_subcommand(argv))
        if seen[-1] == "merge-base":
            raise KeyboardInterrupt
        return cast("subprocess.CompletedProcess[bytes]", real_run(argv, **kwargs))

    monkeypatch.setattr(subprocess, "run", interrupted)
    with (
        pytest.raises(KeyboardInterrupt),
        local_clone(plain.path, _pr(plain.head, plain.fork_point), default_branch=ORIGIN_MAIN),
    ):
        pytest.fail("the block must not run")
    assert seen[-1] == "merge-base"
    assert list(driver_tmp.iterdir()) == []

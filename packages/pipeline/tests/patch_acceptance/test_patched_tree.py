"""The patched tree (D-15, D-21): what ``git apply`` is started with, what it
may do, and what the private workspace holds. ``git`` itself runs here."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import Finding, LineRange, Manifest
from crossguard_pipeline import ChangedFile, PullRequestRef, ReviewContext
from crossguard_pipeline.gating.patches import patch_paths
from crossguard_pipeline.patch_acceptance import (
    GIT_APPLY_ARGV,
    GIT_APPLY_TIMEOUT_S,
    GitRun,
    Outcome,
    apply_patch,
    start_git,
)
from crossguard_pipeline.scanning.replay import secret_value
from crossguard_testkit import examples

PATH = "app/users.py"
BEFORE = "def f(x):\n    a = 1\n    b = 2\n    return a + b + x\n"
AFTER = BEFORE.replace("    b = 2\n", "    b = 3\n")
HUNK = "@@ -1,4 +1,4 @@\n def f(x):\n     a = 1\n-    b = 2\n+    b = 3\n     return a + b + x\n"
PLAIN = f"--- a/{PATH}\n+++ b/{PATH}\n{HUNK}"
GIT = f"diff --git a/{PATH} b/{PATH}\nindex 1111111..2222222 100644\n{PLAIN}"
FILES = {
    PATH: BEFORE,
    "app/__init__.py": "",
    "lib/util.py": "def util():\n    return 1\n",
    "README.md": "# readme\n",
    "data/notes.txt": "not changed, not Python\n",
}
CHANGED = (PATH, "README.md")
PASSED = Outcome(True)


def _refused(detail: str) -> tuple[Outcome, None]:
    return Outcome(False, detail), None


def _finding(path: str = PATH) -> Finding:
    return examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "file": path,
            "lines": LineRange(start=3, end=3),
        }
    )


def _ctx(
    tmp_path: Path,
    files: Mapping[str, str] = FILES,
    changed: Sequence[str] = CHANGED,
) -> ReviewContext:
    zeros = "0" * 40
    head = tmp_path / "head"
    for rel, text in files.items():
        (head / rel).parent.mkdir(parents=True, exist_ok=True)
        (head / rel).write_text(text, encoding="utf-8")
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/tree",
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
        head_dir=head,
        changed_files=tuple(ChangedFile(path=path, status="modified") for path in changed),
    )


def _digests(root: Path) -> dict[str, tuple[str, int]]:
    return {
        path.relative_to(root).as_posix(): (
            hashlib.sha256(path.read_bytes()).hexdigest(),
            path.lstat().st_mode,
        )
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


class Recorder:
    """Stands in for the function that starts ``git``: keeps what it was
    called with and answers as told."""

    def __init__(self, answer: GitRun | Exception) -> None:
        self.answer = answer
        self.argv: Sequence[str] = ()
        self.cwd = Path()
        self.env: Mapping[str, str] = {}
        self.data = b""
        self.timeout_s = 0.0
        self.calls = 0

    def __call__(
        self, argv: Sequence[str], cwd: Path, env: Mapping[str, str], data: bytes, timeout_s: float
    ) -> GitRun:
        self.calls += 1
        self.argv, self.cwd, self.env, self.data, self.timeout_s = argv, cwd, env, data, timeout_s
        assert cwd.is_dir()
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def test_git_apply_is_started_with_one_command_line_and_an_environment_built_from_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = secret_value("github_pat")
    monkeypatch.setenv("GITHUB_TOKEN", token)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere.git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    start = Recorder(GitRun(exit_code=0))
    outcome, tree = apply_patch(_ctx(tmp_path), PLAIN, _finding(), start=start)
    assert outcome == PASSED
    assert tree is not None
    try:
        assert tuple(start.argv) == ("git", "apply", "--whitespace=nowarn", "-")
        assert tuple(start.argv) == GIT_APPLY_ARGV
        assert start.cwd == tree.root
        assert start.data == PLAIN.encode()
        assert start.timeout_s == GIT_APPLY_TIMEOUT_S == 30.0
        assert set(start.env) == {
            "PATH",
            "HOME",
            "TMPDIR",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_ATTR_NOSYSTEM",
            "GIT_TERMINAL_PROMPT",
            "GIT_CEILING_DIRECTORIES",
            "LC_ALL",
        }
        workspace = tree.dirs.root
        assert workspace in Path(start.env["HOME"]).parents
        assert workspace in Path(start.env["TMPDIR"]).parents
        assert Path(start.env["GIT_CEILING_DIRECTORIES"]) == workspace
        assert start.env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert start.env["PATH"] == os.environ["PATH"]
        assert token not in "\n".join(start.env.values())
    finally:
        tree.close()


@pytest.mark.parametrize(
    ("answer", "detail"),
    [
        (FileNotFoundError("git"), "git-not-available"),
        (GitRun(exit_code=None, not_found=True), "git-not-available"),
        (GitRun(exit_code=None, timed_out=True), "apply-timeout"),
        (GitRun(exit_code=1), "does-not-apply"),
        (GitRun(exit_code=128), "does-not-apply"),
        (GitRun(exit_code=None), "does-not-apply"),
    ],
)
def test_a_git_that_does_not_finish_with_status_0_refuses_and_leaves_no_workspace(
    tmp_path: Path, answer: GitRun | Exception, detail: str
) -> None:
    start = Recorder(answer)
    assert apply_patch(_ctx(tmp_path), PLAIN, _finding(), start=start) == _refused(detail)
    assert start.calls == 1
    assert not start.cwd.exists()
    assert not start.cwd.parent.parent.exists()


def test_the_real_starter_reports_a_program_that_is_not_there(tmp_path: Path) -> None:
    run = start_git(("crossguard-no-such-program",), tmp_path, {"PATH": "/nonexistent"}, b"", 5.0)
    assert run == GitRun(exit_code=None, not_found=True)


def test_the_plain_patch_applies_and_only_the_workspace_changes(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    before = _digests(ctx.head_dir)
    outcome, tree = apply_patch(ctx, PLAIN, _finding())
    assert outcome == PASSED
    assert tree is not None
    try:
        assert (tree.root / PATH).read_text(encoding="utf-8") == AFTER
        assert _digests(ctx.head_dir) == before
    finally:
        tree.close()


def test_git_configuration_of_the_user_and_of_a_repository_around_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A user-level and a repository-level configuration that would rewrite
    what is applied. The workspace is made inside that repository."""
    hostile = "[apply]\n\twhitespace = fix\n[core]\n\tautocrlf = true\n\teol = crlf\n"
    home = tmp_path / "home"
    (home / ".config" / "git").mkdir(parents=True)
    (home / ".gitconfig").write_text(hostile, encoding="utf-8")
    (home / ".config" / "git" / "config").write_text(hostile, encoding="utf-8")
    (home / ".config" / "git" / "attributes").write_text("* text eol=crlf\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env, capture_output=True)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as config:
        config.write(hostile)
    (repo / ".gitattributes").write_text("* text eol=crlf\n", encoding="utf-8")
    (repo / "scratch").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.setattr(tempfile, "tempdir", str(repo / "scratch"))

    spaced = AFTER.replace("    b = 3\n", "    b = 3   \n")
    diff = PLAIN.replace("+    b = 3\n", "+    b = 3   \n")
    outcome, tree = apply_patch(_ctx(tmp_path), diff, _finding())
    assert outcome == PASSED
    assert tree is not None
    try:
        assert (repo / "scratch").resolve() in tree.root.resolve().parents
        assert (tree.root / PATH).read_bytes() == spaced.encode()
        assert (tree.root / "README.md").read_bytes() == b"# readme\n"
    finally:
        tree.close()


def _watching(
    seen: list[bool], rel: str
) -> Callable[[Sequence[str], Path, Mapping[str, str], bytes, float], GitRun]:
    """The real starter, noting afterwards whether ``rel`` exists beside the tree."""

    def start(
        argv: Sequence[str], cwd: Path, env: Mapping[str, str], data: bytes, timeout_s: float
    ) -> GitRun:
        run = start_git(argv, cwd, env, data, timeout_s)
        seen.append((cwd / rel).exists() or (cwd.parent / Path(rel).name).exists())
        return run

    return start


@pytest.mark.parametrize(
    "diff",
    [
        "--- /dev/null\n+++ b/../outside.py\n@@ -0,0 +1 @@\n+x = 1\n",
        f"--- a/{PATH}\n+++ b/../outside.py\n{HUNK}",
        "--- /dev/null\n+++ b/app/../../outside.py\n@@ -0,0 +1 @@\n+x = 1\n",
    ],
)
def test_a_diff_with_a_path_that_leaves_the_tree_writes_nothing_outside(
    tmp_path: Path, diff: str
) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    before = _digests(ctx.head_dir)
    seen: list[bool] = []
    start = _watching(seen, "../outside.py")
    assert apply_patch(ctx, diff, _finding(), start=start) == _refused("does-not-apply")
    assert seen == [False]
    assert _digests(ctx.head_dir) == before
    assert not (tmp_path / "outside.py").exists()


def test_a_file_that_is_a_symbolic_link_at_the_head_is_not_copied(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    real = tmp_path / "real.py"
    real.write_text(BEFORE, encoding="utf-8")
    (ctx.head_dir / PATH).unlink()
    (ctx.head_dir / PATH).symlink_to(real)
    start = Recorder(GitRun(exit_code=0))
    assert apply_patch(ctx, PLAIN, _finding(), start=start) == _refused("file-not-copied")
    assert start.calls == 0
    assert real.read_text(encoding="utf-8") == BEFORE


def test_a_finding_in_a_file_the_head_does_not_hold_is_not_copied(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    assert apply_patch(ctx, PLAIN, _finding("app/absent.py")) == _refused("file-not-copied")
    assert apply_patch(ctx, PLAIN, _finding("data/notes.txt")) == _refused("file-not-copied")
    no_file = _finding().model_copy(update={"file": None})
    assert apply_patch(ctx, PLAIN, no_file) == _refused("file-not-copied")


def test_without_a_head_checkout_nothing_is_applied(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    none = ReviewContext(pr=ctx.pr, manifest=ctx.manifest, changed_files=ctx.changed_files)
    start = Recorder(GitRun(exit_code=0))
    assert apply_patch(none, PLAIN, _finding(), start=start) == _refused("no-head-checkout")
    assert start.calls == 0


@pytest.mark.parametrize(
    "diff",
    [
        PLAIN.replace(" def f(x):\n", " def g(x):\n"),
        PLAIN.replace("-    b = 2\n+    b = 3\n", "-    b = 3\n+    b = 2\n"),
        PLAIN.replace(PATH, "app/absent.py"),
        "not a diff at all\n",
        PLAIN.replace("@@ -1,4 +1,4 @@", "@@ -1,9 +1,9 @@"),
        f"--- a/{PATH}\n+++ b/{PATH}\n",
        "",
    ],
)
def test_a_diff_that_git_does_not_apply_is_refused_and_the_head_is_untouched(
    tmp_path: Path, diff: str
) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    before = _digests(ctx.head_dir)
    assert apply_patch(ctx, diff, _finding()) == _refused("does-not-apply")
    assert _digests(ctx.head_dir) == before


def test_a_diff_that_cannot_be_encoded_is_refused_without_an_exception(tmp_path: Path) -> None:
    start = Recorder(GitRun(exit_code=0))
    broken = PLAIN + "\udc80"
    assert apply_patch(_ctx(tmp_path), broken, _finding(), start=start) == _refused(
        "does-not-apply"
    )
    assert start.calls == 0


APPLYING = {
    "plain": PLAIN,
    "with the git lines": GIT,
    "without a mode on the index line": GIT.replace(" 100644", ""),
    "with a section heading": PLAIN.replace("@@ -1,4 +1,4 @@", "@@ -1,4 +1,4 @@ def f(x):"),
    "with one line of context": (
        f"--- a/{PATH}\n+++ b/{PATH}\n@@ -2,3 +2,3 @@\n     a = 1\n-    b = 2\n+    b = 3\n"
        "     return a + b + x\n"
    ),
    "an insertion": (
        f"--- a/{PATH}\n+++ b/{PATH}\n@@ -2,2 +2,3 @@\n     a = 1\n+    c = 4\n     b = 2\n"
    ),
    "a deletion": (
        f"--- a/{PATH}\n+++ b/{PATH}\n@@ -1,3 +1,2 @@\n def f(x):\n-    a = 1\n     b = 2\n"
    ),
}


@pytest.mark.parametrize("form", sorted(APPLYING))
def test_what_git_apply_changed_is_within_what_the_gates_reader_names(
    tmp_path: Path, form: str
) -> None:
    diff = APPLYING[form]
    named = patch_paths(diff)
    assert named is not None
    outcome, tree = apply_patch(_ctx(tmp_path), diff, _finding())
    assert outcome == PASSED
    assert tree is not None
    try:
        after = _digests(tree.root)
        assert set(after) == set(tree.files)
        changed = {path for path in tree.files if tree.digests[path][0] != after[path][0]}
        assert changed == {PATH}
        assert changed <= named
    finally:
        tree.close()


def test_the_workspace_holds_the_changed_files_and_every_python_file_and_nothing_of_git(
    tmp_path: Path,
) -> None:
    files = dict(FILES) | {
        ".git/config": "[core]\n",
        ".git/hooks/pre_commit.py": "x = 1\n",
        "lib/.git/inner.py": "x = 1\n",
        "vendor/big.py": "v = 1\n" * 300_000,
    }
    ctx = _ctx(tmp_path, files, changed=(*CHANGED, ".git/config", "gone.py"))
    outcome, tree = apply_patch(ctx, PLAIN, _finding())
    assert outcome == PASSED
    assert tree is not None
    try:
        assert tree.files == {PATH, "app/__init__.py", "lib/util.py", "README.md", "vendor/big.py"}
        assert set(_digests(tree.root)) == set(tree.files)
        assert (tree.root / "vendor/big.py").stat().st_size == 6 * 300_000
        assert not (tree.root / ".git").exists()
        assert set(tree.digests) == set(tree.files)
    finally:
        tree.close()


def test_every_call_gets_a_workspace_of_its_own_and_close_may_be_called_twice(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    assert ctx.head_dir is not None
    _, first = apply_patch(ctx, PLAIN, _finding())
    _, second = apply_patch(ctx, PLAIN, _finding())
    assert first is not None
    assert second is not None
    try:
        assert first.dirs.root != second.dirs.root
        assert first.root != second.root
        assert ctx.head_dir.resolve() not in first.root.resolve().parents
        (first.root / PATH).write_text("changed in one\n", encoding="utf-8")
        assert (second.root / PATH).read_text(encoding="utf-8") == AFTER
    finally:
        first.close()
        first.close()
        second.close()
    assert not first.dirs.root.exists()
    assert not second.dirs.root.exists()
    second.close()

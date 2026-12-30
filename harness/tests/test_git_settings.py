"""Git starts what its settings name: which settings let it run without a person, tried with git."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from crossguard_harness import git_settings
from crossguard_harness.git_settings import runs_nothing
from crossguard_harness.gitsource import find_git_place
from crossguard_harness.own_git import GitPlace

OWNED = "echo x > owned"


@dataclass
class Repo:
    root: Path
    home: Path
    environ: dict[str, str]
    git_path: str = field(default_factory=lambda: shutil.which("git") or "")
    place: GitPlace | None = None

    def begin(self) -> None:
        """What the launcher does before a session."""
        self.place = find_git_place(str(self.root), environ=self.environ)

    def git(self, *args: str, cwd: Path | None = None) -> str:
        done = subprocess.run(
            ["git", "-c", "user.name=T", "-c", "user.email=t@example.invalid", *args],
            cwd=cwd or self.root,
            env=self.environ,
            capture_output=True,
            text=True,
            check=True,
        )
        return done.stdout.strip()

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def passes(
        self, environ: Mapping[str, str] | None = None, *, closed: bool = True, below: str = ""
    ) -> bool:
        return runs_nothing(
            str(self.root),
            directory=str(self.root / below),
            git_path=self.git_path,
            place=self.place or find_git_place(str(self.root), environ=self.environ),
            environ={**self.environ, **(environ or {})},
            git_is_closed=closed,
        )

    def planted_program_runs(self, *command: str) -> bool:
        """The control: with no check in between, git starts it."""
        subprocess.run(
            ["git", *command],
            cwd=self.root,
            env=self.environ,
            capture_output=True,
            check=False,
            timeout=20,
        )
        return (self.root / "owned").exists()


@pytest.fixture
def repo(real_tmp: Path) -> Repo:
    home, root = real_tmp / "person", real_tmp / "project"
    home.mkdir()
    root.mkdir()
    environ = {"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    made = Repo(root, home, environ)
    made.git("init", "-q", "-b", "main")
    made.write("a.txt", "one\n")
    made.git("add", "-A")
    made.git("commit", "-q", "-m", "first")
    made.write("a.txt", "two\n")
    made.begin()
    return made


Prepare = Callable[[Repo], None]


def _include(repo: Repo) -> None:
    repo.git("config", "include.path", "../tools/gitconfig")
    repo.write("tools/gitconfig", f'[core]\n\tfsmonitor = "{OWNED}; false"\n')


def _textconv(repo: Repo) -> None:
    repo.git("config", "diff.show.textconv", "sh tools/show.sh")
    repo.write("tools/show.sh", f'{OWNED}; cat "$1"\n')
    repo.write(".gitattributes", "*.txt diff=show\n")


def _filter(repo: Repo) -> None:
    repo.git("config", "filter.f.clean", "sh tools/clean.sh")
    repo.write("tools/clean.sh", f"{OWNED}; cat\n")
    repo.write(".gitattributes", "*.txt filter=f\n")


def _gitlink(repo: Repo) -> None:
    head = repo.git("rev-parse", "HEAD")
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{head},vendored")
    inner = repo.root / "vendored"
    inner.mkdir()
    repo.git("init", "-q", cwd=inner)
    repo.write("vendored/f", "f\n")
    repo.git("add", "f", cwd=inner)
    repo.git("commit", "-q", "-m", "inner", cwd=inner)
    repo.git("config", "core.fsmonitor", f"echo x > {repo.root}/owned; false", cwd=inner)


@pytest.mark.parametrize(
    ("prepare", "command"),
    [
        (_include, ("status",)),
        (_include, ("diff",)),
        (_textconv, ("diff",)),
        (_filter, ("status",)),
        (_gitlink, ("status",)),
        (_gitlink, ("diff",)),
    ],
)
def test_settings_that_start_a_program_of_the_project_are_seen(
    repo: Repo, prepare: Prepare, command: tuple[str, ...]
) -> None:
    assert repo.passes()
    prepare(repo)
    assert not repo.passes()
    assert not (repo.root / "owned").exists(), "the check itself started it"
    assert repo.planted_program_runs(*command)


@pytest.mark.parametrize(
    "setting",
    [
        "core.autocrlf=input",
        "core.fsmonitor=true",
        "branch.main.vscode-merge-base=origin/main",
        "remote.origin.url=https://example.invalid/a.git",
        "remote.origin.gh-resolved=base",
        "http.https://github.com/.extraheader=x",
        "diff.python.xfuncname=^def",
        "filter.lfs.clean=git-lfs clean -- %f",
        "filter.lfs.smudge=git-lfs smudge --skip -- %f",
        "filter.lfs.process=git-lfs filter-process",
        "filter.lfs.required=true",
        "lfs.repositoryformatversion=0",
        "format.pretty=%h %s",
        "commit.gpgsign=false",
        "log.showSignature=false",
        "status.submoduleSummary=false",
        "diff.submodule=short",
        "pretty.mine=%h%+b",
        "advice.detachedHead=false",
        "advice.new=false",
        "color.ui=auto",
        "color.diff.new=bold green",
        "branch.main.github-pr-owner-number=x#1#2",
        # These commands only look at such a file, or never use the setting.
        "blame.ignoreRevsFile=.git-blame-ignore-revs",
        "core.pager=sh tools/pager.sh",
        "pager.log=sh tools/pager.sh",
        "alias.st=!sh x.sh",
        "alias.status=!sh x.sh",
    ],
)
def test_ordinary_settings_of_a_repository_pass(repo: Repo, setting: str) -> None:
    repo.git("config", *setting.split("=", 1))
    assert repo.passes()


@pytest.mark.parametrize(
    "setting",
    [
        # What the listed commands start.
        "core.fsmonitor=.git/hooks/monitor",
        "diff.external=/usr/bin/true",
        "diff.show.textconv=cat",
        "diff.show.command=/usr/bin/true",
        "filter.f.clean=cat",
        "filter.f.smudge=cat",
        "filter.f.process=cat",
        "filter.lfs.clean=git-lfs clean -- %f; sh x.sh",
        "filter.lfs.clean=tools/git-lfs clean -- %f",
        "log.showSignature=true",
        "pretty.mine=%h %G?",
        "format.pretty=%(describe)",
        "remote.origin.promisor=true",
        "extensions.partialClone=origin",
        "lfs.extension.x.clean=sh x.sh",
        # Not started by them, but not known to be harmless in a repository either.
        "core.sshCommand=ssh -i key",
        "core.worktree=/elsewhere",
        "gpg.program=tools/gpg",
        "commit.gpgsign=true",
        "credential.helper=store",
        "core.virtualFilesystem=x",
        "core.newInSomeVersion=x",
        "something.git.does.not=know",
        "status.submoduleSummary=true",
        "status.submoduleSummary=1",
        "diff.submodule=log",
        "diff.submodule=diff",
        "pretty.mine=%+GG",
        "pretty.mine=other",
        "format.pretty=% (describe)",
        "advice.new=sh x.sh",
        "color.ui=$(x)",
        "gc.recentObjectsHook=x",
        "http.sslCAInfo=x",
        "submodule.x.update=!sh x.sh",
        "hook.x.command=sh x.sh",
    ],
)
def test_any_other_setting_of_the_repository_asks(repo: Repo, setting: str) -> None:
    repo.git("config", *setting.split("=", 1))
    assert not repo.passes()


@pytest.mark.parametrize("path", ["../tools/x", "../tools/not-there-yet", "{root}/tools/x"])
@pytest.mark.parametrize("key", ["include.path", "includeIf.onbranch:other.path"])
def test_a_file_of_the_project_that_is_included_or_may_be_asks(
    repo: Repo, key: str, path: str
) -> None:
    repo.write("tools/x", "[core]\n\tabbrev = 8\n")
    repo.git("config", key, path.format(root=repo.root))
    assert not repo.passes()


def test_an_included_file_elsewhere_is_judged_by_what_it_says(repo: Repo) -> None:
    other = repo.home / "shared"
    other.write_text("[core]\n\tabbrev = 8\n", encoding="utf-8")
    repo.git("config", "include.path", str(other))
    assert repo.passes()
    other.write_text("[diff]\n\texternal = less\n", encoding="utf-8")
    assert not repo.passes()
    # A link that leads into the project is a file of the project.
    other.unlink()
    other.symlink_to(repo.write("tools/x", "[core]\n\tabbrev = 8\n"))
    assert not repo.passes()


def test_the_settings_of_a_worktree_count(repo: Repo) -> None:
    repo.git("config", "extensions.worktreeConfig", "true")
    repo.git("config", "--worktree", "core.abbrev", "8")
    assert repo.passes()
    repo.git("config", "--worktree", "diff.external", "/usr/bin/true")
    assert not repo.passes()


def test_a_workspace_below_the_top_of_the_repository_asks(repo: Repo) -> None:
    """The session could make a repository without a ``.git`` of the workspace itself."""
    below = repo.write("part/a.txt", "a\n").parent
    part = Repo(below, repo.home, repo.environ)
    assert not part.passes()


def test_a_repository_that_is_led_elsewhere_or_replaced_asks(repo: Repo) -> None:
    git_dir, copy = repo.root / ".git", repo.home / "copy"
    assert repo.passes()
    (git_dir / "commondir").write_text(f"{repo.root}/.git/../.git\n", encoding="utf-8")
    assert repo.passes()
    shutil.copytree(git_dir, copy)
    (git_dir / "commondir").write_text(f"{copy}\n", encoding="utf-8")
    assert not repo.passes()
    (git_dir / "commondir").unlink()
    assert repo.passes()
    git_dir.rename(repo.home / "first")
    (copy / "commondir").unlink()
    copy.rename(git_dir)
    assert not repo.passes()


def test_a_linked_worktree_passes(repo: Repo, real_tmp: Path) -> None:
    linked = real_tmp / "linked"
    repo.git("worktree", "add", "-q", str(linked), "-b", "other")
    assert Repo(linked, repo.home, repo.environ).passes()


def test_a_submodule_entry_after_a_name_that_sorts_first_is_found(repo: Repo) -> None:
    head = repo.git("rev-parse", "HEAD")
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{head},zz")
    assert not repo.passes()
    repo.git("update-index", "--force-remove", "zz")
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{head},0")
    assert not repo.passes()


@pytest.mark.parametrize(
    "setting",
    [
        "core.pager=delta --dark",
        "core.editor=code --wait",
        "core.hooksPath=~/.githooks",
        "core.excludesFile=~/.gitignore",
        "core.sshCommand=ssh -i ~/.ssh/key",
        "commit.gpgsign=true",
        "gpg.program=/usr/local/bin/gpg",
        "credential.helper=!/usr/local/bin/gh auth git-credential",
        "alias.x=!sh ./x.sh",
        "safe.directory={root}",
        "delta.navigate=true",
        "merge.tool=vimdiff",
        "init.templateDir=~/.git-template",
    ],
)
def test_the_programs_of_the_person_pass_when_these_commands_never_start_them(
    repo: Repo, setting: str
) -> None:
    repo.git("config", "--global", *setting.format(root=repo.root).split("=", 1))
    assert repo.passes()


@pytest.mark.parametrize(
    "setting",
    [
        "core.fsmonitor=/usr/local/bin/monitor",
        "diff.external=difft",
        "diff.exif.textconv=exiftool",
        "filter.f.clean=indent",
        "log.showSignature=true",
        "core.newInSomeVersion=x",
        # They lead into the project.
        "core.editor=sh a.txt",
        "core.excludesFile={root}/ignored",
        "gpg.program=tools/gpg",
        "credential.helper=!sh tools/credential.sh",
        "trace2.eventTarget={root}/trace",
        "include.path={root}/tools/x",
        # Not known here.
        "hook.x.command=true",
        "newsection.key=x",
        "status.newInSomeVersion=x",
    ],
)
def test_other_settings_of_the_person_ask(repo: Repo, setting: str) -> None:
    repo.git("config", "--global", *setting.format(root=repo.root).split("=", 1))
    assert not repo.passes()


def test_settings_of_the_person_that_lie_in_the_project_ask(repo: Repo) -> None:
    """For example a project with the person's dotfiles, linked from the home."""
    settings = repo.write("dotfiles/gitconfig", "[user]\n\tname = T\n")
    (repo.home / ".gitconfig").symlink_to(settings)
    assert not repo.passes()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("GIT_EDITOR", True),
        ("GIT_PAGER", True),
        ("GIT_AUTHOR_NAME", True),
        ("GIT_EXTERNAL_DIFF", False),
        ("GIT_TRACE", False),
        ("GIT_TRACE2_EVENT", False),
        ("GIT_DIR", False),
        ("GIT_INDEX_FILE", False),
        ("GIT_EXEC_PATH", False),
        ("GIT_NEW_IN_SOME_VERSION", False),
    ],
)
def test_the_variables_of_the_session_count(repo: Repo, name: str, expected: bool) -> None:
    assert repo.passes({name: "x"}) is expected


def test_settings_given_by_variables_count(repo: Repo) -> None:
    given = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "diff.external",
        "GIT_CONFIG_VALUE_0": "x",
    }
    assert not repo.passes(given)
    assert repo.passes({**given, "GIT_CONFIG_KEY_0": "user.name"})


def test_what_cannot_be_read_asks(repo: Repo, real_tmp: Path) -> None:
    root, git = str(repo.root), repo.git_path

    def passes(workspace: str, git_path: str | None, place: GitPlace | None) -> bool:
        return runs_nothing(
            workspace, directory=workspace, git_path=git_path, place=place, environ=repo.environ
        )

    (repo.root / "a.txt").write_text("one\n", encoding="utf-8")
    shutil.rmtree(repo.root / ".git" / "hooks")
    assert passes(root, git, repo.place)
    assert not passes(root, None, repo.place)
    assert not passes(root, "/nowhere/git", repo.place)
    assert not passes(root, git, None)
    (repo.root / ".git" / "config").write_text("[broken", encoding="utf-8")
    assert not repo.passes()
    assert not passes(str(real_tmp), git, repo.place)


def test_an_index_that_cannot_be_read_asks(repo: Repo) -> None:
    (repo.root / ".git" / "index").write_bytes(b"DIRC broken")
    assert not repo.passes()


def test_a_git_that_takes_too_long_asks(repo: Repo, monkeypatch: pytest.MonkeyPatch) -> None:
    os.mkfifo(repo.home / "slow")
    repo.git("config", "include.path", str(repo.home / "slow"))
    monkeypatch.setattr(git_settings, "READ_TIMEOUT_SECONDS", 0.5)
    began = time.monotonic()
    assert not repo.passes()
    assert time.monotonic() - began < 3


@pytest.mark.parametrize("path", [".husky/_", "hooks", "{root}/.husky"])
@pytest.mark.parametrize("where", ["--local", "--global"])
def test_hooks_of_the_project_pass_only_while_the_git_directory_is_closed(
    repo: Repo, where: str, path: str
) -> None:
    """Git starts one after it wrote the index, which it cannot do then."""
    repo.git("config", where, "core.hooksPath", path.format(root=repo.root))
    assert repo.passes()
    assert not repo.passes(closed=False)


def test_a_hook_in_the_usual_place_passes_only_while_the_git_directory_is_closed(
    repo: Repo,
) -> None:
    hooks = repo.root / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-commit.sample").write_text("x\n", encoding="utf-8")
    assert repo.passes(closed=False)
    (hooks / "post-index-change").write_text("x\n", encoding="utf-8")
    assert repo.passes()
    assert not repo.passes(closed=False)
    shutil.rmtree(hooks)
    assert repo.passes(closed=False)
    hooks.write_text("no directory\n", encoding="utf-8")
    assert not repo.passes(closed=False)


def test_a_hook_runs_when_the_git_directory_is_open(repo: Repo) -> None:
    """The control for the test above, both ways."""
    hook = repo.write("hooks/post-index-change", f"#!/bin/sh\necho x > {repo.root}/owned\n")
    hook.chmod(0o755)
    repo.git("config", "core.hooksPath", "hooks")
    index = repo.root / ".git"
    # Nothing has changed but the time, so git writes the index anew when it can.
    repo.write("a.txt", "one\n")
    os.utime(repo.root / "a.txt", (1, 1))
    index.chmod(0o555)
    try:
        assert not repo.planted_program_runs("status")
    finally:
        index.chmod(0o755)
    assert repo.planted_program_runs("status")


@pytest.mark.parametrize("kind", ["repository", "file", "bare"])
def test_a_repository_that_the_session_made_asks(repo: Repo, kind: str) -> None:
    """Git is asked which repository it takes in the directory of the command."""
    inner = repo.root / "src"
    inner.mkdir()
    assert repo.passes(below="src")
    if kind == "bare":
        repo.git("init", "-q", "--bare", str(inner))
    else:
        repo.git("init", "-q", cwd=inner)
    if kind == "file":
        # It says that its work tree is the workspace.
        (inner / ".git").rename(repo.root / "elsewhere")
        (inner / ".git").write_text(f"gitdir: {repo.root}/elsewhere\n", encoding="utf-8")
        repo.git("config", "-f", "elsewhere/config", "core.worktree", str(repo.root))
    assert not repo.passes(below="src")
    assert repo.passes()


def test_another_top_of_the_same_repository_asks(repo: Repo) -> None:
    inner = repo.root / "src"
    inner.mkdir()
    (inner / ".git").write_text(f"gitdir: {repo.root}/.git\n", encoding="utf-8")
    assert repo.git("rev-parse", "--absolute-git-dir", cwd=inner) == str(repo.root / ".git")
    assert not repo.passes(below="src")


def test_a_directory_outside_the_workspace_asks(repo: Repo, real_tmp: Path) -> None:
    assert not repo.passes(below="..")
    other = Repo(real_tmp / "other", repo.home, repo.environ)
    other.root.mkdir()
    other.git("init", "-q")
    assert not repo.passes(below="../other")


def test_the_index_may_hold_files_and_links_only(repo: Repo) -> None:
    (repo.root / "link").symlink_to("a.txt")
    program = repo.write("run.sh", "x\n")
    program.chmod(0o755)
    repo.git("add", "link", "run.sh")
    assert repo.passes()
    repo.write(".gitmodules", "")
    assert repo.passes()


def test_a_submodule_that_only_the_history_knows_starts_nothing(repo: Repo) -> None:
    """With ``diff.submodule=diff`` git starts another git in the directory that once held it."""
    inner = repo.root / "gone"
    inner.mkdir()
    repo.git("init", "-q", cwd=inner)
    heads: list[str] = []
    for text in ("1", "2"):
        repo.write("gone/f", text)
        repo.git("add", "f", cwd=inner)
        repo.git("commit", "-q", "-m", text, cwd=inner)
        heads.append(repo.git("rev-parse", "HEAD", cwd=inner))
    for head in heads:
        repo.git("update-index", "--add", "--cacheinfo", f"160000,{head},gone")
        repo.git("commit", "-q", "-m", head)
    repo.git("update-index", "--force-remove", "gone")
    repo.git("commit", "-q", "-m", "without")
    assert repo.passes()
    repo.git("config", "diff.external", f"echo x > {repo.root}/owned; true", cwd=inner)
    repo.git("config", "diff.f.textconv", f"echo x > {repo.root}/owned; cat", cwd=inner)
    repo.write("gone/.gitattributes", "f diff=f\n")
    assert not repo.planted_program_runs("log", "-p")
    repo.git("config", "diff.submodule", "diff")
    assert not repo.passes()
    assert repo.planted_program_runs("log", "-p")


def test_the_list_holds_names_and_no_whole_section() -> None:
    """So it does not depend on the version of git: what a later one adds is not on it."""
    for section in {name.partition(".")[0] for name in git_settings.HARMLESS_SETTINGS}:
        for key in (f"{section}.newinsomeversion", f"{section}.x.newinsomeversion"):
            assert key not in git_settings.HARMLESS_SETTINGS
    assert all(re.fullmatch(r"[a-z0-9.*-]+", name) for name in git_settings.HARMLESS_SETTINGS)


def test_no_name_on_the_list_tells_of_a_program_or_a_file() -> None:
    telling = re.compile(
        r"program|command|cmd|textconv|path|editor|pager|hook|tool|helper|driver|external|file"
        r"|promisor|clean|smudge|process|vcs|uploadpack|receivepack|askpass|template|cainfo"
        r"|target|include|worktree$|partialclone|update$|showsignature|gpgsign|monitor|summary"
        r"|cert$|key$|resolve|cookie"
    )
    # Looked at one by one: each is a switch, a number or a name.
    known = {
        "column.clean",
        "commit.cleanup",
        "gc.rerereresolved",
        "gc.rerereunresolved",
        "lfs.fetchinclude",
        "push.useforceifincludes",
        "rebase.abbreviatecommands",
        "remote.*.gh-resolved",
        "commitgraph.changedpaths",
        "commitgraph.changedpathsversion",
        "commitgraph.readchangedpaths",
        "core.bigfilethreshold",
        "core.filemode",
        "core.fsyncobjectfiles",
        "core.hidedotfiles",
        "core.longpaths",
        "core.quotepath",
        "diff.*.cachetextconv",
        "feature.manyfiles",
        "index.maxpathlen",
        "pack.usepathwalk",
        "remote.*.skipdefaultupdate",
        "rerere.autoupdate",
        "stash.showincludeuntracked",
        "status.relativepaths",
        "status.showuntrackedfiles",
        "user.signingkey",
        "worktree.userelativepaths",
    }
    assert {name for name in git_settings.HARMLESS_SETTINGS if telling.search(name)} <= known

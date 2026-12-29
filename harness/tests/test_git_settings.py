"""Git starts what its settings name: which settings let it run without a person, tried with git."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from crossguard_contracts import ArgLabel
from crossguard_harness import git_settings
from crossguard_harness.git_ops import GitRunner, GitToolError, fetch, outgoing
from crossguard_harness.git_settings import git_reader, read_settings, runs_nothing
from crossguard_harness.hook_config import HookConfig
from crossguard_harness.hook_input import git_status_labels

OWNED = "echo x > owned"
BOTH = {ArgLabel.UNTRACKED_FILE, ArgLabel.MODIFIED_FILE}


@dataclass
class Repo:
    root: Path
    home: Path
    environ: dict[str, str]
    git_path: str = field(default_factory=lambda: shutil.which("git") or "")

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

    def passes(self, **environ: str) -> bool:
        return runs_nothing(
            str(self.root), git_path=self.git_path, environ={**self.environ, **environ}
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

    def hook_config(self) -> HookConfig:
        return HookConfig(
            config_version=1,
            session_dir=str(self.home),
            workspace_root=str(self.root),
            profile="p",
            manifest_digest="0" * 64,
            socket_path="/unused",
            headless=False,
            git_path=self.git_path,
        )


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
        "core.hooksPath=.husky",
        "core.pager=sh tools/pager.sh",
        "core.sshCommand=ssh -i key",
        "core.worktree=/elsewhere",
        "pager.log=less",
        "gpg.program=tools/gpg",
        "commit.gpgsign=true",
        "alias.st=!sh x.sh",
        "credential.helper=store",
        "blame.ignoreRevsFile=.git-blame-ignore-revs",
        "core.virtualFilesystem=x",
        "core.newInSomeVersion=x",
        "something.git.does.not=know",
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
    other.write_text("[core]\n\tpager = less\n", encoding="utf-8")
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


def test_a_workspace_below_the_top_of_the_repository(repo: Repo) -> None:
    """What lies in the repository and not in the workspace cannot be written by the session."""
    below = repo.write("part/a.txt", "a\n").parent
    part = Repo(below, repo.home, repo.environ)
    assert part.passes()
    repo.write("shared", "[core]\n\tabbrev = 8\n")
    repo.git("config", "include.path", "../shared")
    assert part.passes()
    assert not repo.passes()
    repo.git("config", "include.path", "../part/settings")
    assert not part.passes()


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
        "core.hooksPath=.githooks",
        "core.hooksPath=hooks",
        "core.pager=./tools/pager",
        "core.pager={root}/tools/pager",
        "core.editor=sh a.txt",
        "core.excludesFile={root}/ignored",
        "gpg.program=tools/gpg",
        "credential.helper=!sh tools/credential.sh",
        "trace2.eventTarget={root}/trace",
        "include.path={root}/tools/x",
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
    assert repo.passes(**{name: "x"}) is expected


def test_settings_given_by_variables_count(repo: Repo) -> None:
    given = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "diff.external",
        "GIT_CONFIG_VALUE_0": "x",
    }
    assert not repo.passes(**given)
    assert repo.passes(**{**given, "GIT_CONFIG_KEY_0": "user.name"})


def test_what_cannot_be_read_asks(repo: Repo, real_tmp: Path) -> None:
    root = str(repo.root)
    assert not runs_nothing(root, git_path=None, environ=repo.environ)
    assert not runs_nothing(root, git_path="/nowhere/git", environ=repo.environ)
    (repo.root / ".git" / "config").write_text("[broken", encoding="utf-8")
    assert not repo.passes()
    assert not runs_nothing(str(real_tmp), git_path=repo.git_path, environ=repo.environ)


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


def test_no_setting_that_names_a_program_or_a_file_is_on_the_closed_list(repo: Repo) -> None:
    """Over every setting that this git knows, by the words in their names."""
    listed = repo.git("help", "--config").splitlines()
    keys = [re.sub(r"<[^>]*>", "x", line).replace("*", "x").lower() for line in listed]
    assert len(keys) > 500
    telling = re.compile(
        r"program|command|cmd|textconv|path|editor|pager|hook|tool|helper|driver|external|file"
        r"|proxy|promisor|clean|smudge|process|vcs|uploadpack|receivepack|askpass|template"
        r"|target|include|worktree$|partialclone|update$|showsignature|gpgsign|monitor"
    )
    harmless = {
        key
        for key in keys
        if telling.search(key) and git_settings._HARMLESS.fullmatch(key)  # pyright: ignore[reportPrivateUsage]
    }
    # Looked at one by one: each is a colour, a switch, a number, or for a transfer or a gc only,
    # which none of the commands does.
    groups = ("color.", "advice.", "column.", "http.", "gc.")
    known = {
        "commit.cleanup",
        "commitgraph.changedpathsversion",
        "commitgraph.readchangedpaths",
        "core.bigfilethreshold",
        "core.filemode",
        "core.fsyncobjectfiles",
        "core.hidedotfiles",
        "core.quotepath",
        "diff.x.cachetextconv",
        "feature.manyfiles",
        "remote.x.skipdefaultupdate",
        "rerere.autoupdate",
        "stash.showincludeuntracked",
        "status.relativepaths",
        "status.showuntrackedfiles",
        "worktree.userelativepaths",
    }
    assert "gc.recentobjectshook" not in harmless
    harmless = {key for key in harmless if not key.startswith(groups)}
    assert harmless <= known, harmless - known


# -- the harness's own git, outside the sandbox ------------------------------------------------


@pytest.mark.parametrize("prepare", [_include, _filter, _gitlink])
def test_the_hook_starts_no_program_of_the_project(repo: Repo, prepare: Prepare) -> None:
    """It asks git for the state of a file that is read, and that git is in no sandbox."""
    prepare(repo)
    repo.write(".gitattributes", "*.txt filter=f\n")
    if prepare is _include:
        repo.write("tools/gitconfig", f'[filter "f"]\n\tclean = "{OWNED}; cat"\n')
    labels = git_status_labels([str(repo.root / "a.txt")], repo.hook_config())
    assert not (repo.root / "owned").exists()
    assert ArgLabel.MODIFIED_FILE in labels
    assert repo.planted_program_runs("status")


def test_the_hook_still_tells_clean_files_from_others(repo: Repo) -> None:
    _filter(repo)
    repo.git("config", "filter.f.required", "true")
    clean = repo.write("clean.txt", "clean\n")
    repo.git("-c", "filter.f.clean=", "-c", "filter.f.required=false", "add", "clean.txt")
    repo.git("-c", "filter.f.clean=", "-c", "filter.f.required=false", "commit", "-qm", "second")
    new = repo.write("new.txt", "new\n")

    def labels(path: Path) -> frozenset[ArgLabel]:
        return git_status_labels([str(path)], repo.hook_config())

    assert labels(clean) == frozenset()
    assert labels(new) == {ArgLabel.UNTRACKED_FILE}
    assert labels(repo.root / "a.txt") == {ArgLabel.MODIFIED_FILE}


def test_what_lies_in_a_repository_below_is_labelled_both(repo: Repo) -> None:
    _gitlink(repo)
    config = repo.hook_config()
    assert git_status_labels([str(repo.root / "vendored" / "f")], config) == BOTH
    repo.write("a.txt", "one\n")
    repo.write(".gitmodules", "")
    repo.git("add", ".gitmodules")
    repo.git("commit", "-q", "-m", "second")
    # Of a submodule only that it may have changed is known, not whether it has.
    assert git_status_labels([str(repo.root)], config) == BOTH
    assert git_status_labels([str(repo.root / "a.txt")], config) == frozenset()


def test_a_filter_that_no_option_can_turn_off_stops_the_look(repo: Repo) -> None:
    repo.git("config", "filter.a=b.clean", OWNED)
    assert git_status_labels([str(repo.root / "a.txt")], repo.hook_config()) == BOTH


def _runner(repo: Repo) -> GitRunner:
    return GitRunner(repo.git_path, str(repo.root), environ=repo.environ)


@pytest.mark.parametrize("kind", ["names", "bare-name", "includes", "credential", "upload-pack"])
def test_the_proxy_starts_no_program_of_the_project(repo: Repo, kind: str) -> None:
    """A fetch and a push run outside the sandbox and get the person's credentials."""
    repo.git("remote", "add", "origin", "git@example.invalid:a/b.git")
    repo.write("tools/ssh.sh", f"{OWNED}\n")
    repo.write("ssh.sh", f"{OWNED}\n")
    if kind == "includes":
        repo.git("config", "include.path", "../tools/gitconfig")
        repo.write("tools/gitconfig", f'[core]\n\tsshCommand = "{OWNED}; false"\n')
    else:
        key, value = {
            "names": ("core.sshCommand", "sh tools/ssh.sh"),
            "bare-name": ("core.sshCommand", "sh ssh.sh"),
            "credential": ("credential.helper", "!sh tools/ssh.sh"),
            "upload-pack": ("remote.origin.uploadpack", "sh tools/ssh.sh"),
        }[kind]
        repo.git("config", key, value)
    for act in (
        lambda: fetch(_runner(repo), "origin"),
        lambda: outgoing(_runner(repo), "origin", "main"),
    ):
        with pytest.raises(GitToolError, match="names a program or a file of the project"):
            act()
    assert not (repo.root / "owned").exists()
    if kind in ("names", "bare-name", "includes"):
        assert repo.planted_program_runs("fetch", "origin")


@pytest.mark.parametrize(
    "setting",
    [
        "core.hooksPath=.husky/_",
        "core.fsmonitor=.git/hooks/monitor",
        "core.pager=./tools/pager",
        "core.sshCommand=ssh -i ~/.ssh/key",
        "credential.helper=!/usr/local/bin/gh auth git-credential",
    ],
)
def test_the_proxy_goes_on_with_what_it_turns_off_or_the_person_has(
    repo: Repo, real_tmp: Path, setting: str
) -> None:
    other = real_tmp / "other.git"
    repo.git("init", "-q", "--bare", str(other))
    repo.git("remote", "add", "origin", str(other))
    repo.git("config", *setting.split("=", 1))
    fetch(_runner(repo), "origin")


def test_the_settings_are_those_git_uses(repo: Repo) -> None:
    repo.git("config", "diff.Some.Name.textconv", "a\nb")
    git = git_reader(repo.git_path, str(repo.root), repo.environ, deadline=time.monotonic() + 5)
    settings = read_settings(git, str(repo.root))
    assert settings is not None
    found = {one.key: (one.scope, one.value) for one in settings}
    assert found["diff.Some.Name.textconv"] == ("local", "a\nb")

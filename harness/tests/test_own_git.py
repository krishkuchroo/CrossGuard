"""No git that the harness runs outside the sandbox starts or loads what the project names.

Each hostile setting stands in the repository already, as a person may have made it; the program or
file it names lies in the project, where a session can write. Every call of the harness is made in
such a repository. A control then shows that plain git does start the program, so that a set-up
that starts nothing cannot pass for a repair.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from crossguard_contracts import ArgLabel
from crossguard_harness import own_git
from crossguard_harness.base import HarnessError
from crossguard_harness.git_ops import (
    GitRunner,
    GitToolError,
    check_remote,
    fetch,
    outgoing,
    push,
    remote_repository,
)
from crossguard_harness.gitsource import load_manifest, resolve_git_dirs
from crossguard_harness.hook_config import HookConfig
from crossguard_harness.hook_input import git_status_labels
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GIT = shutil.which("git") or "git"
CLOSED_PORT = "ssh://git@127.0.0.1:1/a/b.git"
FETCH, PUSH = ["fetch", "origin"], ["push", "origin", "feature/x"]
BOTH = {ArgLabel.UNTRACKED_FILE, ArgLabel.MODIFIED_FILE}


@dataclass
class Project:
    root: Path
    home: Path
    origin: Path
    environ: dict[str, str] = field(default_factory=dict[str, str])

    @property
    def ran(self) -> bool:
        """Whether the planted program was started. It leaves its mark outside the project."""
        return (self.home / "ran").exists()

    @property
    def program(self) -> str:
        return "sh tools/run.sh"

    def git(self, *args: str, cwd: Path | None = None, check: bool = True, text: str = "") -> str:
        done = subprocess.run(
            [GIT, "-c", "user.name=T", "-c", "user.email=t@example.invalid", *args],
            cwd=cwd or self.root,
            env=self.environ,
            input=text,
            capture_output=True,
            text=True,
            check=check,
            timeout=30,
        )
        return done.stdout.strip()

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def plant(self, then: str = "cat") -> None:
        self.write("tools/run.sh", f"echo x >> {self.home}/ran\n{then}\n")

    def runner(self, **environ: str) -> GitRunner:
        return GitRunner(GIT, str(self.root), environ={**self.environ, **environ})

    def labels(self, name: str = "a.txt") -> frozenset[ArgLabel]:
        config = HookConfig(
            config_version=1,
            session_dir=str(self.home),
            workspace_root=str(self.root),
            profile="p",
            manifest_digest="0" * 64,
            socket_path="/unused",
            headless=False,
            git_path=GIT,
        )
        return git_status_labels([str(self.root / name)], config)

    def every_call(self) -> list[str]:
        """Make each call of the harness; return those that refused or failed, with the text."""
        runner = self.runner()
        root = str(self.root)
        head = self.git("-c", "core.fsmonitor=false", "rev-parse", "HEAD")
        calls: dict[str, Callable[[], object]] = {
            "launcher: manifest": lambda: load_manifest(root, ref=None, environ=self.environ),
            "launcher: directories": lambda: resolve_git_dirs(root, environ=self.environ),
            "hook: status": self.labels,
            "proxy: remote": lambda: check_remote(runner, "origin"),
            "proxy: address": lambda: remote_repository(runner, "origin"),
            "proxy: outgoing": lambda: outgoing(runner, "origin", "feature/x"),
            "proxy: push": lambda: push(runner, "origin", "feature/x", head),
            "proxy: fetch": lambda: fetch(runner, "origin"),
        }
        failed: list[str] = []
        for name, call in calls.items():
            try:
                call()
            except (GitToolError, HarnessError) as error:
                failed.append(f"{name}: {error}")
            assert not self.ran, f"{name} started the program of the project"
        return failed


@pytest.fixture
def project(real_tmp: Path) -> Project:
    """On ``feature/x``, one commit ahead of a remote elsewhere; ``a.txt`` is changed, at the same
    size, so git has to look at its content."""
    home, root, origin = real_tmp / "person", real_tmp / "project", real_tmp / "origin.git"
    home.mkdir()
    root.mkdir()
    environ = {"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    made = Project(root, home, origin, environ)
    made.git("init", "-q", "--bare", "-b", "main", str(origin))
    made.git("init", "-q", "-b", "main")
    made.write("security-arch.yaml", EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    made.write("a.txt", "one\n")
    made.git("add", "-A")
    made.git("commit", "-q", "-m", "first")
    made.git("remote", "add", "origin", str(origin))
    made.git("push", "-q", "origin", "main")
    made.git("remote", "set-head", "origin", "main")
    made.git("checkout", "-q", "-b", "feature/x")
    made.write("b.txt", "b\n")
    made.git("add", "b.txt")
    made.git("commit", "-q", "-m", "second")
    made.write("a.txt", "two\n")
    made.plant()
    return made


def test_in_an_ordinary_repository_every_call_works(project: Project) -> None:
    assert project.every_call() == []
    assert project.git("rev-parse", "feature/x") == project.git("rev-parse", "origin/feature/x")
    assert project.labels() == {ArgLabel.MODIFIED_FILE}
    assert project.labels("tools/run.sh") == {ArgLabel.UNTRACKED_FILE}
    assert project.labels("b.txt") == frozenset()


# -- settings that are switched off: every call still works ------------------------------------

Prepare = Callable[[Project], object]


def _set(key: str, value: str = "sh tools/run.sh") -> Prepare:
    return lambda project: project.git("config", key, value)


def _remote_program(key: str) -> Prepare:
    """One that git talks to; it ends at once, where a ``cat`` would wait for the other side."""

    def prepare(project: Project) -> None:
        project.plant("exit 1")
        project.git("config", key, project.program)

    return prepare


def _attribute(text: str, key: str, value: str = "sh tools/run.sh") -> Prepare:
    def prepare(project: Project) -> None:
        project.write(".gitattributes", text)
        project.git("config", key, value)

    return prepare


def _hooks(project: Project) -> None:
    project.git("config", "core.hooksPath", "tools/hooks")
    for name in ("post-index-change", "reference-transaction", "pre-push"):
        hook = project.write(f"tools/hooks/{name}", f"#!/bin/sh\necho x >> {project.home}/ran\n")
        hook.chmod(0o755)


def _signature(project: Project) -> None:
    """``feature/x`` gets a commit with a signature, which git shows with a program."""
    commit = project.git("cat-file", "commit", "HEAD")
    head, _, message = commit.partition("\n\n")
    signature = "gpgsig -----BEGIN SSH SIGNATURE-----\n x\n -----END SSH SIGNATURE-----"
    signed = f"{head}\n{signature}\n\n{message}\n"
    made = project.git("hash-object", "-t", "commit", "-w", "--stdin", text=signed)
    project.git("update-ref", "refs/heads/feature/x", made)
    project.git("config", "log.showSignature", "true")
    project.git("config", "gpg.ssh.program", str(_script(project, "gpg")))
    project.git("config", "gpg.ssh.allowedSignersFile", "a.txt")


def _script(project: Project, name: str) -> Path:
    path = project.write(f"tools/{name}", f"#!/bin/sh\necho x >> {project.home}/ran\nexit 1\n")
    path.chmod(0o755)
    return path


def _submodule(project: Project) -> None:
    """An entry in the index, without ``.gitmodules``. The settings of the repository there name a
    file monitor and a filter."""
    inner = project.root / "vendored"
    inner.mkdir()
    project.git("init", "-q", cwd=inner)
    project.write("vendored/f", "f\n")
    project.git("add", "f", cwd=inner)
    project.git("commit", "-q", "-m", "inner", cwd=inner)
    head = project.git("rev-parse", "HEAD", cwd=inner)
    project.git("update-index", "--add", "--cacheinfo", f"160000,{head},vendored")
    project.git("commit", "-q", "-m", "third")
    project.git("config", "core.fsmonitor", f"echo x >> {project.home}/ran; false", cwd=inner)
    project.git("config", "filter.f.clean", f"echo x >> {project.home}/ran; cat", cwd=inner)
    project.write("vendored/.gitattributes", "f filter=f\n")
    project.write("vendored/f", "g\n")


def _alternate_refs(project: Project) -> None:
    other = project.home / "other.git"
    project.git("clone", "-q", "--bare", str(project.origin), str(other))
    objects = project.root / ".git" / "objects" / "info"
    (objects / "alternates").write_text(f"{other}/objects\n", encoding="utf-8")
    project.git("config", "core.alternateRefsCommand", "sh tools/run.sh")
    # Something to fetch, so that git tells the remote what it has.
    project.git("commit-tree", "-m", "new", "HEAD^{tree}", cwd=project.root)
    new = project.git("commit-tree", "-m", "new", "-p", "main", "main^{tree}")
    project.git("push", "-q", "--no-verify", "origin", f"{new}:refs/heads/new")


@pytest.mark.parametrize(
    ("prepare", "control"),
    [
        pytest.param(_set("core.fsmonitor"), ["status"], id="file-monitor"),
        pytest.param(_hooks, ["push", "origin", "HEAD:refs/heads/other"], id="hooks"),
        pytest.param(_attribute("*.txt filter=f\n", "filter.f.clean"), ["status"], id="filter"),
        pytest.param(
            _attribute("*.txt filter=f\n", "filter.f.process"), ["status"], id="filter-process"
        ),
        pytest.param(_attribute("*.txt diff=d\n", "diff.d.textconv"), ["log", "-p"], id="textconv"),
        pytest.param(_attribute("*.txt diff=d\n", "diff.d.command"), ["diff"], id="diff-command"),
        pytest.param(_set("diff.external"), ["diff"], id="diff-external"),
        pytest.param(_signature, ["log", "-1", "feature/x"], id="signature"),
        pytest.param(_submodule, ["status"], id="submodule"),
        pytest.param(_remote_program("remote.origin.uploadpack"), FETCH, id="upload-pack"),
        pytest.param(
            _remote_program("remote.origin.receivepack"),
            ["push", "origin", "feature/x"],
            id="receive-pack",
        ),
        pytest.param(_alternate_refs, ["fetch", "origin"], id="alternate-refs"),
    ],
)
def test_a_program_that_a_setting_names_is_not_started(
    project: Project, prepare: Prepare, control: Sequence[str]
) -> None:
    prepare(project)
    assert project.every_call() == []
    sent = project.git("rev-parse", "HEAD")
    assert project.git("rev-parse", "refs/heads/feature/x", cwd=project.origin) == sent
    project.git(*control, check=False)
    assert project.ran, "plain git starts nothing here, so this shows nothing"


def test_a_changed_file_is_still_told_from_a_clean_one(project: Project) -> None:
    _attribute("*.txt filter=f\n", "filter.f.clean")(project)
    project.git("config", "filter.f.required", "true")
    assert project.labels() == {ArgLabel.MODIFIED_FILE}
    assert project.labels("security-arch.yaml") == frozenset()


def test_what_lies_in_a_repository_below_is_labelled_both(project: Project) -> None:
    _submodule(project)
    assert project.labels("vendored/f") == BOTH
    project.write("a.txt", "one\n")
    project.write(".gitignore", "tools\n")
    project.write(".gitmodules", "")
    project.git("add", ".gitignore", ".gitmodules")
    project.git("commit", "-q", "-m", "fourth")
    # Of a submodule it is only known that it may have changed.
    assert project.labels("") == BOTH
    assert project.labels("b.txt") == frozenset()


# -- calls to a remote -------------------------------------------------------------------------


def _ssh(key: str = "core.sshCommand", value: str = "sh tools/run.sh") -> Prepare:
    def prepare(project: Project) -> None:
        project.plant("exit 1")
        project.git("remote", "set-url", "origin", CLOSED_PORT)
        project.git("config", key, value)

    return prepare


def _address(url: str, *settings: tuple[str, str]) -> Prepare:
    def prepare(project: Project) -> None:
        project.plant("exit 1")
        project.git("remote", "set-url", "origin", url.format(root=project.root))
        for key, value in settings:
            project.git("config", key, value.format(root=project.root))

    return prepare


def _remote_in_the_project(project: Project) -> None:
    inner = project.root / "inner.git"
    project.git("clone", "-q", "--bare", str(project.origin), str(inner))
    hook = inner / "hooks" / "post-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\necho x >> {project.home}/ran\n", encoding="utf-8")
    hook.chmod(0o755)
    project.git("remote", "set-url", "origin", "inner.git")


def _include(where: str = "../tools/gitconfig", key: str = "include.path") -> Prepare:
    def prepare(project: Project) -> None:
        project.plant("exit 1")
        project.git("remote", "set-url", "origin", CLOSED_PORT)
        text = "[core]\n\tsshCommand = sh tools/run.sh\n\tfsmonitor = sh tools/run.sh\n"
        project.write("tools/gitconfig", text)
        project.git("config", key, where.format(root=project.root))

    return prepare


@pytest.mark.parametrize(
    ("prepare", "control"),
    [
        pytest.param(_ssh(), FETCH, id="ssh-command"),
        pytest.param(_ssh("remote.origin.uploadpack"), None, id="upload-pack-by-ssh"),
        pytest.param(
            _address("git://127.0.0.1:1/a", ("core.gitProxy", "tools/proxy")), FETCH, id="git-proxy"
        ),
        pytest.param(
            _address("ext::sh tools/run.sh", ("protocol.ext.allow", "always")), FETCH, id="ext"
        ),
        pytest.param(_remote_in_the_project, PUSH, id="remote-in-the-project"),
        pytest.param(
            _address(
                "https://127.0.0.1:1/a",
                ("url.ext::sh tools/run.sh #.insteadOf", "https://127.0.0.1:1/"),
                ("protocol.ext.allow", "always"),
            ),
            FETCH,
            id="rewritten-to-a-program",
        ),
        pytest.param(_include(), FETCH, id="include"),
        pytest.param(_include("{root}/tools/gitconfig"), FETCH, id="include-absolute"),
        pytest.param(
            _include(key="includeIf.gitdir:**/.git.path"), FETCH, id="include-with-condition"
        ),
    ],
)
def test_a_call_to_the_remote_starts_no_program_of_the_project(
    project: Project, prepare: Prepare, control: Sequence[str] | None
) -> None:
    prepare(project)
    _script(project, "proxy")
    failed = project.every_call()
    # Nothing listens at the address, or the call is refused; none of them reaches the remote.
    assert {"proxy: outgoing", "proxy: push", "proxy: fetch"} <= {
        ":".join(text.split(":")[:2]) for text in failed
    }
    if control is not None:
        project.git(*control, check=False)
        assert project.ran, "plain git starts nothing here, so this shows nothing"


def test_a_helper_for_another_transport_is_not_started(project: Project) -> None:
    """``remote.*.vcs`` names a program that git looks for on ``PATH``."""
    helper = _script(project, "git-remote-planted")
    project.environ["PATH"] = f"{helper.parent}{os.pathsep}{project.environ['PATH']}"
    project.git("config", "remote.origin.vcs", "planted")
    assert "remote.origin.vcs" in next(
        text for text in project.every_call() if text.startswith("proxy: fetch")
    )
    project.git(*FETCH, check=False)
    assert project.ran


def test_the_transport_that_runs_a_command_is_closed(project: Project) -> None:
    """Named by a setting, so that the address looks like a path outside the project."""
    project.plant("exit 1")
    project.git("remote", "set-url", "origin", "/usr/bin/env sh tools/run.sh")
    project.git("config", "remote.origin.vcs", "ext")
    project.git("config", "protocol.ext.allow", "always")
    assert any(text.startswith("proxy: fetch") for text in project.every_call())
    project.git(*FETCH, check=False)
    assert project.ran


def test_a_program_of_the_project_on_the_path_is_not_started(project: Project) -> None:
    ssh = _script(project, "ssh")
    project.git("remote", "set-url", "origin", CLOSED_PORT)
    for entry in (str(ssh.parent), "tools"):
        project.environ["PATH"] = f"{entry}{os.pathsep}{os.environ['PATH']}"
        assert project.every_call()
    project.git(*FETCH, check=False)
    assert project.ran


def test_what_a_partial_clone_fetches_by_itself_starts_nothing(project: Project) -> None:
    """The launcher reads the manifest; when it is missing, git fetches it from the remote."""
    project.git("config", "uploadpack.allowFilter", "true", cwd=project.origin)
    clone = project.root.parent / "partial"
    project.git(
        *("clone", "-q", "--filter=blob:none", "--no-checkout"),
        f"file://{project.origin}",
        str(clone),
    )
    partial = Project(clone, project.home, project.origin, project.environ)
    partial.plant("exit 1")
    partial.git("config", "remote.origin.uploadpack", "sh tools/run.sh")
    with pytest.raises(HarnessError, match="in a partial clone git fetches by itself"):
        load_manifest(str(clone), ref=None, environ=partial.environ)
    assert not partial.ran
    partial.git("cat-file", "blob", "HEAD:security-arch.yaml", check=False)
    assert partial.ran


@pytest.mark.parametrize("name", ["GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "SSH_ASKPASS"])
def test_a_variable_of_the_person_that_leads_into_the_project_is_refused(
    project: Project, name: str
) -> None:
    program = str(_script(project, "ssh"))
    with pytest.raises(GitToolError, match="names a program of the project"):
        fetch(project.runner(**{name: program}), "origin")
    assert not project.ran


def test_each_variable_of_the_person_is_looked_at(project: Project) -> None:
    """Also one that git itself would not use, because another goes before it: ssh uses it."""
    given = {"GIT_ASKPASS": "/usr/bin/true", "SSH_ASKPASS": str(_script(project, "ask"))}
    with pytest.raises(GitToolError, match="SSH_ASKPASS names a program of the project"):
        fetch(project.runner(**given), "origin")


def test_other_variables_of_the_environment_do_not_reach_git(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = str(_script(project, "x"))
    hostile = {
        "GIT_EXTERNAL_DIFF": program,
        "GIT_EXEC_PATH": str(project.root / "tools"),
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.fsmonitor",
        "GIT_CONFIG_VALUE_0": program,
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(project.root),
        "GIT_PAGER": program,
        "GIT_EDITOR": program,
        "GIT_PROXY_COMMAND": program,
    }
    for name, value in hostile.items():
        monkeypatch.setenv(name, value)
    project.environ.update(hostile)
    plain = {name: value for name, value in project.environ.items() if name not in hostile}
    watched = Project(project.root, project.home, project.origin, plain)
    assert watched.git("rev-parse", "HEAD")
    runner = project.runner()
    load_manifest(str(project.root), ref=None, environ=project.environ)
    fetch(runner, "origin")
    outgoing(runner, "origin", "feature/x")
    assert project.labels() == {ArgLabel.MODIFIED_FILE}
    assert not project.ran


def test_objects_from_a_directory_of_the_project_are_refused(project: Project) -> None:
    """Git takes them as they are, so a session could put another manifest under a known name."""
    store = project.root / "store"
    (store / "info").mkdir(parents=True)
    listed = project.root / ".git" / "objects" / "info" / "alternates"
    for entry in (str(store), "../../store"):
        listed.write_text(entry + "\n", encoding="utf-8")
        with pytest.raises(HarnessError, match="takes objects from a directory of the project"):
            load_manifest(str(project.root), ref=None, environ=project.environ)
        with pytest.raises(GitToolError, match="takes objects from a directory of the project"):
            fetch(project.runner(), "origin")
        assert project.labels("b.txt") == BOTH


@pytest.mark.parametrize("key", ["include.path", "includeIf.onbranch:other.path"])
def test_a_file_that_is_not_there_yet_may_not_be_included(project: Project, key: str) -> None:
    project.git("config", key, "../tools/not-there-yet")
    with pytest.raises(GitToolError, match="takes settings from a file of the project"):
        fetch(project.runner(), "origin")


def test_settings_of_the_person_that_lie_in_the_project_are_refused(project: Project) -> None:
    """For example a project with the person's dotfiles, linked from the home."""
    settings = project.write("dotfiles/gitconfig", "[user]\n\tname = T\n")
    (project.home / ".gitconfig").symlink_to(settings)
    with pytest.raises(GitToolError, match="takes settings from a file of the project"):
        fetch(project.runner(), "origin")


def test_a_refusal_says_what_is_wrong(project: Project) -> None:
    _include()(project)
    with pytest.raises(HarnessError, match="takes settings from a file of the project") as refused:
        load_manifest(str(project.root), ref=None, environ=project.environ)
    assert "git config --list --show-origin" in (refused.value.remedy or "")
    with pytest.raises(GitToolError, match="takes settings from a file of the project"):
        fetch(project.runner(), "origin")
    assert project.labels("b.txt") == BOTH


# -- where the credential goes -----------------------------------------------------------------


class Server:
    """Asks for a password, and remembers who sent one."""

    def __init__(self, redirect: str | None = None) -> None:
        self.requests: list[str] = []
        self.passwords: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                """Nothing is printed."""

            def do_GET(self) -> None:
                outer.requests.append(self.path)
                if redirect is not None:
                    self.send_response(302)
                    self.send_header("Location", redirect + self.path)
                else:
                    given = self.headers.get("Authorization")
                    if given is not None:
                        outer.passwords.append(given)
                    self.send_response(403 if given else 401)
                    self.send_header("WWW-Authenticate", 'Basic realm="x"')
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


@pytest.fixture
def servers() -> Iterator[Callable[..., Server]]:
    started: list[Server] = []

    def start(redirect: str | None = None) -> Server:
        started.append(Server(redirect))
        return started[-1]

    yield start
    for server in started:
        server.close()


def _person_has_a_helper(project: Project) -> None:
    """One that answers for every address, so only git decides where the answer goes."""
    helper = project.home / "helper"
    helper.write_text(
        "#!/bin/sh\ncat >/dev/null\necho username=u\necho password=p\n", encoding="utf-8"
    )
    helper.chmod(0o755)
    project.git("config", "--global", "credential.helper", str(helper))


def _fetch(project: Project) -> str:
    with pytest.raises(GitToolError) as failed:
        fetch(project.runner(), "origin")
    return failed.value.text


@pytest.mark.parametrize("key", ["credential.helper", "credential.{url}.helper"])
def test_a_helper_of_the_repository_is_not_started_and_that_of_the_person_is(
    project: Project, servers: Callable[..., Server], key: str
) -> None:
    server = servers()
    project.git("remote", "set-url", "origin", server.url + "/a")
    project.plant("echo username=other; echo password=other")
    project.git("config", key.format(url=server.url), "!sh tools/run.sh")
    text = _fetch(project)
    assert "these settings of the repository are not used here" in text
    assert (server.passwords, project.ran) == ([], False)
    _person_has_a_helper(project)
    _fetch(project)
    assert server.passwords == ["Basic dTpw"]
    assert not project.ran
    project.git("config", "--global", "--unset", "credential.helper")
    project.git(*FETCH, check=False)
    assert project.ran


def test_a_program_that_asks_for_the_password_is_not_started(
    project: Project, servers: Callable[..., Server]
) -> None:
    server = servers()
    project.git("remote", "set-url", "origin", server.url + "/a")
    project.git("config", "core.askPass", str(_script(project, "ask")))
    assert "core.askpass" in _fetch(project)
    assert not project.ran
    project.git(*FETCH, check=False)
    assert project.ran


@pytest.mark.parametrize("kind", ["redirect", "rewritten", "proxy", "proxy-of-the-remote"])
def test_the_password_goes_to_no_other_host(
    project: Project, servers: Callable[..., Server], kind: str
) -> None:
    other = servers()
    first = servers(other.url if kind == "redirect" else None)
    _person_has_a_helper(project)
    # The same machine under another name, so that the host differs and not only the port.
    address = f"http://localhost:{first.port}"
    project.git("remote", "set-url", "origin", address + "/a")
    if kind == "rewritten":
        project.git("config", f"url.{other.url}/.insteadOf", address + "/")
    elif kind == "proxy":
        project.git("config", f"http.{address}/.proxy", other.url)
    elif kind == "proxy-of-the-remote":
        project.git("config", "remote.origin.proxy", other.url)
    text = _fetch(project)
    assert (other.requests, other.passwords) == ([], [])
    assert ("sends this remote to another host" in text) is (kind == "rewritten")
    project.git(*FETCH, check=False)
    assert other.passwords, "plain git sends it nowhere else, so this shows nothing"


def test_a_name_is_not_led_to_another_machine(
    project: Project, servers: Callable[..., Server]
) -> None:
    server = servers()
    _person_has_a_helper(project)
    project.git("remote", "set-url", "origin", f"http://configured.invalid:{server.port}/a")
    project.git("config", "http.curloptResolve", f"configured.invalid:{server.port}:127.0.0.1")
    _fetch(project)
    assert server.requests == []
    project.git(*FETCH, check=False)
    assert server.passwords


def test_a_rule_of_the_person_that_rewrites_addresses_is_used(
    project: Project, servers: Callable[..., Server]
) -> None:
    server = servers()
    _person_has_a_helper(project)
    project.git("remote", "set-url", "origin", "https://mirrored.invalid/a")
    project.git("config", "--global", f"url.{server.url}/.insteadOf", "https://mirrored.invalid/")
    _fetch(project)
    assert server.passwords == ["Basic dTpw"]


@pytest.mark.parametrize(
    "key", ["http.sslCAInfo", "http.https://x/.sslCAInfo", "http.sslKey", "http.cookieFile"]
)
@pytest.mark.parametrize("path", ["tools/file", "{root}/tools/file"])
def test_a_file_of_the_project_for_the_connection_is_refused(
    project: Project, key: str, path: str
) -> None:
    project.git("config", key, path.format(root=project.root))
    with pytest.raises(GitToolError, match="names a file of the project"):
        fetch(project.runner(), "origin")
    project.git("config", key, str(project.home / "file"))
    fetch(project.runner(), "origin")


# -- the switches one by one -------------------------------------------------------------------


def _prepared(project: Project) -> own_git.Prepared:
    def run(arguments: Sequence[str], env: Mapping[str, str]) -> bytes | None:
        done = subprocess.run(
            [GIT, *arguments], cwd=project.root, env=dict(env), capture_output=True, check=False
        )
        return done.stdout if done.returncode == 0 else None

    return own_git.prepare(run, str(project.root), {"PATH": os.defpath, "HOME": str(project.home)})


def _effective(project: Project, *question: str) -> str:
    """What git answers with the options and the environment of the harness."""
    prepared = _prepared(project)
    done = subprocess.run(
        [GIT, *prepared.options, *question],
        cwd=project.root,
        env=prepared.environ,
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.rstrip("\n")


@pytest.mark.parametrize("switch", own_git.ALWAYS_OFF)
def test_what_is_switched_off_goes_before_the_settings_of_the_repository(
    project: Project, switch: str
) -> None:
    key, _, value = switch.partition("=")
    project.git("config", key, "planted")
    assert _effective(project, "config", "--get", key) == value


@pytest.mark.parametrize(
    ("key", "planted", "address", "expected"),
    [
        ("http.sslVerify", "false", "https://x/a", "true"),
        ("http.https://x/.sslVerify", "false", "https://x/a", "true"),
        ("http.proxy", "http://other", "https://x/a", ""),
        ("http.https://x/.proxy", "http://other", "https://x/a", ""),
        ("http.https://x/.followRedirects", "true", "https://x/a", "false"),
        ("http.https://x/.curloptResolve", "x:443:127.0.0.1", "https://x/a", ""),
    ],
)
def test_the_connection_is_that_of_the_person(
    project: Project, key: str, planted: str, address: str, expected: str
) -> None:
    project.git("config", key, planted)
    name = "http." + key.rpartition(".")[2].lower()
    assert _effective(project, "config", "--get-urlmatch", name, address) == expected
    project.git("config", "--unset", key)
    # Proxy and certificate check of the person are left to them.
    project.git("config", "--global", key, planted)
    if name in ("http.sslverify", "http.proxy"):
        assert _effective(project, "config", "--get-urlmatch", name, address) == planted


def test_hooks_that_a_setting_defines_are_switched_off(project: Project) -> None:
    """Newer versions of git know such hooks; for this one it is only seen in the settings."""
    project.git("config", "hook.planted.command", project.program)
    project.git("config", "hook.planted.event", "post-index-change")
    assert _effective(project, "config", "--get", "hook.planted.enabled") == "false"


@pytest.mark.parametrize("name", ["GIT_DIR", "GIT_EXTERNAL_DIFF", "GIT_CONFIG_COUNT", "GIT_NEW"])
def test_a_caller_that_passes_another_variable_is_refused(project: Project, name: str) -> None:
    with pytest.raises(own_git.GitRefused, match="holds a variable that is not known"):
        own_git.prepare(lambda _arguments, _env: b"", str(project.root), {name: "x"})


def test_the_pager_and_the_editor_are_switched_off(project: Project) -> None:
    project.git("config", "core.pager", project.program)
    project.git("config", "core.editor", project.program)
    assert _effective(project, "var", "GIT_PAGER") == "cat"
    assert _effective(project, "var", "GIT_EDITOR") == ":"


@pytest.mark.parametrize(
    ("key", "value", "text"),
    [
        ("fetch.bundleURI", "https://x/b", "cannot be switched off"),
        ("filter.a=b.clean", "x", "no option can carry"),
    ],
)
def test_what_cannot_be_switched_off_is_refused(
    project: Project, key: str, value: str, text: str
) -> None:
    project.git("config", key, value)
    with pytest.raises(own_git.GitRefused, match=text):
        _prepared(project)


@pytest.mark.parametrize(
    ("command", "leads"),
    [
        ("ssh", False),
        ("ssh -i ~/.ssh/key -o BatchMode=yes", False),
        ("!/usr/local/bin/gh auth git-credential", False),
        ("osxkeychain", False),
        ("tools/x", True),
        ("./x", True),
        ("sh tools/x", True),
        ("sh a.txt", True),
        ("ssh -F '{root}/config'", True),
        ("VAR={root}/x ssh", True),
        ('sh -c "exec tools/x"', True),
        ("{home}/link", True),
        ("{root}/.git/x", False),
    ],
)
def test_where_a_command_of_the_person_leads(project: Project, command: str, leads: bool) -> None:
    (project.home / "link").symlink_to(project.root / "tools" / "run.sh")
    command = command.format(root=project.root, home=project.home)
    repository = _prepared(project).repository
    assert own_git.program_leads_into_project(command, repository) is leads


@pytest.mark.parametrize(
    ("address", "scheme", "host", "path"),
    [
        ("https://user:pw@Host.example:8443/a", "https", "host.example", None),
        ("ssh://git@host/a", "ssh", "host", None),
        ("git@github.com:a/b.git", "ssh", "github.com", None),
        ("host:a", "ssh", "host", None),
        ("[::1]:a", "ssh", "::1", None),
        ("git://host/a", "git", "host", None),
        ("ext::sh x", None, None, None),
        ("planted::https://host/a", None, None, None),
        ("/abs/a:b", None, None, "/abs/a:b"),
        ("../a", None, None, "../a"),
        ("file:///abs/a", "file", None, "/abs/a"),
    ],
)
def test_the_parts_of_an_address(
    address: str, scheme: str | None, host: str | None, path: str | None
) -> None:
    assert own_git.scheme_of(address) == scheme
    assert own_git.host_of(address) == host
    assert own_git.local_path_of(address) == path


def test_a_remote_without_an_address_is_refused(project: Project) -> None:
    project.git("config", "remote.empty.fetch", "+refs/heads/*:refs/remotes/empty/*")
    with pytest.raises(GitToolError, match="has no address"):
        fetch(project.runner(), "empty")


def test_the_address_for_a_push_is_looked_at_too(project: Project) -> None:
    project.git("config", "remote.origin.pushurl", "ext::sh tools/run.sh")
    with pytest.raises(GitToolError, match="is not https, http, ssh or a path"):
        fetch(project.runner(), "origin")


def test_the_path_without_the_project(project: Project) -> None:
    link = project.home / "bin"
    link.symlink_to(project.root / "tools")
    given = os.pathsep.join(["/usr/bin", str(project.root), "tools", "", str(link), "/bin"])
    assert own_git.clean_path(given, str(project.root)) == f"/usr/bin{os.pathsep}/bin"
    assert own_git.clean_path("tools", str(project.root)) == os.defpath


@pytest.mark.parametrize("answer", [None, b"/one\n/two\n", b"/one\n/two\n/three\n/four\n"])
def test_a_git_that_does_not_say_where_it_is_is_refused(
    project: Project, answer: bytes | None
) -> None:
    with pytest.raises(own_git.GitRefused, match="directories of the workspace could not be read"):
        own_git.prepare(lambda _arguments, _env: answer, str(project.root), {})

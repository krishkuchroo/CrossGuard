"""The git transport: what reaches a git process, and what is refused."""

from __future__ import annotations

import hashlib
import os
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import NoReturn

import pytest

from crossguard_eval import git as git_module
from crossguard_eval.errors import CacheError, DataError, EvalError, Mismatch, VerificationError
from crossguard_eval.git import GitClient, GitError, ListingTooLong, checked_commit, split_repo

type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]

REPO = "some-owner/some.repo"
UNKNOWN = "1" * 40


def pairs_of(command: Sequence[str]) -> set[str]:
    return {command[at + 1] for at, part in enumerate(command) if part == "-c"}


# --- environment ---------------------------------------------------------------------------------


def test_environment_holds_nothing_of_the_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in tuple(os.environ):
        monkeypatch.delenv(name)
    for name in (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GIT_ASKPASS",
        "SSH_AUTH_SOCK",
        "GIT_DIR",
        "GIT_CONFIG_COUNT",
    ):
        monkeypatch.setenv(name, "from-the-user")
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("PATH", "/some/bin")
    home = tmp_path / "git-home"

    assert GitClient(home).environment() == {
        "PATH": "/some/bin",
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "LC_ALL": "C",
    }
    assert list(home.iterdir()) == []


def test_environment_passes_proxy_and_ca_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = (
        *("http_proxy", "https_proxy", "all_proxy", "no_proxy"),
        *("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"),
        *("SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH"),
    )
    for name in names:
        monkeypatch.setenv(name, f"value-of-{name}")
    environment = GitClient(tmp_path / "git-home").environment()
    assert {name: environment.get(name) for name in names} == {
        name: f"value-of-{name}" for name in names
    }


def test_a_git_home_that_holds_a_file_is_refused(tmp_path: Path) -> None:
    home = tmp_path / "git-home"
    home.mkdir()
    (home / ".netrc").write_text("x")
    with pytest.raises(CacheError):
        GitClient(home).run(["version"])


# --- command line --------------------------------------------------------------------------------


@pytest.mark.parametrize("network", [False, True])
@pytest.mark.parametrize("file_remotes", [False, True])
def test_command_carries_every_hardening_pair(
    tmp_path: Path, network: bool, file_remotes: bool
) -> None:
    client = GitClient(tmp_path / "home", file_remotes=tmp_path if file_remotes else None)
    git_dir = tmp_path / "repo.git"
    command = client.command(["fetch", "origin"], git_dir=git_dir, network=network)

    expected = {
        "credential.helper=",
        "core.hooksPath=/dev/null",
        "protocol.allow=never",
        "fetch.fsckObjects=true",
        "submodule.recurse=false",
        "gc.auto=0",
        "maintenance.auto=false",
    }
    if network:
        expected.add(
            "protocol.file.allow=always" if file_remotes else "protocol.https.allow=always"
        )
    assert pairs_of(command) == expected
    assert command[:2] == ["git", f"--git-dir={git_dir}"]
    assert command[-2:] == ["fetch", "origin"]
    assert "-C" not in command


def test_a_local_command_has_no_protocol(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote
) -> None:
    [commit] = make_remote(REPO, [{"a.txt": b"a\n"}])
    git_dir = tmp_path / "repo.git"
    git_client.new_repository(git_dir, REPO)
    with pytest.raises(GitError, match="transport 'file' not allowed"):
        git_client.run(["fetch", "-q", "origin", commit], git_dir=git_dir)


def test_a_client_without_file_remotes_refuses_a_remote_that_is_not_https(
    tmp_path: Path,
    git_client: GitClient,
    make_remote: MakeRemote,
    unguarded_popen: Callable[..., subprocess.Popen[bytes]],
) -> None:
    [commit] = make_remote(REPO, [{"a.txt": b"a\n"}])
    git_dir = tmp_path / "repo.git"
    git_client.new_repository(git_dir, REPO)
    client = GitClient(tmp_path / "other-home")
    assert client.remote_url(REPO) == "https://github.com/some-owner/some.repo"

    # Without the guard, which refuses this command line. The remote is a local path, so nothing
    # leaves the machine.
    with unguarded_popen(
        client.command(["fetch", "-q", "origin", commit], git_dir=git_dir, network=True),
        env=client.environment(),
        cwd=git_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        _, stderr = process.communicate(timeout=60)
    assert process.returncode != 0
    assert stderr.decode().strip().endswith("transport 'file' not allowed")


# --- names ---------------------------------------------------------------------------------------


def never_run(*args: object, **kwargs: object) -> None:
    raise AssertionError("a process was started")


@pytest.mark.parametrize("repo", ["a", "a/b/c", "../b", "a/..", "a/.", "-a/b", "a/-b", "a/b c", ""])
def test_a_bad_repository_name_is_refused_before_a_process_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: str
) -> None:
    monkeypatch.setattr(subprocess, "Popen", never_run)
    with pytest.raises(DataError):
        split_repo(repo)
    with pytest.raises(DataError):
        GitClient(tmp_path / "home").new_repository(tmp_path / "repo.git", repo)
    assert not (tmp_path / "repo.git").exists()


@pytest.mark.parametrize(
    "commit", ["a" * 39, "a" * 41, "A" * 40, "HEAD", "-" + "a" * 39, "a" * 40 + "\n", ""]
)
def test_a_bad_commit_is_refused_before_a_process_starts(
    tmp_path: Path, git_client: GitClient, monkeypatch: pytest.MonkeyPatch, commit: str
) -> None:
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    monkeypatch.setattr(subprocess, "Popen", never_run)
    with pytest.raises(DataError):
        checked_commit(commit)
    with pytest.raises(DataError):
        repository.fetch_commit(commit)
    with pytest.raises(DataError):
        repository.list_tree(commit)
    with pytest.raises(DataError):
        repository.commit_date(commit)


# --- refusals of a repository --------------------------------------------------------------------


def test_an_annotated_tag_id_is_not_the_commit(
    tmp_path: Path,
    remotes: Path,
    git_client: GitClient,
    make_remote: MakeRemote,
    fixture_git: FixtureGit,
) -> None:
    [commit] = make_remote(REPO, [{"a.txt": b"a\n"}])
    fixture_git(remotes / REPO, "tag", "-a", "-m", "a tag", "v1", commit)
    tag = fixture_git(remotes / REPO, "rev-parse", "refs/tags/v1").decode().strip()
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    with pytest.raises(VerificationError) as caught:
        repository.fetch_commit(tag)
    assert caught.value.kind is Mismatch.COMMIT
    assert commit in str(caught.value)


def test_a_tree_id_is_not_a_commit(
    tmp_path: Path,
    remotes: Path,
    git_client: GitClient,
    make_remote: MakeRemote,
    fixture_git: FixtureGit,
) -> None:
    [commit] = make_remote(REPO, [{"a.txt": b"a\n"}])
    tree = fixture_git(remotes / REPO, "rev-parse", f"{commit}^{{tree}}").decode().strip()
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    with pytest.raises(VerificationError) as caught:
        repository.fetch_commit(tree)
    assert caught.value.kind is Mismatch.COMMIT


def test_an_unknown_commit_reports_the_answer_of_the_server(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote
) -> None:
    make_remote(REPO, [{"a.txt": b"a\n"}])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    with pytest.raises(GitError) as caught:
        repository.fetch_commit(UNKNOWN)
    assert "not our ref" in caught.value.stderr
    assert caught.value.command == "fetch"
    assert caught.value.returncode == 128
    assert not caught.value.timed_out


def test_a_timeout_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    program = tmp_path / "bin" / "git"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\nexec /bin/sleep 30\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))
    monkeypatch.setattr(git_module, "LOCAL_TIMEOUT_SECONDS", 0.2)
    with pytest.raises(GitError) as caught:
        GitClient(tmp_path / "home").run(["version"])
    assert caught.value.timed_out
    assert caught.value.returncode is None


def is_running(process: int) -> bool:
    try:
        os.kill(process, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.parametrize("ended_by", ["timeout", "interrupt"])
def test_nothing_that_git_started_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ended_by: str
) -> None:
    program, note = tmp_path / "bin" / "git", tmp_path / "child"
    program.parent.mkdir()
    # Like a transfer: git waits for a child that has the same standard output.
    program.write_text(f"#!/bin/sh\n/bin/sleep 30 &\necho $! > '{note}'\nwait\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))
    monkeypatch.setattr(git_module, "LOCAL_TIMEOUT_SECONDS", 1)
    if ended_by == "interrupt":

        def interrupt(self: threading.Timer) -> NoReturn:
            while not (note.exists() and note.read_text().endswith("\n")):
                time.sleep(0.01)
            raise KeyboardInterrupt

        monkeypatch.setattr(threading.Timer, "start", interrupt)
    with pytest.raises(GitError if ended_by == "timeout" else KeyboardInterrupt):
        GitClient(tmp_path / "home").run(["version"])
    child = int(note.read_text())
    deadline = time.monotonic() + 5
    while is_running(child) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not is_running(child)


@pytest.mark.parametrize("number", [signal.SIGHUP, signal.SIGTERM])
def test_git_ends_with_the_command(tmp_path: Path, number: signal.Signals) -> None:
    program, note, cache = tmp_path / "bin" / "git", tmp_path / "child", tmp_path / "cache"
    program.parent.mkdir()
    # In place of git, so the command cannot use the network.
    program.write_text(f"#!/bin/sh\n/bin/sleep 30 &\necho $! > '{note}'\nwait\n")
    program.chmod(0o755)
    command = [sys.executable, "-m", "crossguard_eval", "fetch", "owasp-benchmark-python"]
    with subprocess.Popen(
        [*command, "--cache-dir", str(cache)], env={"PATH": str(program.parent)}
    ) as process:
        while not (note.exists() and note.read_text().endswith("\n")):
            assert process.poll() is None
            time.sleep(0.01)
        process.send_signal(number)
        assert process.wait(timeout=10) == 128 + number
    child = int(note.read_text())
    deadline = time.monotonic() + 5
    while is_running(child) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not is_running(child)
    # It also cleaned up.
    assert [path for path in cache.rglob("*") if path.name.startswith(".staging-")] == []


def test_only_the_end_of_long_messages_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = tmp_path / "bin" / "git"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\necho 'first' >&2\necho 'and the last' >&2\nexit 3\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))
    monkeypatch.setattr(git_module, "MAX_MESSAGE_BYTES", len("the last\n"))
    with pytest.raises(GitError, match="git version failed with status 3: the last") as caught:
        GitClient(tmp_path / "home").run(["version"])
    assert caught.value.stderr == "the last\n"


def test_a_missing_git_program_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(GitError) as caught:
        GitClient(tmp_path / "home").run(["version"])
    assert not caught.value.timed_out


@pytest.mark.parametrize("exists", [False, True])
def test_a_wrong_git_directory_does_not_fall_back_to_the_enclosing_repository(
    tmp_path: Path, exists: bool
) -> None:
    client = GitClient(tmp_path / "home")
    enclosing = tmp_path / "enclosing" / ".git"
    enclosing.mkdir(parents=True)
    client.run(["init", "-q", "--template="], git_dir=enclosing)
    inside = tmp_path / "enclosing" / "cache" / "repo.git"
    if exists:
        inside.mkdir(parents=True)
    with pytest.raises(GitError):
        client.run(["rev-parse", "--git-dir"], git_dir=inside)


def test_a_blob_that_was_not_fetched_is_an_error(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote
) -> None:
    [commit] = make_remote(REPO, [{"a.txt": b"a\n"}])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(commit)
    [entry] = repository.list_tree(commit)
    with pytest.raises(EvalError):
        repository.blob_sizes([entry.oid])
    with pytest.raises(EvalError):
        list(repository.read_blobs([entry.oid]))


# --- the path that works -------------------------------------------------------------------------


def test_a_fetched_commit_is_listed_and_read_byte_for_byte(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote
) -> None:
    data = bytes(range(256)) * 3
    _, commit = make_remote(
        REPO,
        [
            {"gone.txt": b"gone\n"},
            {
                "gone.txt": None,
                "a b/é.bin": data,
                "empty": b"",
                "run.sh": ("100755", b"#!/bin/sh\n"),
                "link": ("120000", b"empty"),
                "module": ("160000", UNKNOWN.encode()),
            },
        ],
    )
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(commit)

    entries = {entry.path: entry for entry in repository.list_tree(commit)}
    assert {path: (entry.mode, entry.kind) for path, entry in entries.items()} == {
        "a b/é.bin".encode(): ("100644", "blob"),
        b"empty": ("100644", "blob"),
        b"run.sh": ("100755", "blob"),
        b"link": ("120000", "blob"),
        b"module": ("160000", "commit"),
    }
    assert repository.commit_date(commit) == date(2026, 1, 2)

    wanted = [entries["a b/é.bin".encode()].oid, entries[b"empty"].oid]
    repository.fetch_blobs(wanted)
    assert repository.blob_sizes(wanted) == {wanted[0]: len(data), wanted[1]: 0}
    assert dict(repository.read_blobs(wanted)) == {wanted[0]: data, wanted[1]: b""}


def test_blobs_are_read_in_groups(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote, monkeypatch: pytest.MonkeyPatch
) -> None:
    files: dict[str, Content] = {f"{number}.txt": f"{number}\n".encode() for number in range(5)}
    [commit] = make_remote(REPO, [files])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(commit)
    entries = repository.list_tree(commit)
    repository.fetch_blobs(entry.oid for entry in entries)
    monkeypatch.setattr(git_module, "READ_GROUP", 2)
    contents = dict(repository.read_blobs(entry.oid for entry in entries))
    assert {entry.path.decode(): contents[entry.oid] for entry in entries} == files


def test_a_listing_is_not_read_past_its_limit(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = make_remote(REPO, [{"a.txt": b"old\n"}, {"a.txt": b"new\n"}])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(new, depth=2)
    tree_record = len(f"100644 blob {'0' * 40}\ta.txt\0")
    change_record = len(f":100644 100644 {'0' * 40} {'0' * 40} M\0a.txt\0")

    monkeypatch.setattr(git_module, "MAX_LISTING_BYTES", tree_record)
    assert len(repository.list_tree(new)) == 1
    monkeypatch.setattr(git_module, "MAX_LISTING_BYTES", change_record)
    assert len(repository.changed_paths(old, new)) == 1

    monkeypatch.setattr(git_module, "MAX_LISTING_BYTES", tree_record - 1)
    with pytest.raises(ListingTooLong, match=f"git ls-tree listed more than {tree_record - 1}"):
        repository.list_tree(new)
    with pytest.raises(ListingTooLong, match="git diff-tree"):
        repository.changed_paths(old, new)


def test_a_download_over_the_file_limit_fails(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote, monkeypatch: pytest.MonkeyPatch
) -> None:
    # These bytes do not compress.
    large = b"".join(hashlib.sha256(b"%d" % number).digest() for number in range(4096))
    [commit] = make_remote(REPO, [{"large.bin": large}])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(commit)
    [entry] = repository.list_tree(commit)
    before = resource.getrlimit(resource.RLIMIT_FSIZE)

    monkeypatch.setattr(git_module, "MAX_FILE_BYTES", len(large) // 2)
    with pytest.raises(GitError):
        repository.fetch_blobs([entry.oid])
    files = [path for path in (tmp_path / "repo.git").rglob("*") if path.is_file()]
    assert max(path.stat().st_size for path in files) <= len(large) // 2
    assert resource.getrlimit(resource.RLIMIT_FSIZE) == before

    monkeypatch.undo()
    repository.fetch_blobs([entry.oid])
    assert dict(repository.read_blobs([entry.oid])) == {entry.oid: large}


def test_a_diff_holds_a_binary_change(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote, fixture_git: FixtureGit
) -> None:
    base = {"a.py": b"old\n", "m.mo": b"\0old"}
    old, new = make_remote(REPO, [base, {"a.py": b"new\n", "m.mo": b"\0new"}])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(new, depth=2)
    repository.fetch_blobs(
        oid
        for change in repository.changed_paths(old, new)
        for oid in (change.old_oid, change.new_oid)
    )
    diff = repository.diff(old, new)

    # A repository that has the base alone, so nothing can come from the head.
    [other] = make_remote("acme/other", [base])
    directory = tmp_path / "remotes" / "acme/other"
    fixture_git(directory, "read-tree", other)
    fixture_git(directory, "apply", "--cached", "-", stdin=diff)
    tree = fixture_git(directory, "write-tree")
    assert tree == fixture_git(tmp_path / "remotes" / REPO, "rev-parse", f"{new}^{{tree}}")


def test_a_path_is_taken_literally(
    tmp_path: Path, git_client: GitClient, make_remote: MakeRemote
) -> None:
    [commit] = make_remote(REPO, [{"a/x.txt": b"x\n", "b/y.txt": b"y\n"}])
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    repository.fetch_commit(commit)
    assert [entry.path for entry in repository.list_tree(commit, ["a"])] == [b"a/x.txt"]
    assert repository.list_tree(commit, ["*"]) == []


def test_nothing_to_fetch_starts_no_process(
    tmp_path: Path, git_client: GitClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = git_client.new_repository(tmp_path / "repo.git", REPO)
    monkeypatch.setattr(subprocess, "Popen", never_run)
    repository.fetch_blobs([])


# --- the offline guard ---------------------------------------------------------------------------


def test_the_guard_stops_a_socket_connection() -> None:
    with pytest.raises(AssertionError, match="network"):
        socket.create_connection(("192.0.2.1", 443), timeout=1)
    with socket.socket() as connection, pytest.raises(AssertionError, match="network"):
        connection.connect(("192.0.2.1", 443))
    with socket.socket() as connection, pytest.raises(AssertionError, match="network"):
        connection.connect_ex(("192.0.2.1", 443))
    with pytest.raises(AssertionError, match="network"):
        socket.getaddrinfo("example.invalid", 443)


def test_the_guard_stops_a_git_command_that_allows_https(tmp_path: Path) -> None:
    command = GitClient(tmp_path / "home").command(["version"], git_dir=None, network=True)
    with pytest.raises(AssertionError, match="https"):
        subprocess.run(command, check=False)

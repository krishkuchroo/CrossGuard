"""The one way anything is downloaded: git over https, without the user's settings or credentials.

This is the only module that starts a process. Repositories are bare and are never checked out;
files are read as objects and written by our own code in ``export.py``.
"""

from __future__ import annotations

import os
import re
import resource
import signal
import subprocess
import tempfile
import threading
from collections.abc import Callable, Generator, Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, date, datetime
from itertools import batched
from pathlib import Path
from typing import Any, Final, NoReturn

from .errors import CacheError, DataError, EvalError, Mismatch, VerificationError
from .untrusted import checked, shown

LOCAL_TIMEOUT_SECONDS: Final[float] = 120
NETWORK_TIMEOUT_SECONDS: Final[float] = 900
READ_GROUP: Final[int] = 500
# A list of changed or exported paths over this size is not one this package can use.
MAX_LISTING_BYTES: Final[int] = 32 * 2**20
# No process may write a larger file. A fetch always writes one pack, so this bounds a download.
MAX_FILE_BYTES: Final[int] = 2**30
MAX_MESSAGE_BYTES: Final[int] = 2**16

_NAME: Final = re.compile(r"[A-Za-z0-9_.-]+")
_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
_TREE_RECORD: Final = re.compile(rb"([0-7]{6}) ([a-z]+) ([0-9a-f]{40})\t(.+)", re.DOTALL)
_CHANGE_RECORD: Final = re.compile(rb":([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([A-Z])")
_LINES_RECORD: Final = re.compile(rb"([0-9]+|-)\t([0-9]+|-)\t(.+)", re.DOTALL)
_PARENT_HEADER: Final = re.compile(rb"parent ([0-9a-f]{40})")
_SIZE_RECORD: Final = re.compile(rb"([0-9a-f]{40}) blob ([0-9]+)")
# At most 11 digits, so that every accepted value is a date Python can hold.
_TIMESTAMP: Final = re.compile(r"[0-9]{1,11}")

# Everything a git process may see of the user's environment.
_PASSED_VARIABLES: Final = (
    "PATH",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
)
_FIXED_VARIABLES: Final = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_LFS_SKIP_SMUDGE": "1",
    # A downloaded path is a name, never a pattern.
    "GIT_LITERAL_PATHSPECS": "1",
    # A missing object is an error, not one more download.
    "GIT_NO_LAZY_FETCH": "1",
    "LC_ALL": "C",
}
_CONFIG: Final = (
    "credential.helper=",
    "core.hooksPath=/dev/null",
    "protocol.allow=never",
    "fetch.fsckObjects=true",
    "submodule.recurse=false",
    "gc.auto=0",
    "maintenance.auto=false",
)


class GitError(EvalError):
    """A git process failed, ran out of time or could not be started."""

    def __init__(
        self, command: str, returncode: int | None, stderr: str, *, timed_out: bool = False
    ) -> None:
        if timed_out:
            reason = "timed out"
        elif returncode is None:
            reason = "could not be started"
        else:
            reason = f"failed with status {returncode}"
        lines = stderr.strip().split("\n")
        detail = f": {shown(lines[-1])}" if lines[-1] else ""
        super().__init__(f"git {command} {reason}{detail}")
        self.command = command
        self.returncode = returncode
        self.stderr = stderr
        self.timed_out = timed_out


class ListingTooLong(DataError):
    """git listed more than ``MAX_LISTING_BYTES``, and was stopped there."""


class ObjectMissing(DataError):
    """The object is not in the stored repository. It was never fetched."""


def split_repo(repo: str) -> tuple[str, str]:
    """``owner/name`` as two plain names, each usable as one URL or path segment."""
    parts = repo.split("/")
    if len(parts) != 2:
        raise DataError(f"repository is not owner/name: {shown(repo)}")
    for part in parts:
        checked(_NAME, part, "repository name")
        if part in {".", ".."} or part.startswith("-"):
            raise DataError(f"repository name is not allowed: {shown(repo)}")
    return parts[0], parts[1]


def checked_commit(commit: str) -> str:
    """The commit id, when it is exactly 40 lower-case hex characters."""
    return checked(_OBJECT_ID, commit, "commit id")


@dataclass(frozen=True)
class TreeEntry:
    """One line of a git tree. The path is as downloaded and not validated."""

    mode: str
    kind: str
    oid: str
    path: bytes


@dataclass(frozen=True)
class ChangedPath:
    """One path that differs between two trees. The path is as downloaded and not validated."""

    status: str
    old_mode: str
    new_mode: str
    old_oid: str
    new_oid: str
    path: bytes


def _subcommand(args: Sequence[str]) -> str:
    """The first argument that is not a part of a ``-c`` or ``-C`` pair."""
    at = 0
    while args[at] in {"-c", "-C"}:
        at += 2
    return args[at]


@contextmanager
def _file_size_limit() -> Generator[None]:
    """A process started inside gets the limit. This process has it only for that moment."""
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    known = [limit for limit in (soft, hard, MAX_FILE_BYTES) if limit != resource.RLIM_INFINITY]
    resource.setrlimit(resource.RLIMIT_FSIZE, (min(known), hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


class SignalExit(SystemExit):
    """The exit after a signal.

    A class of its own, because a system under test can call ``sys.exit`` as well, and that says
    nothing about whether this command should end.
    """


@contextmanager
def exit_on_signals() -> Generator[None]:
    """Turn a closed terminal and a polite kill into an exit, which ends git and cleans up.

    A signal to this program does not reach git, which is in a group of its own.
    """

    def leave(number: int, frame: object) -> NoReturn:
        raise SignalExit(128 + number)

    # What is ignored stays ignored, as under nohup.
    numbers = [
        number
        for number in (signal.SIGHUP, signal.SIGTERM)
        if signal.getsignal(number) is not signal.SIG_IGN
    ]
    before = {number: signal.signal(number, leave) for number in numbers}
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


@contextmanager
def _signals_held() -> Generator[Callable[[], None]]:
    """Note the signals that end a command until the release, which is the value.

    The release puts the handlers back and then delivers what was noted. It can be interrupted at
    any point by a signal that arrives meanwhile, so it forgets nothing before it is done.
    """
    if threading.current_thread() is not threading.main_thread():
        # Python runs the handlers in the main thread only, and only there they can be replaced.
        yield lambda: None
        return
    before: dict[signal.Signals, Callable[..., Any] | int] = {}
    noted: list[int] = []

    def note(number: int, frame: object) -> None:
        if number not in noted:
            noted.append(number)

    def release() -> None:
        for number in tuple(before):
            signal.signal(number, before[number])
            del before[number]
        while noted:
            signal.raise_signal(noted.pop(0))

    try:
        for number in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            handler = signal.getsignal(number)
            # What is ignored stays ignored. None is a handler that Python cannot put back.
            if handler is not None and handler is not signal.SIG_IGN:
                before[number] = handler
                signal.signal(number, note)
        yield release
    finally:
        try:
            # Also when git did not start, and what is left when a signal cut the release off.
            release()
        finally:
            for number, handler in before.items():
                signal.signal(number, handler)


def _end_group(process: subprocess.Popen[bytes]) -> None:
    """End a process and all it started: git leaves a transfer to a child of its own."""
    # On macOS a group in which every process has ended gives a permission error.
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


class GitClient:
    """Builds and runs git command lines.

    ``file_remotes`` exists for the tests: it replaces the host by a local directory and https by
    the ``file`` protocol. The command line never sets it.
    """

    def __init__(self, home: Path, *, file_remotes: Path | None = None) -> None:
        # Absolute, because the working directory of a git process is its repository.
        self._home = home.absolute()
        self._file_remotes = None if file_remotes is None else file_remotes.absolute()

    def remote_url(self, repo: str) -> str:
        owner, name = split_repo(repo)
        if self._file_remotes is not None:
            return (self._file_remotes / owner / name).as_uri()
        return f"https://github.com/{owner}/{name}"

    def environment(self) -> dict[str, str]:
        """The whole environment of a git process, built from nothing."""
        self._home.mkdir(parents=True, exist_ok=True)
        # git and curl read ~/.netrc and ~/.config, so the home directory has to stay empty.
        if any(self._home.iterdir()):
            raise CacheError(f"the home directory for git is not empty: {self._home}")
        passed = {name: os.environ[name] for name in _PASSED_VARIABLES if name in os.environ}
        return {**passed, **_FIXED_VARIABLES, "HOME": str(self._home)}

    def command(self, args: Sequence[str], *, git_dir: Path | None, network: bool) -> list[str]:
        command = ["git"]
        if git_dir is not None:
            # Not -C: the cache is inside another repository, which git would then find.
            command.append(f"--git-dir={git_dir.absolute()}")
        config: list[str] = [*_CONFIG]
        if network:
            protocol = "https" if self._file_remotes is None else "file"
            config.append(f"protocol.{protocol}.allow=always")
        for pair in config:
            command += ["-c", pair]
        return [*command, *args]

    def run(
        self,
        args: Sequence[str],
        *,
        git_dir: Path | None = None,
        network: bool = False,
        stdin: bytes = b"",
        max_output: int | None = None,
    ) -> bytes:
        """Standard output of a git command; anything but a normal end is a ``GitError``."""
        name = _subcommand(args)
        command = self.command(args, git_dir=git_dir, network=network)
        environment = self.environment()
        timed_out = threading.Event()
        # Files, so that git never waits for this process to write or read while it reads or writes.
        with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as messages:
            given.write(stdin)
            given.seek(0)
            # Between the return of Popen and the block that ends git, nobody would end it.
            with _signals_held() as release:
                try:
                    with _file_size_limit():
                        process = subprocess.Popen(
                            command,
                            cwd=self._home if git_dir is None else git_dir,
                            env=environment,
                            stdin=given,
                            stdout=subprocess.PIPE,
                            stderr=messages,
                            # A group of its own, so that all of it can be ended.
                            start_new_session=True,
                        )
                except OSError as error:
                    # No git program, or no such repository directory.
                    raise GitError(name, None, str(error)) from error

                def expire() -> None:
                    timed_out.set()
                    _end_group(process)

                timer = threading.Timer(
                    NETWORK_TIMEOUT_SECONDS if network else LOCAL_TIMEOUT_SECONDS, expire
                )
                with process:
                    assert process.stdout is not None
                    try:
                        release()
                        timer.start()
                        out = process.stdout.read(-1 if max_output is None else max_output + 1)
                        if max_output is not None and len(out) > max_output:
                            raise ListingTooLong(f"git {name} listed more than {max_output} bytes")
                        process.wait()
                    except BaseException:
                        # Also an interrupt from the keyboard, which does not reach the new group.
                        _end_group(process)
                        raise
                    finally:
                        timer.cancel()
            # The end says what went wrong. Before it there can be a line for every object.
            size = messages.seek(0, os.SEEK_END)
            messages.seek(max(0, size - MAX_MESSAGE_BYTES))
            stderr = messages.read().decode("utf-8", "backslashreplace")
        if timed_out.is_set():
            raise GitError(name, None, "", timed_out=True)
        if process.returncode != 0:
            raise GitError(name, process.returncode, stderr)
        return out

    def new_repository(self, git_dir: Path, repo: str) -> BareRepository:
        """An empty bare repository with ``repo`` as its only remote."""
        url = self.remote_url(repo)
        git_dir.mkdir(parents=True)
        self.run(["init", "-q", "--bare", "--template="], git_dir=git_dir)
        self.run(["remote", "add", "origin", url], git_dir=git_dir)
        return BareRepository(self, git_dir)

    def open_repository(self, git_dir: Path, repo: str) -> BareRepository:
        """A repository that was made earlier, when ``repo`` still is its only remote address."""
        out = self.run(["config", "--get-all", "remote.origin.url"], git_dir=git_dir)
        expected = self.remote_url(repo)
        if out != f"{expected}\n".encode():
            raise DataError(f"the stored repository has another origin than {expected}")
        return BareRepository(self, git_dir)


def clean_head(client: GitClient, directory: Path) -> str:
    """The commit of the working tree that ``directory`` belongs to, when nothing in it differs.

    Files that git ignores do not count. The messages name no file.
    """
    where = ["-C", str(directory.absolute())]
    try:
        commit = client.run([*where, "rev-parse", "--verify", "HEAD^{commit}"])
        tracked = client.run([*where, "ls-files", "-z", "--", "."])
        changed = client.run([*where, "status", "--porcelain", "-z", "--untracked-files=all"])
    except GitError as error:
        if error.returncode is None:
            raise
        raise EvalError("the measured code is not in a git working tree with a commit") from None
    if not tracked:
        # A copy of the code below a working tree, for example in its virtual environment.
        raise EvalError("the measured code is not a part of the git working tree around it")
    if changed:
        raise EvalError("the working tree has changes or untracked files, so no commit names it")
    return checked_commit(commit.decode("ascii", "backslashreplace").strip())


class BareRepository:
    """A local repository that holds only what was asked for."""

    def __init__(self, client: GitClient, git_dir: Path) -> None:
        self._client = client
        self._git_dir = git_dir

    def _run(self, *args: str, network: bool = False, stdin: bytes = b"") -> bytes:
        return self._client.run(args, git_dir=self._git_dir, network=network, stdin=stdin)

    def _list(self, *args: str) -> bytes:
        """The output of a command whose length the download decides."""
        return self._client.run(args, git_dir=self._git_dir, max_output=MAX_LISTING_BYTES)

    def fetch_commit(self, commit: str, *, depth: int = 1) -> None:
        """Fetch a commit and its trees, without file contents."""
        checked_commit(commit)
        self._run(
            *("fetch", "-q", "--depth", str(depth), "--filter=blob:none"),
            *("--no-tags", "--no-write-fetch-head", "origin", commit),
            network=True,
        )
        try:
            answer = self._run("rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
        except GitError as error:
            if error.returncode != 1:
                raise
            answer = b"an object that is not a commit"
        found = answer.decode("ascii", "backslashreplace").strip()
        # The id of an annotated tag can be fetched too, and stands for another commit.
        if found != commit:
            raise VerificationError(Mismatch.COMMIT, commit, shown(found))

    def commit_time(self, commit: str) -> int:
        """When the commit was made, in seconds, as it says itself."""
        out = self._run("log", "-1", "--format=%ct", checked_commit(commit))
        return int(checked(_TIMESTAMP, out.decode("ascii", "backslashreplace").strip(), "date"))

    def earliest_date(self, commit: str) -> date:
        """The earlier of its two dates: when it was written, and when it was put in its place."""
        out = self._run("log", "-1", "--format=%at", checked_commit(commit))
        text = out.decode("ascii", "backslashreplace").strip()
        written = int(checked(_TIMESTAMP, text, "date"))
        return datetime.fromtimestamp(min(written, self.commit_time(commit)), UTC).date()

    def commit_date(self, commit: str) -> date:
        return datetime.fromtimestamp(self.commit_time(commit), UTC).date()

    def list_tree(self, commit: str, paths: Sequence[str] = ()) -> list[TreeEntry]:
        """Every file entry below the paths, or of the whole tree."""
        out = self._list("ls-tree", "-r", "-z", checked_commit(commit), "--", *paths)
        entries: list[TreeEntry] = []
        for record in out.split(b"\0")[:-1]:
            match = _TREE_RECORD.fullmatch(record)
            if match is None:
                raise DataError(f"git listed a tree entry in an unknown form: {shown(record)}")
            mode, kind, oid, path = match.groups()
            entries.append(TreeEntry(mode.decode(), kind.decode(), oid.decode(), path))
        return entries

    def ask_remote(self) -> None:
        """Ask the server for its default branch: a request that needs an answer to end well."""
        self._run("ls-remote", "--exit-code", "origin", "HEAD", network=True)

    def parents(self, commit: str) -> tuple[str, ...]:
        """The parents that the commit itself names.

        Not from ``rev-list``: in a shallow repository its answer depends on what was fetched last.
        """
        header, _, _ = self._list("cat-file", "commit", checked_commit(commit)).partition(b"\n\n")
        matches = (_PARENT_HEADER.fullmatch(line) for line in header.split(b"\n"))
        return tuple(match[1].decode("ascii") for match in matches if match is not None)

    def changed_paths(self, old: str, new: str) -> list[ChangedPath]:
        """Every path that differs between two commits. A renamed file is two of them."""
        commits = (checked_commit(old), checked_commit(new))
        out = self._list("diff-tree", "-r", "--no-renames", "--raw", "-z", *commits)
        fields = out.split(b"\0")[:-1]
        changes: list[ChangedPath] = []
        for record, path in batched(fields, 2):
            match = _CHANGE_RECORD.fullmatch(record)
            if match is None:
                raise DataError(f"git listed a change in an unknown form: {shown(record)}")
            old_mode, new_mode, old_oid, new_oid, status = (
                part.decode() for part in match.groups()
            )
            changes.append(ChangedPath(status, old_mode, new_mode, old_oid, new_oid, path))
        return changes

    def changed_lines(self, old: str, new: str, path: str) -> int | None:
        """Lines added plus lines deleted in one file, or None when git calls it binary."""
        out = self._run(
            *("diff", "--numstat", "-z", "--no-renames", "--no-ext-diff", "--no-textconv"),
            *(checked_commit(old), checked_commit(new), "--", path),
        )
        # A file that became a directory of the same name gives a record for each file below too.
        for record in out.split(b"\0")[:-1]:
            match = _LINES_RECORD.fullmatch(record)
            if match is None:
                raise DataError(f"git counted lines in an unknown form: {shown(record)}")
            added, deleted, found = match.groups()
            if found == path.encode("utf-8"):
                return None if b"-" in (added, deleted) else int(added) + int(deleted)
        raise DataError(f"git counted no lines for {shown(path)}")

    def diff(self, old: str, new: str, paths: Sequence[str] = (), *, context: int = 3) -> bytes:
        """The unified diff between two commits, of the given paths or of all of them.

        Every option that could give another text is set, so that two machines write the same. It
        holds the content of a binary file too, so it can be applied where only ``old`` is.
        """
        return self._run(
            *("diff", "--binary", "--full-index", f"-U{context}", "--no-color", "--no-ext-diff"),
            *("--no-textconv", "--no-renames", "--diff-algorithm=myers"),
            *("--src-prefix=a/", "--dst-prefix=b/"),
            *(checked_commit(old), checked_commit(new), "--", *paths),
        )

    def fetch_blobs(self, oids: Iterable[str]) -> None:
        """Fetch all the given blobs in one request."""
        wanted = _distinct(oids)
        if not wanted:
            return
        self._run(
            *("-c", "fetch.negotiationAlgorithm=noop"),
            *("fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head"),
            *("--recurse-submodules=no", "--filter=blob:none", "--stdin"),
            network=True,
            stdin=_as_lines(wanted),
        )

    def blob_sizes(self, oids: Iterable[str]) -> dict[str, int]:
        """The size of each blob, from its header."""
        wanted = _distinct(oids)
        if not wanted:
            return {}
        out = self._run("cat-file", "--batch-check", stdin=_as_lines(wanted))
        lines = out.split(b"\n")[:-1]
        if len(lines) != len(wanted):
            raise DataError("git did not answer for every object")
        return {oid: _size_from_header(line, oid) for oid, line in zip(wanted, lines, strict=True)}

    def read_blobs(self, oids: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        """Each distinct blob once, as id and content."""
        for group in batched(_distinct(oids), READ_GROUP):
            out = self._run("cat-file", "--batch", stdin=_as_lines(group))
            at = 0
            for oid in group:
                end = out.find(b"\n", at)
                if end < 0:
                    raise DataError("git did not answer for every object")
                size = _size_from_header(out[at:end], oid)
                start = end + 1
                at = start + size + 1
                if len(out) < at:
                    raise DataError(f"git ended inside object {oid}")
                yield oid, out[start : start + size]


def _distinct(oids: Iterable[str]) -> list[str]:
    return sorted({checked(_OBJECT_ID, oid, "object id") for oid in oids})


def _as_lines(oids: Iterable[str]) -> bytes:
    return "".join(f"{oid}\n" for oid in oids).encode("ascii")


def _size_from_header(header: bytes, oid: str) -> int:
    """The size in ``<oid> blob <size>``. For an absent object git answers ``<oid> missing``."""
    if header == f"{oid} missing".encode("ascii"):
        raise ObjectMissing(f"object {oid} is not in the stored repository")
    match = _SIZE_RECORD.fullmatch(header)
    if match is None or match[1].decode("ascii") != oid:
        raise DataError(f"object {oid} cannot be read as a file: {shown(header)}")
    return int(match[2])

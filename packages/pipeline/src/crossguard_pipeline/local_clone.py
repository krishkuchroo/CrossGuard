"""A ``ReviewContext`` built from a local git clone, for the one-shot driver.

``local_clone`` turns a pull request's commit ids and a clone that holds those
commits into the three trees, the changed-file list and the commit messages the
stages read. What each part anchors on, and why the pull request cannot change
that anchor:

* The commits are the ids in the event (or the GitHub port's answer) and the
  objects the clone holds under those ids. An id is used only as 40 or 64
  lower-case hexadecimal characters, so no name of the pull request is ever
  resolved.
* Attributes, filters, hooks and line-ending rules are read from nothing the
  pull request or the clone's configuration holds. Every command that reads an
  object runs in a private bare repository made here, which borrows the clone's
  objects through ``objects/info/alternates`` and has no configuration, hooks,
  attributes file or refs of the clone. Trees are written with the empty tree
  as the attribute source, so a ``.gitattributes`` inside a tree is content.
  The clone itself is asked four read-only questions that read no object: where
  its objects are, which hash it uses, what ``refs/remotes/origin/HEAD`` points
  to, and the ids of branch refs named in full.
* The manifest is the ``security-arch.yaml`` of the default branch's tree. The
  default branch is looked up among branch refs by its whole name, so a tag of
  that name cannot stand in for it, and the head's own manifest never judges.
* Raw scanner output can hold source text, so ``artifact_dir`` is inside the
  one temporary directory this module makes, which holds everything else too
  and is removed when the ``with`` block ends, however it ends.

Nothing is written to the clone: no checkout, no worktree, no index, no ref.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from .conformance import MANIFEST_PATH, parse_manifest
from .scanning.fs import read_regular
from .scanning.runner import FALLBACK_PATH
from .types import ChangedFile, PullRequestRef, ReviewContext

GIT_TIMEOUT_S: Final = 120.0
"""The time one git process may take."""
MAX_COMMIT_MESSAGES: Final = 100
"""The most commit messages read from the pull request's history."""
MANIFEST_MAX_BYTES: Final = 1_000_000
"""The largest ``security-arch.yaml`` read from the default-branch tree."""

TEMP_PREFIX: Final = "crossguard-clone-"

_OBJECT_FORMATS: Final[Mapping[str, int]] = {"sha1": 40, "sha256": 64}
"""Hash name to the length of an object id in hexadecimal characters."""
_HEX_RE: Final = re.compile(r"[0-9a-f]+")
_CLONE_SWITCHES: Final = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null")
_ORIGIN_HEAD: Final = "refs/remotes/origin/HEAD"
_FULL_NAME_PREFIXES: Final = ("refs/heads/", "refs/remotes/")
_REF_FORMAT: Final = "--format=%(objectname) %(refname)"
_USAGE_EXIT: Final = 129
"""git's exit status for an option it does not know."""

_NOT_STARTED: Final = "git could not be started for {sub}: check that git is installed and on PATH"
_TIMED_OUT: Final = "git {sub} did not finish within the time limit"
_FAILED: Final = "git {sub} failed"
_TOO_OLD: Final = "git {sub} refused an option of this driver: git 2.41 or later is needed"
_NOT_A_REPOSITORY: Final = (
    "git rev-parse found no repository: check that --repo-dir is a git repository "
    "that the current user owns"
)
_BAD_OBJECT_FORMAT: Final = "git rev-parse named an object format this driver does not know"
_BAD_OBJECT_DIR: Final = "git rev-parse named an object directory that cannot be used"
_NO_ORIGIN_HEAD: Final = (
    "git symbolic-ref found no default branch of the remote origin: pass --default-branch"
)
_UNKNOWN_DEFAULT: Final = (
    "the default branch is not a branch of the clone (git for-each-ref): "
    "pass --default-branch with a branch name or a full ref name"
)
_AMBIGUOUS_DEFAULT: Final = (
    "the default branch name fits two remote-tracking branches (git for-each-ref): "
    "pass --default-branch with the full ref name"
)
_DASH_DEFAULT: Final = "the default branch name starts with a dash: pass a branch name"
_BAD_ID: Final = (
    "the {role} commit id is not a full lower-case object id of the clone's object format"
)
_MISSING_COMMIT: Final = "git cat-file did not find the {role} commit in the clone: fetch it"
_NOT_A_COMMIT: Final = "git cat-file says the {role} id is not a commit"
_NO_MERGE_BASE: Final = "git merge-base found no common ancestor of the base and the head"
_MERGE_BASE_FAILED: Final = "git merge-base failed: if the clone is shallow, deepen it"
_BAD_ANSWER: Final = "git {sub} gave an answer this driver cannot read"
_DIFFERS: Final = (
    "a file written by git checkout-index is not the blob git ls-tree names for its path: "
    "the tree cannot be used"
)
_BUILD_FAILED: Final = (
    "the review context could not be built: a file or directory of the driver "
    "could not be made or read"
)


class CloneError(Exception):
    """The clone cannot give a review context.

    The message is written by this module from a fixed text and, where a git
    process is involved, the name of its subcommand. It never holds git's
    output, a path or a ref name, so it can be printed as it is.
    """


@dataclass(frozen=True)
class _Workspace:
    """The driver's temporary directory. Everything the driver writes is in it."""

    root: Path
    home: Path
    config_home: Path
    empty: Path
    """Working directory of every git process and work tree of the private repository."""
    git_dir: Path
    trees: Path
    artifacts: Path
    timeout_s: float

    @classmethod
    def make(cls, root: Path, timeout_s: float) -> _Workspace:
        ws = cls(
            root=root,
            home=root / "home",
            config_home=root / "config",
            empty=root / "empty",
            git_dir=root / "private.git",
            trees=root / "trees",
            artifacts=root / "artifacts",
            timeout_s=timeout_s,
        )
        for path in (ws.home, ws.config_home, ws.empty, ws.trees, ws.artifacts):
            path.mkdir()
        return ws


def _run_git(
    ws: _Workspace,
    subcommand: str,
    argv: Sequence[str],
    *,
    index: Path | None = None,
    failed: str = _FAILED,
    on_exit: Mapping[int, str] | None = None,
) -> bytes:
    """Run one git process and return its standard output. Every git call goes through here.

    The environment is built from nothing: no variable of this process reaches
    git except ``PATH``. ``HOME`` and ``XDG_CONFIG_HOME`` are empty private
    directories and the system and global configuration and attributes are
    switched off, so no configuration outside the repository git is pointed at
    is read. Nothing is fetched, nothing is asked on a terminal and no optional
    lock is taken. Standard input is closed, the working directory is an empty
    private directory and the process has ``ws.timeout_s`` to finish.

    Raises ``CloneError`` naming ``subcommand`` when git cannot be started, does
    not finish in time or exits non-zero: ``on_exit`` gives the text for one
    exit status, ``failed`` for any other. git's own output is never part of it.
    """
    env = {
        "PATH": os.environ.get("PATH") or FALLBACK_PATH,
        "HOME": str(ws.home),
        "XDG_CONFIG_HOME": str(ws.config_home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "LC_ALL": "C",
    }
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    try:
        done = subprocess.run(
            ["git", *argv],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            cwd=ws.empty,
            env=env,
            timeout=ws.timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise CloneError(_TIMED_OUT.format(sub=subcommand)) from None
    except (OSError, ValueError):
        raise CloneError(_NOT_STARTED.format(sub=subcommand)) from None
    if done.returncode == 0:
        return done.stdout
    if on_exit is not None and done.returncode in on_exit:
        raise CloneError(on_exit[done.returncode].format(sub=subcommand))
    if done.returncode == _USAGE_EXIT:
        raise CloneError(_TOO_OLD.format(sub=subcommand))
    raise CloneError(failed.format(sub=subcommand))


def _ask_clone(
    ws: _Workspace, repo_dir: str, subcommand: str, *args: str, failed: str = _FAILED
) -> bytes:
    """One of the four read-only questions to the clone itself.

    These are the only git processes that run with ``-C``: where the objects
    are, which hash is used, what a symbolic ref points to, and the ids of refs
    named in full. None reads an object, so none can start a fetch in a partial
    clone, and the file-system monitor and hooks of the clone are switched off
    for them.
    """
    argv = ["-C", repo_dir, *_CLONE_SWITCHES, subcommand, *args]
    return _run_git(ws, subcommand, argv, failed=failed)


def _private(
    ws: _Workspace,
    subcommand: str,
    *args: str,
    failed: str = _FAILED,
    on_exit: Mapping[int, str] | None = None,
) -> bytes:
    """A command in the private repository that writes no tree."""
    argv = [f"--git-dir={ws.git_dir}", subcommand, *args]
    return _run_git(ws, subcommand, argv, failed=failed, on_exit=on_exit)


def _one_line(data: bytes) -> bytes:
    return data.removesuffix(b"\n")


def _is_object_id(text: str, hex_len: int) -> bool:
    return len(text) == hex_len and _HEX_RE.fullmatch(text) is not None


def _printable_name(name: str) -> bool:
    """Whether ``name`` can be a ref name on a git command line."""
    if not name or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        return False
    try:
        os.fsencode(name)
    except ValueError:
        return False
    return True


def _default_branch_commit(
    ws: _Workspace, repo_dir: str, default_branch: str | None, hex_len: int
) -> str:
    """The id the default branch's ref holds, found among branch refs by whole name.

    This is not ``rev-parse``. ``rev-parse main^{commit}`` and ``rev-parse
    origin/main^{commit}`` answer with a tag of that name when there is one,
    and ``rev-parse --verify refs/remotes/origin/gone`` falls back to a tag
    called ``refs/remotes/origin/gone``: whoever may push a tag could then
    choose the manifest that judges the pull request. Peeling also reads the
    object, which in a partial clone starts the program the clone names for
    fetching. ``for-each-ref`` with full names lists refs and reads no object.

    A value that starts with ``refs/heads/`` or ``refs/remotes/`` is one full
    name, and so must be what ``symbolic-ref`` answers when no value is given.
    Any other value N asks for ``refs/remotes/origin/N``, ``refs/remotes/N``
    and ``refs/heads/N`` in one call. ``for-each-ref`` also lists refs a name
    is a prefix or a pattern of, so a line counts only when its ref name,
    compared as bytes, equals a name asked for. Two remote names with different
    ids ask for the full name; otherwise the remote one counts, then the local
    one. The value is only ever part of an argument that starts with ``refs/``,
    so it cannot be read as an option.
    """
    if default_branch is None:
        answer = _ask_clone(ws, repo_dir, "symbolic-ref", _ORIGIN_HEAD, failed=_NO_ORIGIN_HEAD)
        name = os.fsdecode(_one_line(answer))
        if not name.startswith(_FULL_NAME_PREFIXES) or not _printable_name(name):
            raise CloneError(_UNKNOWN_DEFAULT)
        first: tuple[str, ...] = (name,)
        then: tuple[str, ...] = ()
    else:
        if default_branch.startswith("-"):
            raise CloneError(_DASH_DEFAULT)
        if not _printable_name(default_branch):
            raise CloneError(_UNKNOWN_DEFAULT)
        if default_branch.startswith(_FULL_NAME_PREFIXES):
            first, then = (default_branch,), ()
        else:
            first = (f"refs/remotes/origin/{default_branch}", f"refs/remotes/{default_branch}")
            then = (f"refs/heads/{default_branch}",)
    asked = {os.fsencode(name): name for name in (*first, *then)}
    ids: dict[str, str] = {}
    for line in _ask_clone(ws, repo_dir, "for-each-ref", _REF_FORMAT, *asked.values()).split(b"\n"):
        object_id, _, refname = line.partition(b" ")
        if refname in asked:
            ids[asked[refname]] = object_id.decode("ascii", errors="replace")
    first_ids = {ids[name] for name in first if name in ids}
    if len(first_ids) > 1:
        raise CloneError(_AMBIGUOUS_DEFAULT)
    found = next(iter(first_ids), None) or next((ids[n] for n in then if n in ids), None)
    if found is None:
        raise CloneError(_UNKNOWN_DEFAULT)
    if not _is_object_id(found, hex_len):
        raise CloneError(_BAD_ANSWER.format(sub="for-each-ref"))
    return found


def _private_repository(ws: _Workspace, repo_dir: str) -> str:
    """Make the private bare repository over the clone's objects; return its hash's name.

    The repository has no template, so no hook and no ``info/attributes``, and
    its only link to the clone is one line in ``objects/info/alternates``.
    """
    objects = _one_line(
        _ask_clone(
            ws,
            repo_dir,
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
            failed=_NOT_A_REPOSITORY,
        )
    )
    if not objects.startswith(b"/") or b"\n" in objects or b"\x00" in objects:
        raise CloneError(_BAD_OBJECT_DIR)
    name = _one_line(_ask_clone(ws, repo_dir, "rev-parse", "--show-object-format"))
    object_format = name.decode("ascii", errors="replace")
    if object_format not in _OBJECT_FORMATS:
        raise CloneError(_BAD_OBJECT_FORMAT)
    init = ["init", "-q", "--bare", "--template=", f"--object-format={object_format}"]
    _run_git(ws, "init", [*init, str(ws.git_dir)])
    (ws.git_dir / "objects" / "info" / "alternates").write_bytes(objects + b"\n")
    return object_format


def _require_commit(ws: _Workspace, object_id: str, hex_len: int, role: str) -> str:
    """``object_id`` when it is a full id of a commit the private repository can read.

    A full id is never looked up as a name, and an id of another length would
    be read as an abbreviation, so the length must be the object format's.
    """
    if not _is_object_id(object_id, hex_len):
        raise CloneError(_BAD_ID.format(role=role))
    kind = _private(ws, "cat-file", "-t", object_id, failed=_MISSING_COMMIT.format(role=role))
    if _one_line(kind) != b"commit":
        raise CloneError(_NOT_A_COMMIT.format(role=role))
    return object_id


def _merge_base(ws: _Workspace, base: str, head: str, hex_len: int) -> str:
    out = _private(
        ws, "merge-base", base, head, failed=_MERGE_BASE_FAILED, on_exit={1: _NO_MERGE_BASE}
    )
    first = out.split(b"\n", 1)[0].decode("ascii", errors="replace")
    if not _is_object_id(first, hex_len):
        raise CloneError(_BAD_ANSWER.format(sub="merge-base"))
    return first


_DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CHUNK: Final = 1 << 20
_FILE_MODES: Final = (b"100644", b"100755")
_LINK_MODE: Final = b"120000"
_SUBMODULE_MODE: Final = b"160000"


def _blob_header(size: int) -> bytes:
    """What git hashes in front of a blob of ``size`` bytes."""
    return b"blob %d\x00" % size


def _file_is_blob(parent: int, name: bytes, object_format: str, object_id: bytes) -> bool:
    fd = os.open(name, _FILE_FLAGS, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return False
        digest = hashlib.new(object_format, _blob_header(info.st_size))
        read = 0
        while chunk := os.read(fd, _CHUNK):
            digest.update(chunk)
            read += len(chunk)
        return read == info.st_size and digest.hexdigest().encode("ascii") == object_id
    finally:
        os.close(fd)


def _entry_is_as_stored(
    root: int, path: bytes, mode: bytes, object_format: str, object_id: bytes
) -> bool:
    """Whether the entry at ``path`` under the open directory ``root`` is what git stores.

    The path is reached one component at a time on its raw bytes, and no
    component may be a symbolic link, as ``scanning.fs`` does for text paths.
    That module's validation refuses names this comparison must still handle,
    such as one that is not UTF-8.
    """
    parts = path.split(b"/")
    if any(part in (b"", b".", b"..") for part in parts):
        return False
    parent = os.dup(root)
    try:
        for part in parts[:-1]:
            below = os.open(part, _DIR_FLAGS, dir_fd=parent)
            os.close(parent)
            parent = below
        name = parts[-1]
        if mode in _FILE_MODES:
            return _file_is_blob(parent, name, object_format, object_id)
        if mode == _LINK_MODE:
            target = os.readlink(name, dir_fd=parent)
            digest = hashlib.new(object_format, _blob_header(len(target)) + target)
            return digest.hexdigest().encode("ascii") == object_id
        if mode == _SUBMODULE_MODE:
            return stat.S_ISDIR(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode)
        return False
    except OSError:
        return False
    finally:
        os.close(parent)


def _require_tree_as_stored(ws: _Workspace, commit: str, dest: Path, object_format: str) -> None:
    """Compare the written tree of ``commit`` with git's own list of it.

    For every entry of ``ls-tree -r``: a file's bytes (modes 100644 and
    100755) and a symbolic link's target (120000) must hash to the entry's id,
    as ``blob <size>``, a NUL and the bytes, with the repository's hash, computed
    here. A submodule entry (160000) must be the directory git makes for it. A
    missing or different entry, and a mode not named here, raise ``CloneError``.

    The check depends only on git's object ids. It therefore also catches an
    attribute source nobody thought of, a name the file system refuses and two
    names the file system folds into one: whatever made the bytes on disk
    differ from the blob, the pull request cannot make the two hashes agree.
    """
    entries = _private(ws, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\x00")
    if entries.pop() != b"":
        raise CloneError(_BAD_ANSWER.format(sub="ls-tree"))
    root = os.open(dest, _DIR_FLAGS)
    try:
        for entry in entries:
            described, tab, path = entry.partition(b"\t")
            fields = described.split(b" ")
            if not tab or len(fields) != 3:
                raise CloneError(_BAD_ANSWER.format(sub="ls-tree"))
            mode, _, object_id = fields
            if not _entry_is_as_stored(root, path, mode, object_format, object_id):
                raise CloneError(_DIFFERS)
    finally:
        os.close(root)


def _write_tree(ws: _Workspace, commit: str, empty_tree: str, object_format: str) -> Path:
    """Write the tree of ``commit`` into a directory of its own and return it.

    ``read-tree`` fills a private index and ``checkout-index`` writes it out
    under a prefix; the clone's index and work tree are not involved. The
    attribute source is the empty tree, so no ``.gitattributes`` of the tree
    being written changes a line ending, an encoding or an ``$Id$``, and none
    names a filter. What was written is then compared with what git stores.
    """
    dest = ws.trees / commit
    dest.mkdir()
    index = ws.root / f"index-{commit}"
    common = [
        f"--git-dir={ws.git_dir}",
        f"--work-tree={ws.empty}",
        f"--attr-source={empty_tree}",
    ]
    _run_git(ws, "read-tree", [*common, "read-tree", commit], index=index)
    _run_git(
        ws, "checkout-index", [*common, "checkout-index", "-a", f"--prefix={dest}/"], index=index
    )
    _require_tree_as_stored(ws, commit, dest, object_format)
    return dest


_Status = Literal["added", "modified", "removed", "renamed"]
_STATUSES: Final[Mapping[bytes, _Status]] = {
    b"A": "added",
    b"M": "modified",
    b"T": "modified",
    b"D": "removed",
}
_RENAME_RE: Final = re.compile(rb"R[0-9]{1,3}")


def _decode_path(raw: bytes) -> str:
    """A path as text. One that is not UTF-8 keeps its bytes as backslash
    escapes, so it fails ``validate_repo_path`` and the scan stage reports it."""
    return raw.decode("utf-8", errors="backslashreplace")


def parse_changed_files(data: bytes) -> tuple[ChangedFile, ...]:
    """The changed files in the output of ``diff-tree -r -z -M --name-status``.

    ``A`` is added, ``M`` and ``T`` (a file that became a link, or the other
    way round) are modified, ``D`` is removed, and ``R`` with its score is
    renamed, with the old name in ``previous_path``. Raises ``CloneError`` for
    any other status and for a list that ends in the middle of an entry: an
    entry left out would be a file no stage looks at.
    """
    fields = data.split(b"\x00")
    if fields.pop() != b"":
        raise CloneError(_BAD_ANSWER.format(sub="diff-tree"))
    rest = iter(fields)
    changed: list[ChangedFile] = []
    for code in rest:
        if _RENAME_RE.fullmatch(code):
            old, new = next(rest, b""), next(rest, b"")
            if not old or not new:
                raise CloneError(_BAD_ANSWER.format(sub="diff-tree"))
            changed.append(
                ChangedFile(
                    path=_decode_path(new), status="renamed", previous_path=_decode_path(old)
                )
            )
            continue
        status = _STATUSES.get(code)
        path = next(rest, b"")
        if status is None or not path:
            raise CloneError(_BAD_ANSWER.format(sub="diff-tree"))
        changed.append(ChangedFile(path=_decode_path(path), status=status))
    return tuple(changed)


def parse_messages(data: bytes) -> tuple[str, ...]:
    """The commit messages in the output of ``log --format=%B%x00``, newest first.

    At most ``MAX_COMMIT_MESSAGES``. Bytes that are not UTF-8 become
    replacement characters. The text is the pull request author's.
    """
    parts = data.split(b"\x00")[:-1]
    messages = [
        part.decode("utf-8", errors="replace").strip("\n") for part in parts[:MAX_COMMIT_MESSAGES]
    ]
    return tuple(messages)


def _build(
    ws: _Workspace, repo_dir: str, pr: PullRequestRef, default_branch: str | None
) -> ReviewContext:
    object_format = _private_repository(ws, repo_dir)
    hex_len = _OBJECT_FORMATS[object_format]
    default_id = _default_branch_commit(ws, repo_dir, default_branch, hex_len)
    head = _require_commit(ws, pr.head_sha, hex_len, "head")
    base = _require_commit(ws, pr.base_sha, hex_len, "base")
    default = _require_commit(ws, default_id, hex_len, "default-branch")
    merge_base = _merge_base(ws, base, head, hex_len)

    empty_tree = _one_line(_private(ws, "hash-object", "-t", "tree", os.devnull)).decode(
        "ascii", errors="replace"
    )
    if not _is_object_id(empty_tree, hex_len):
        raise CloneError(_BAD_ANSWER.format(sub="hash-object"))
    trees: dict[str, Path] = {}
    for commit in (head, merge_base, default):
        if commit not in trees:
            trees[commit] = _write_tree(ws, commit, empty_tree, object_format)

    changed = parse_changed_files(
        _private(
            ws,
            "diff-tree",
            "-r",
            "-z",
            "-M",
            "--name-status",
            "--no-commit-id",
            "--ignore-submodules=none",
            merge_base,
            head,
        )
    )
    messages = parse_messages(
        _private(
            ws,
            "log",
            "--format=%B%x00",
            f"--max-count={MAX_COMMIT_MESSAGES}",
            f"{merge_base}..{head}",
        )
    )
    try:
        manifest = parse_manifest(
            read_regular(trees[default], MANIFEST_PATH, max_bytes=MANIFEST_MAX_BYTES)
        )
    except OSError:
        # Absent, not a regular file or too large: the manifest stage reports
        # missing or invalid from the same tree.
        manifest = None
    return ReviewContext(
        pr=pr,
        manifest=manifest,
        head_dir=trees[head],
        merge_base_dir=trees[merge_base],
        default_branch_dir=trees[default],
        merge_base_sha=merge_base,
        commit_messages=messages,
        changed_files=changed,
        artifact_dir=ws.artifacts,
    )


@contextmanager
def local_clone(
    repo_dir: Path,
    pr: PullRequestRef,
    *,
    default_branch: str | None = None,
    timeout_s: float = GIT_TIMEOUT_S,
) -> Generator[ReviewContext]:
    """The review context of ``pr`` over the clone at ``repo_dir``, for one ``with`` block.

    ``pr.head_sha`` and ``pr.base_sha`` must be commits the clone holds.
    ``default_branch`` names the default branch; without it the clone's
    ``refs/remotes/origin/HEAD`` says which it is. The trees, the private
    repository and ``artifact_dir`` live in one temporary directory of mode
    0700 that is removed when the block ends: after the run, after an exception
    of the run and after an interrupt.

    Raises ``CloneError`` when the context cannot be built, also for any
    ``OSError`` on the way (no temporary directory, a full disk, a file that
    cannot be read back). What the block itself raises is not touched.
    """
    root: Path | None = None
    try:
        try:
            root = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
            ws = _Workspace.make(Path(os.path.realpath(root)), timeout_s)
            # git runs in an empty private directory, where a relative path
            # would name something else.
            ctx = _build(ws, os.path.abspath(repo_dir), pr, default_branch)
        except OSError:
            raise CloneError(_BUILD_FAILED) from None
        yield ctx
    finally:
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)

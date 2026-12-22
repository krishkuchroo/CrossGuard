"""A change between two commits: its paths, size limits and digest, and what git tells of it."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_eval.cve.changes import (
    ChangeNotStored,
    FileChange,
    change_digest,
    check_paths,
    fetch_change,
    is_modification,
    is_python_source,
)
from crossguard_eval.cve.lock import CRITERIA
from crossguard_eval.git import BareRepository, ChangedPath, GitClient, GitError

type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type Fetch = Callable[..., BareRepository]

REPO = "acme/flask-thing"
FILE = "100644"
ABSENT = "000000"
NO_OBJECT = "0" * 40
SUBMODULE = "160000"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def fetch(tmp_path: Path, git_client: GitClient) -> Fetch:
    """Fetch commits with their parents into a new repository, one after the other."""

    def fetch(*commits: str, repo: str = REPO, name: str = "repo.git") -> BareRepository:
        repository = git_client.new_repository(tmp_path / name, repo)
        for commit in commits:
            repository.fetch_commit(commit, depth=2)
        return repository

    return fetch


# --- git: parents --------------------------------------------------------------------------------


@pytest.mark.parametrize("order", [(1, 2), (2, 1)])
def test_parents_do_not_depend_on_the_order_of_the_fetches(
    fetch: Fetch, make_remote: MakeRemote, order: tuple[int, int]
) -> None:
    # Fails for the order (1, 2) when parents() asks "rev-list --parents": the second fetch moves
    # the shallow boundary to the first commit, which then looks like a commit without a parent.
    ids = make_remote(REPO, [{"a.txt": f"{number}\n".encode()} for number in range(3)])
    repository = fetch(*(ids[at] for at in order))
    assert repository.parents(ids[1]) == (ids[0],)
    assert repository.parents(ids[2]) == (ids[1],)


def test_parents_come_from_the_header_only(
    fetch: Fetch, make_remote: MakeRemote, fixture_git: FixtureGit, remotes: Path
) -> None:
    [root] = make_remote(REPO, [{"a.txt": b"a\n"}])
    message = f"parent {'1' * 40}\n\nparent {'2' * 40}\n".encode()
    tree = f"{root}^{{tree}}"
    out = fixture_git(remotes / REPO, "commit-tree", tree, "-p", root, stdin=message)
    commit = out.decode().strip()
    repository = fetch(commit)
    assert repository.parents(commit) == (root,)
    assert repository.parents(root) == ()


# --- git: changed paths and lines ----------------------------------------------------------------


def test_changed_paths_are_given_as_git_has_them(fetch: Fetch, make_remote: MakeRemote) -> None:
    old, new = make_remote(
        REPO,
        [
            {"changed.py": b"a\n", "gone.py": b"b\n", "mode.py": b"c\n", "same.py": b"d\n"},
            {
                "changed.py": b"e\n",
                "gone.py": None,
                "mode.py": ("100755", b"c\n"),
                "é\t\\.txt": b"f\n",
                "module": (SUBMODULE, b"1" * 40),
            },
        ],
    )
    changes = {change.path: change for change in fetch(new).changed_paths(old, new)}
    assert {path: (c.status, c.old_mode, c.new_mode) for path, c in changes.items()} == {
        b"changed.py": ("M", FILE, FILE),
        b"gone.py": ("D", FILE, ABSENT),
        b"mode.py": ("M", FILE, "100755"),
        "é\t\\.txt".encode(): ("A", ABSENT, FILE),
        b"module": ("A", ABSENT, SUBMODULE),
    }
    assert changes[b"changed.py"].old_oid != changes[b"changed.py"].new_oid
    assert changes[b"gone.py"].new_oid == NO_OBJECT
    assert changes[b"mode.py"].old_oid == changes[b"mode.py"].new_oid
    assert changes[b"module"].new_oid == "1" * 40


def test_changed_lines_are_added_plus_deleted(fetch: Fetch, make_remote: MakeRemote) -> None:
    old, new = make_remote(
        REPO,
        [
            {
                "a.py": b"1\n2\n3\n",
                "binary.py": b"x\0y\n",
                "mode.py": b"c\n",
                "turned.py": b"1\n2\n",
            },
            {
                "a.py": b"1\nx\ny\n3\n",
                "binary.py": b"x\0z\n",
                "mode.py": ("100755", b"c\n"),
                # A file becomes a directory of the same name: git lists both for that path.
                "turned.py": None,
                "turned.py/inner.py": b"1\n2\n3\n",
            },
        ],
    )
    repository = fetch(new)
    changes = check_paths(repository.changed_paths(old, new))
    fetch_change(repository, changes, CRITERIA)
    assert {change.path: repository.changed_lines(old, new, change.path) for change in changes} == {
        "a.py": 3,
        "binary.py": None,
        "mode.py": 0,
        "turned.py": 2,
        "turned.py/inner.py": 3,
    }


def test_ask_remote_needs_an_answer(
    fetch: Fetch, make_remote: MakeRemote, fixture_git: FixtureGit, remotes: Path
) -> None:
    [commit] = make_remote(REPO, [{"a.txt": b"a\n"}])
    repository = fetch(commit)
    fixture_git(remotes / REPO, "symbolic-ref", "HEAD", "refs/heads/main")
    repository.ask_remote()
    fixture_git(remotes / REPO, "symbolic-ref", "HEAD", "refs/heads/nothing")
    with pytest.raises(GitError):
        repository.ask_remote()


# --- paths ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        *(b"/etc/x", b"a/../b", b"..", b".git/config", b"a/.GIT/x", b"a\\b", b"a\tb", b"a\nb"),
        *(b"a\x7fb", b"a//b", b"\xff.py"),
    ],
)
def test_a_refused_path_is_a_change_that_is_not_stored(path: bytes) -> None:
    good = ChangedPath("M", FILE, FILE, "1" * 40, "2" * 40, b"src/app.py")
    bad = ChangedPath("M", FILE, FILE, "1" * 40, "2" * 40, path)
    assert check_paths([good]) == [
        FileChange("M", FILE, FILE, "1" * 40, "2" * 40, "src/app.py"),
    ]
    with pytest.raises(ChangeNotStored):
        check_paths([good, bad])


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("app.py", True),
        ("src/thing/app.py", True),
        ("src/latest/app.py", True),
        ("src/contest.py", True),
        ("src/my_tests.py", True),
        ("src/testing.py", True),
        ("app.pyi", False),
        ("app.py.txt", False),
        ("app.PY", False),
        ("README.md", False),
        ("tests/app.py", False),
        ("src/test/app.py", False),
        ("src/testing/app.py", False),
        ("docs/conf.py", False),
        ("doc/conf.py", False),
        ("examples/app.py", False),
        ("example/deep/app.py", False),
        ("src/test_app.py", False),
        ("src/app_test.py", False),
        ("src/conftest.py", False),
    ],
)
def test_what_counts_as_a_python_source_file(path: str, expected: bool) -> None:
    assert is_python_source(path, CRITERIA) is expected


@pytest.mark.parametrize(
    ("status", "new_mode", "new_oid", "expected"),
    [
        ("M", FILE, "2" * 40, True),
        ("M", "100755", "2" * 40, True),
        ("M", "100755", "1" * 40, False),
        ("A", FILE, "2" * 40, False),
        ("D", ABSENT, NO_OBJECT, False),
        ("T", "120000", "2" * 40, False),
    ],
)
def test_what_counts_as_a_modification(
    status: str, new_mode: str, new_oid: str, expected: bool
) -> None:
    change = FileChange(status, FILE, new_mode, "1" * 40, new_oid, "app.py")
    assert is_modification(change) is expected


# --- size limits ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("max_blob_bytes", "max_change_bytes", "stored"),
    [(20, 30, True), (19, 30, False), (20, 29, False)],
)
def test_the_size_limits(
    fetch: Fetch,
    make_remote: MakeRemote,
    max_blob_bytes: int,
    max_change_bytes: int,
    stored: bool,
) -> None:
    # 10 and 20 bytes.
    old, new = make_remote(REPO, [{"app.py": b"a" * 9 + b"\n"}, {"app.py": b"b" * 19 + b"\n"}])
    repository = fetch(new)
    changes = check_paths(repository.changed_paths(old, new))
    limits = {"max_blob_bytes": max_blob_bytes, "max_change_bytes": max_change_bytes}
    criteria = CRITERIA.model_copy(update=limits)
    if stored:
        fetch_change(repository, changes, criteria)
    else:
        with pytest.raises(ChangeNotStored):
            fetch_change(repository, changes, criteria)


# --- change digest -------------------------------------------------------------------------------


def digest_of(repository: BareRepository, old: str, new: str) -> str:
    changes = check_paths(repository.changed_paths(old, new))
    fetch_change(repository, changes, CRITERIA)
    return change_digest(repository, changes)


def test_the_change_digest_is_over_file_bytes_in_path_order(
    fetch: Fetch, make_remote: MakeRemote
) -> None:
    before: dict[str, Content] = {
        "src/app.py": b"old\n",
        "gone.txt": b"gone\n",
        "module": (SUBMODULE, b"1" * 40),
        "same.txt": b"same\n",
    }
    after: dict[str, Content] = {
        "src/app.py": b"new\r\n\x00",
        "gone.txt": None,
        "module": (SUBMODULE, b"2" * 40),
        "\uffee.txt": b"added\n",
        "\U0001f40d.txt": b"added too\n",
    }
    old, new = make_remote(REPO, [before, after])
    # In UTF-8 the snake comes last; ordered by UTF-16 units it would come before U+FFEE.
    manifest = (
        f"D {sha256(b'gone' + chr(10).encode())} - gone.txt\n"
        "M - - module\n"
        f"M {sha256(b'old' + chr(10).encode())} {sha256(bytes([*b'new', 13, 10, 0]))} src/app.py\n"
        f"A - {sha256(b'added' + chr(10).encode())} \uffee.txt\n"
        f"A - {sha256(b'added too' + chr(10).encode())} \U0001f40d.txt\n"
    )
    assert digest_of(fetch(new), old, new) == sha256(manifest.encode())


def test_neither_digest_nor_line_count_depends_on_history_or_attributes(
    fetch: Fetch, make_remote: MakeRemote
) -> None:
    old_file, new_file = b"a\nb\n", b"a\nc\n"
    first = make_remote("acme/one", [{"app.py": old_file}, {"app.py": new_file}])
    # Other commit ids, and attributes that change the text of a diff in a checkout.
    attributes = {".gitattributes": b"*.py binary\n"}
    second = make_remote(
        "acme/two", [{"x": b"x\n"}, {"app.py": old_file, **attributes}, {"app.py": new_file}]
    )
    assert first[1] != second[2]
    for repo, old, new in (("acme/one", *first), ("acme/two", *second[1:])):
        repository = fetch(new, repo=repo, name=repo)
        assert digest_of(repository, old, new) == sha256(
            f"M {sha256(old_file)} {sha256(new_file)} app.py\n".encode()
        )
        assert repository.changed_lines(old, new, "app.py") == 2

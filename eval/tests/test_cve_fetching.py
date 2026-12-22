"""Fetch and re-count the CVE set from a lock, on invented advisories and projects."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.cve import fetching
from crossguard_eval.cve.fetching import recount
from crossguard_eval.cve.lock import CveLock, load_lock, write_lock
from crossguard_eval.errors import DataError, Mismatch, VerificationError
from crossguard_eval.export import ExportLimits, Listing, check_sizes, list_export
from crossguard_eval.fetching import EvalContext
from crossguard_eval.git import GitClient

type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type MakeLock = Callable[[Sequence[Mapping[str, Any]]], CveLock]
type Run = Callable[[str], int]
type Change = Callable[[dict[str, Any]], None]
type StoreChangesOnly = Callable[[EvalContext], None]

FIRST = "GHSA-2222-3333-4442"
SECOND = "GHSA-2222-3333-4443"
LAST = "GHSA-2222-3333-4444"

# The largest tree of the set: 3 files, 19 bytes together and 11 in one file. A link is not written,
# so its name is in nobody's way.
DJANGO: Mapping[str, Content] = {
    "app.py": b"a\n",
    "README.md": b"Read.\n",
    "docs/words.txt": b"some words\n",
    "readme.md": ("120000", b"README.md"),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def path_of(ghsa_id: str) -> str:
    return f"advisories/github-reviewed/2026/01/{ghsa_id}/{ghsa_id}.json"


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Where the first test leaves its repositories and its lock for the others."""
    return tmp_path_factory.mktemp("built")


@pytest.fixture
def lock(
    built: Path,
    remotes: Path,
    make_remote: MakeRemote,
    make_lock: MakeLock,
    cve_context: EvalContext,
) -> CveLock:
    """Three entries. The first two are in one repository, which their advisories spell in two
    ways, and the fix of the first is the parent of the fix of the second."""
    pins_dir = cve_context.pins_dir
    if (built / "pins").exists():
        # A selection starts many git processes, so it is run once and copied.
        shutil.copytree(built / "remotes", remotes)
        shutil.copytree(built / "pins", pins_dir, dirs_exist_ok=True)
        return load_lock(pins_dir)
    flask = make_remote(
        "acme/flask-thing",
        [
            {"app.py": b"one\n", "README.md": b"Read.\n"},
            {"app.py": b"two\n"},
            {"app.py": b"three\n"},
        ],
    )
    django = make_remote("acme/django-thing", [DJANGO, {"app.py": b"b\n"}])
    lock = make_lock(
        [
            {"repo": "Acme/Flask-Thing", "commit": flask[1]},
            {"repo": "acme/flask-thing", "commit": flask[2]},
            {"repo": "acme/django-thing", "commit": django[1], "package": "django-thing"},
        ]
    )
    shutil.copytree(remotes, built / "remotes")
    shutil.copytree(pins_dir, built / "pins")
    return lock


@pytest.fixture
def run(cve_context: EvalContext) -> Run:
    def run(command: str) -> int:
        arguments = [command, "cve", "--cache-dir", str(cve_context.layout.root)]
        return main(arguments, git=cve_context.git, pins_dir=cve_context.pins_dir)

    return run


@pytest.fixture
def change_lock(cve_context: EvalContext, lock: CveLock) -> Callable[[Change], None]:
    """Edit the lock file as text, so that only what loading checks can refuse it."""

    def change_lock(change: Change) -> None:
        path = cve_context.pins_dir / "cve.json"
        data = json.loads(path.read_bytes())
        change(data)
        path.write_text(json.dumps(data))

    return change_lock


def no_git(*args: object, **kwargs: object) -> NoReturn:
    raise AssertionError("a git process was started")


# --- what a fetch leaves behind ------------------------------------------------------------------


def test_the_set_is_fetched_from_its_lock(
    run: Run, lock: CveLock, layout: CacheLayout, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    assert run("fetch") == 0
    captured = capsys.readouterr()
    assert captured.out == f"cve  {lock.commit}  3 advisories, 5 golden cases, 2 packages\n"

    # Two spellings, one repository. Nothing is left of the staging directory.
    assert {path.name for path in (layout.root / "cve").iterdir()} == {"advisories", "repos"}
    assert {path.name for path in layout.cve_repos.iterdir()} == {
        "acme__flask-thing.git",
        "acme__django-thing.git",
    }
    assert lock.selection is not None
    stored = layout.cve_advisories(lock.commit)
    files = {str(p.relative_to(stored)): p.read_bytes() for p in stored.rglob("*") if p.is_file()}
    digests = {path: sha256(data) for path, data in files.items()}
    assert digests == {
        "LICENSE.md": sha256(b"Terms of the fixture.\n"),
        **{case.advisory_path: case.advisory_sha256 for case in lock.selection.cases},
    }

    record = json.loads(layout.record_path("cve", lock.commit).read_bytes())
    assert (record["suite"], record["commit"]) == ("cve", lock.commit)
    lines = [f"{digests[path]}  {path}\n" for path in sorted(digests)]
    assert record["export"] == {
        "tree_sha256": sha256("".join(lines).encode()),
        "file_count": 4,
        "total_bytes": sum(len(data) for data in files.values()),
        "skipped_symlinks": 0,
        "skipped_submodules": 0,
    }
    assert record["counts"] == {
        "kind": "cve",
        "advisories": 3,
        # The second fix changes the file of the first one again, so the first is not clean.
        "golden_cases": 5,
        "packages": {"django-thing": 1, "flask-thing": 2},
    }


@pytest.mark.usefixtures("lock")
def test_count_works_when_the_remotes_are_gone(
    run: Run, remotes: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("fetch") == 0
    # The client still expects the same remotes, so the check of the origin stays in place.
    remotes.rename(remotes.with_name("moved"))
    capsys.readouterr()
    assert run("count") == 0
    assert capsys.readouterr().out.splitlines() == [
        "advisories: 3",
        "golden_cases: 5",
        "kind: cve",
        "packages.django-thing: 1",
        "packages.flask-thing: 2",
    ]


# --- whole trees ---------------------------------------------------------------------------------


type Request = tuple[str, list[str]]


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[Request]:
    """Every git command that may use the network: its repository and the objects it asks for."""
    seen: list[Request] = []
    run = GitClient.run

    def recorded(self: GitClient, args: Sequence[str], **options: Any) -> bytes:
        if options.get("network"):
            seen.append((options["git_dir"].name, options.get("stdin", b"").decode().split()))
        return run(self, args, **options)

    monkeypatch.setattr(GitClient, "run", recorded)
    return seen


def blob_id(content: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(content) + content).hexdigest()


def test_the_files_of_both_commits_are_stored_with_one_request(
    run: Run, lock: CveLock, cve_context: EvalContext, requests: list[Request]
) -> None:
    assert run("fetch") == 0
    flask = [wanted for name, wanted in requests if name == "acme__flask-thing.git"]
    django = [wanted for name, wanted in requests if name == "acme__django-thing.git"]
    one, two, three = (blob_id(text) for text in (b"one\n", b"two\n", b"three\n"))
    # Per entry the commit and its change, then the trees of all entries. The fix of the first is
    # the parent of the second.
    assert [sorted(wanted) for wanted in flask] == [
        [],
        sorted([one, two]),
        [],
        sorted([two, three]),
        sorted([one, two, three, blob_id(b"Read.\n")]),
    ]
    assert len(django) == 3

    requests.clear()
    assert lock.selection is not None
    found: list[tuple[int, int]] = []
    for entry in lock.selection.cases:
        stored = cve_context.layout.cve_repo(entry.repo)
        repository = cve_context.git.open_repository(stored, entry.repo)
        for commit in (entry.parent_sha, entry.fix_sha):
            listing = list_export(repository, commit)
            found.append((listing.file_count, check_sizes(repository, listing)))
    assert found == [(2, 10), (2, 10), (2, 10), (2, 12), (3, 19), (3, 19)]
    assert requests == []


def test_no_tree_is_asked_for_when_one_entry_disagrees(
    run: Run,
    change_lock: Callable[[Change], None],
    requests: list[Request],
    capsys: pytest.CaptureFixture[str],
) -> None:
    def second_change_digest(data: dict[str, Any]) -> None:
        data["selection"]["cases"][1]["change_sha256"] = "0" * 64

    change_lock(second_change_digest)
    assert run("fetch") == 1
    assert f"{SECOND}: change digest does not match" in capsys.readouterr().err
    assert not any(blob_id(b"Read.\n") in wanted for _, wanted in requests)
    assert [name for name, _ in requests].count("acme__flask-thing.git") == 4


def test_a_cache_with_the_changed_files_only_is_still_counted_and_adapted(
    e2_context: EvalContext,
    run: Run,
    store_changes_only: StoreChangesOnly,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_changes_only(e2_context)
    capsys.readouterr()
    assert run("count") == 0
    assert "golden_cases: 5\n" in capsys.readouterr().out
    assert run("adapt") == 0
    assert capsys.readouterr().out == "5\n"


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({"some\\name.txt": b"1\n"}, "a character that is not allowed"),
        ({"Name.txt": b"1\n", "name.txt": b"2\n"}, "Name.txt and name.txt are one name"),
    ],
    ids=["path", "letter case"],
)
def test_a_tree_that_a_run_could_not_write_refuses_the_fetch(
    run: Run,
    remotes: Path,
    make_remote: MakeRemote,
    change_lock: Callable[[Change], None],
    requests: list[Request],
    capsys: pytest.CaptureFixture[str],
    files: Mapping[str, Content],
    message: str,
) -> None:
    # In both commits of the last entry, so its change stays the same.
    shutil.rmtree(remotes / "acme/django-thing")
    old, new = make_remote("acme/django-thing", [{**DJANGO, **files}, {"app.py": b"b\n"}])

    def other_commits(data: dict[str, Any]) -> None:
        data["selection"]["cases"][2].update(parent_sha=old, fix_sha=new)

    change_lock(other_commits)
    capsys.readouterr()
    assert run("fetch") == 1
    captured = capsys.readouterr()
    assert captured.err.startswith(f"crossguard-eval: {LAST}: ")
    assert message in captured.err
    # Before the files of the tree are asked for.
    assert not any(blob_id(b"some words\n") in wanted for _, wanted in requests)


def listing_of(*paths: str) -> Listing:
    return Listing({"1" * 40: paths}, len(paths), skipped_symlinks=0, skipped_submodules=0)


@pytest.mark.parametrize(
    ("paths", "names"),
    [
        (("Name.txt", "name.txt"), "Name.txt and name.txt"),
        (("Docs/a", "docs/b"), "Docs and docs"),
        (("a/Docs/x/y", "a/docs/x/z"), "a/Docs and a/docs"),
        (("Docs", "docs/a"), "Docs and docs"),
        (("docs", "docs/a"), "docs and docs"),
        # Letters whose lower case is not the same, and which are shown escaped.
        (("set.py", "\u017fet.py"), r"set.py and \u017fet.py"),
        (("\u00c9.py", "\u00e9.py"), r"\xc9.py and \xe9.py"),
    ],
)
def test_names_that_differ_in_letter_case_only_are_refused(
    paths: tuple[str, ...], names: str
) -> None:
    with pytest.raises(DataError, match=f"^{re.escape(names)} are one name"):
        fetching.require_distinct_names(listing_of(*paths))


def test_the_same_name_in_two_folders_is_accepted() -> None:
    fetching.require_distinct_names(listing_of("a/name.txt", "b/Name.txt", "a/b/name.txt", "ab"))
    fetching.require_distinct_names(listing_of())


def test_a_tree_over_a_limit_refuses_the_fetch_and_leaves_the_old_set(
    run: Run,
    lock: CveLock,
    layout: CacheLayout,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def set_limits(file_bytes: int, total_bytes: int, files: int) -> None:
        limits = ExportLimits(file_bytes, total_bytes, files)
        monkeypatch.setattr(fetching, "list_export", partial(list_export, limits=limits))
        monkeypatch.setattr(fetching, "check_sizes", partial(check_sizes, limits=limits))

    def stored() -> dict[str, bytes]:
        files = (path for path in (layout.root / "cve").rglob("*") if path.is_file())
        return {str(path): path.read_bytes() for path in files}

    # Exactly the largest tree. Then one byte or one file less.
    set_limits(11, 19, 3)
    assert run("fetch") == 0
    assert run("adapt") == 0
    before = stored()
    for one_less in ((11, 18, 3), (11, 19, 2)):
        set_limits(*one_less)
        capsys.readouterr()
        assert run("fetch") == 1
        captured = capsys.readouterr()
        assert captured.err.startswith(f"crossguard-eval: {LAST}: ")
        assert "over the limit" in captured.err
        assert stored() == before
        assert not layout.record_path("cve", lock.commit).exists()
        assert not layout.cases_dir("cve", lock.commit).exists()


# --- a lock that disagrees with the download -----------------------------------------------------


def advisory_digest(data: dict[str, Any]) -> None:
    data["selection"]["cases"][0]["advisory_sha256"] = "0" * 64


def advisory_path(data: dict[str, Any]) -> None:
    data["selection"]["cases"][0]["advisory_path"] = path_of(FIRST).replace("/2026/", "/2025/")


def parent(data: dict[str, Any]) -> None:
    data["selection"]["cases"][0]["parent_sha"] = "0" * 40


def change_digest(data: dict[str, Any]) -> None:
    data["selection"]["cases"][0]["change_sha256"] = "0" * 64


def licence_digest(data: dict[str, Any]) -> None:
    data["selection"]["licence_sha256"]["LICENSE.md"] = "0" * 64


@pytest.mark.parametrize(
    ("change", "kind", "named", "expected"),
    [
        (advisory_digest, Mismatch.ADVISORY, FIRST, "expected 0000"),
        (advisory_path, Mismatch.ADVISORY, FIRST, "got absent"),
        (parent, Mismatch.PARENT, FIRST, "expected 0000"),
        (change_digest, Mismatch.CHANGE, FIRST, "expected 0000"),
        (licence_digest, Mismatch.LICENCE, "LICENSE.md", "expected 0000"),
    ],
)
def test_a_lock_that_disagrees_refuses_the_fetch(
    run: Run,
    lock: CveLock,
    layout: CacheLayout,
    change_lock: Callable[[Change], None],
    capsys: pytest.CaptureFixture[str],
    change: Change,
    kind: Mismatch,
    named: str,
    expected: str,
) -> None:
    change_lock(change)
    capsys.readouterr()
    assert run("fetch") == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert f"{kind.value} does not match: " in captured.err
    assert named in captured.err
    assert expected in captured.err
    assert not layout.record_path("cve", lock.commit).exists()
    assert list((layout.root / "cve").iterdir()) == []


def accepted_plus_one(data: dict[str, Any]) -> None:
    data["selection"]["counts"]["accepted"] += 1


def one_directory_for_two_names(data: dict[str, Any]) -> None:
    for case, repo in zip(data["selection"]["cases"], ("a__b/c", "a/b__c"), strict=False):
        case["repo"] = repo


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (accepted_plus_one, "selection.counts"),
        (one_directory_for_two_names, "same directory"),
    ],
)
def test_a_lock_that_cannot_be_used_starts_no_git_process(
    run: Run,
    lock: CveLock,
    layout: CacheLayout,
    change_lock: Callable[[Change], None],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    change: Change,
    message: str,
) -> None:
    change_lock(change)
    monkeypatch.setattr(GitClient, "run", no_git)
    assert run("fetch") == 1
    assert message in capsys.readouterr().err
    assert not layout.record_path("cve", lock.commit).exists()


@pytest.mark.parametrize("command", ["fetch", "count", "adapt"])
def test_a_lock_without_a_selection_names_the_command_that_makes_one(
    run: Run,
    lock: CveLock,
    cve_context: EvalContext,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    write_lock(lock.model_copy(update={"selection": None}), cve_context.pins_dir)
    monkeypatch.setattr(GitClient, "run", no_git)
    assert run(command) == 1
    assert "crossguard-eval cve-select" in capsys.readouterr().err


def test_a_fetch_that_stops_leaves_no_record(
    run: Run,
    lock: CveLock,
    layout: CacheLayout,
    remotes: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run("fetch") == 0
    assert layout.record_path("cve", lock.commit).exists()
    # The repository that is fetched second no longer answers.
    shutil.rmtree(remotes / "acme/django-thing")
    capsys.readouterr()
    assert run("fetch") == 1
    assert LAST in capsys.readouterr().err
    assert not layout.record_path("cve", lock.commit).exists()
    assert {path.name for path in (layout.root / "cve").iterdir()} == {"advisories", "repos"}
    for command in ("count", "adapt"):
        assert run(command) == 1
        assert "crossguard-eval fetch cve" in capsys.readouterr().err


# --- the cache after a fetch ---------------------------------------------------------------------


def edit_advisory(stored: Path) -> None:
    (stored / path_of(FIRST)).write_bytes(b"{}")


def remove_advisory(stored: Path) -> None:
    (stored / path_of(FIRST)).unlink()


def add_file(stored: Path) -> None:
    (stored / "more.txt").write_bytes(b"more\n")


def edit_licence(stored: Path) -> None:
    (stored / "LICENSE.md").write_bytes(b"Other terms.\n")


@pytest.mark.parametrize("change", [edit_advisory, remove_advisory, add_file, edit_licence])
def test_count_refuses_stored_files_that_changed(
    run: Run,
    lock: CveLock,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[Path], None],
) -> None:
    assert run("fetch") == 0
    change(layout.cve_advisories(lock.commit))
    assert run("count") == 1
    assert "tree digest does not match" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("change", "kind"), [(parent, Mismatch.PARENT), (change_digest, Mismatch.CHANGE)]
)
def test_count_compares_the_stored_changes_with_the_lock(
    run: Run,
    change_lock: Callable[[Change], None],
    capsys: pytest.CaptureFixture[str],
    change: Change,
    kind: Mismatch,
) -> None:
    assert run("fetch") == 0
    change_lock(change)
    assert run("count") == 1
    assert f"{FIRST}: {kind.value} does not match" in capsys.readouterr().err


@pytest.mark.usefixtures("lock")
def test_count_refuses_a_repository_with_another_origin(
    run: Run,
    layout: CacheLayout,
    fixture_git: FixtureGit,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run("fetch") == 0
    other = "https://github.com/someone/else"
    fixture_git(layout.cve_repo("acme/django-thing"), "config", "remote.origin.url", other)
    assert run("count") == 1
    captured = capsys.readouterr()
    assert LAST in captured.err
    assert "origin" in captured.err


def test_count_compares_the_result_with_the_record(
    run: Run, lock: CveLock, layout: CacheLayout, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("fetch") == 0
    path = layout.record_path("cve", lock.commit)
    record = json.loads(path.read_bytes())
    # These add up too, so only the stored files can tell that they are wrong.
    record["counts"].update(advisories=2, golden_cases=4, packages={"flask-thing": 2})
    path.write_text(json.dumps(record))
    assert run("count") == 1
    assert f"{Mismatch.COUNTS.value} does not match" in capsys.readouterr().err


# --- the re-count itself -------------------------------------------------------------------------


def test_the_recount_reads_the_stored_files(run: Run, lock: CveLock, layout: CacheLayout) -> None:
    assert run("fetch") == 0
    stored = layout.cve_advisories(lock.commit)
    assert recount(lock, stored, []).advisories == 3

    extra = stored / "advisories/unreviewed/x.json"
    extra.parent.mkdir()
    extra.write_bytes(b"{}")
    with pytest.raises(VerificationError) as caught:
        recount(lock, stored, [])
    assert caught.value.kind is Mismatch.COUNTS

    extra.unlink()
    remove_advisory(stored)
    with pytest.raises(VerificationError) as caught:
        recount(lock, stored, [])
    assert caught.value.kind is Mismatch.COUNTS

"""Fetch the CVE cases that the lock lists, and read them back from the cache.

Nothing is chosen here. Every comparison is with the lock, which is read from the installed package:
neither an advisory nor a project can change what it is compared with.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Final, Literal
from unicodedata import normalize

from ..cache import CacheLayout, remove_dir, replace_dir, staging_dir
from ..errors import DataError, EvalError, Mismatch, PinNotMeasured, VerificationError
from ..export import (
    ExportStats,
    Listing,
    check_sizes,
    digest_tree,
    list_export,
    tree_digest,
    write_file,
)
from ..fetching import EvalContext, read_record, require, require_counts, write_record
from ..git import BareRepository
from ..pinfile import CveCounts, FetchRecord
from ..untrusted import shown
from .changes import (
    FetchedFix,
    FileChange,
    change_digest,
    check_paths,
    fetch_change,
    fixes_with_a_later_one,
)
from .lock import CveEntry, CveLock, CveSelection, load_lock

SUITE: Final[Literal["cve"]] = "cve"


def _selection(lock: CveLock) -> CveSelection:
    if lock.selection is None:
        raise PinNotMeasured(
            "the CVE lock has no selection; "
            f"to make one: crossguard-eval cve-select --advisory-db-commit {lock.commit}"
        )
    return lock.selection


@contextmanager
def naming(what: str) -> Generator[None]:
    """Put a name in front of a refusal, so that it says which of the entries it is about."""
    try:
        yield
    except EvalError as error:
        error.args = (f"{what}: {error}",)
        raise


def _fetch_advisories(
    repository: BareRepository, lock: CveLock, selection: CveSelection, stored: Path
) -> ExportStats:
    """Write the listed advisories and the licence file below ``stored``, once they agree."""
    pinned = {
        case.advisory_path: (Mismatch.ADVISORY, case.advisory_sha256) for case in selection.cases
    }
    for path, digest in selection.licence_sha256.items():
        pinned[path] = (Mismatch.LICENCE, digest)
    repository.fetch_commit(lock.commit)
    oids = {entry.path: entry.oid for entry in repository.list_tree(lock.commit, list(pinned))}
    for path, (kind, digest) in pinned.items():
        # git says nothing about a wanted path that is not there.
        if path.encode() not in oids:
            with naming(path):
                raise VerificationError(kind, digest, "absent")
    repository.fetch_blobs(oids.values())
    contents = dict(repository.read_blobs(oids.values()))
    for path, (kind, digest) in pinned.items():
        data = contents[oids[path.encode()]]
        with naming(path):
            require(kind, digest, hashlib.sha256(data).hexdigest())
        write_file(stored, path, data)
    tree_sha256, file_count, total_bytes = digest_tree(stored)
    return ExportStats(
        tree_sha256=tree_sha256,
        file_count=file_count,
        total_bytes=total_bytes,
        skipped_symlinks=0,
        skipped_submodules=0,
    )


def _changes(repository: BareRepository, entry: CveEntry) -> list[FileChange]:
    """The changed paths of a fix, when its one parent is the commit that the lock names."""
    parents = repository.parents(entry.fix_sha)
    require(Mismatch.PARENT, entry.parent_sha, ", ".join(parents) or "none")
    return check_paths(repository.changed_paths(entry.parent_sha, entry.fix_sha))


def _require_change(repository: BareRepository, entry: CveEntry, changes: list[FileChange]) -> None:
    require(Mismatch.CHANGE, entry.change_sha256, change_digest(repository, changes))


def require_distinct_names(listing: Listing) -> None:
    """Refuse a tree that a file system which ignores letter case or Unicode form cannot hold.

    A run would stop in the middle at such a tree, and on some machines only.
    """
    files = [path for same in listing.paths_of.values() for path in same]
    folders = {str(folder) for path in files for folder in PurePosixPath(path).parents}
    seen: dict[str, str] = {}
    for name in sorted([*files, *folders]):
        # macOS also takes a letter with an accent for the letter and the accent.
        key = normalize("NFC", normalize("NFC", name).casefold())
        other = seen.get(key)
        if other is not None:
            raise DataError(f"{shown(other)} and {shown(name)} are one name to some file systems")
        seen[key] = name


def _fetch_trees(repository: BareRepository, entries: Sequence[CveEntry]) -> None:
    """Store all files of the parent and the fix commit of each entry, in one request.

    They pass the checks of an export here, so that a run finds nothing to refuse later.
    """
    listings: list[tuple[CveEntry, Listing]] = []
    for entry in entries:
        with naming(entry.ghsa_id):
            for commit in (entry.parent_sha, entry.fix_sha):
                listing = list_export(repository, commit)
                require_distinct_names(listing)
                listings.append((entry, listing))
    repository.fetch_blobs(oid for _, listing in listings for oid in listing.paths_of)
    for entry, listing in listings:
        with naming(entry.ghsa_id):
            check_sizes(repository, listing)


def recount(lock: CveLock, advisories: Path, fixes: Sequence[FetchedFix]) -> CveCounts:
    """Count the advisory files stored below a directory, which have to be those of the lock.

    The lock checks its own sums when it loads, so comparing its numbers again would show nothing.
    """
    package_of = {case.advisory_path: case.package for case in _selection(lock).cases}
    below = (advisories / "advisories").rglob("*")
    stored = {path.relative_to(advisories).as_posix() for path in below if not path.is_dir()}
    unmatched = sorted(stored ^ package_of.keys())
    if unmatched:
        raise VerificationError(
            Mismatch.COUNTS,
            f"{len(package_of)} advisory files",
            shown(f"{len(stored)}, first difference {unmatched[0]}"),
        )
    packages = Counter(package_of[path] for path in stored)
    return CveCounts(
        kind=SUITE,
        advisories=len(stored),
        golden_cases=2 * len(stored) - len(fixes_with_a_later_one(fixes, lock.criteria)),
        packages=dict(sorted(packages.items())),
    )


def fetch_cve(ctx: EvalContext) -> FetchRecord:
    """Download every advisory and fix of the lock and compare them with it.

    The files that a fix does not change are stored too, because a run lays out whole projects.
    The lock has no digest for them: git's object ids tie them to the pinned commit.
    """
    lock = load_lock(ctx.pins_dir)
    selection = _selection(lock)
    entries_of: defaultdict[str, list[CveEntry]] = defaultdict(list)
    for entry in selection.cases:
        entries_of[entry.repo].append(entry)
    if len({ctx.layout.cve_repo(repo) for repo in entries_of}) != len(entries_of):
        raise DataError("two repositories of the lock would be stored in the same directory")

    # First of all, so that a fetch that fails never leaves the record of an earlier one.
    ctx.layout.record_path(SUITE, lock.commit).unlink(missing_ok=True)
    remove_dir(ctx.layout.cases_dir(SUITE, lock.commit))
    fixes: list[FetchedFix] = []
    with staging_dir(ctx.layout.root / "cve") as staged:
        # The same paths as in the cache, below another root.
        new = CacheLayout(staged)
        stored = new.cve_advisories(lock.commit)
        database = ctx.git.new_repository(staged / "database.git", lock.repo)
        export = _fetch_advisories(database, lock, selection, stored)
        for repo, entries in entries_of.items():
            repository = ctx.git.new_repository(new.cve_repo(repo), repo)
            for entry in entries:
                with naming(entry.ghsa_id):
                    repository.fetch_commit(entry.fix_sha, depth=2)
                    changes = _changes(repository, entry)
                    fetch_change(repository, changes, lock.criteria)
                    _require_change(repository, entry, changes)
                fixes.append(FetchedFix(entry, repository, changes))
            _fetch_trees(repository, entries)
        counts = recount(lock, stored, fixes)
        replace_dir(stored, ctx.layout.cve_advisories(lock.commit))
        replace_dir(new.cve_repos, ctx.layout.cve_repos)
    return write_record(
        ctx.layout,
        suite=SUITE,
        repo=lock.repo,
        commit=lock.commit,
        export=export,
        licence_sha256=selection.licence_sha256,
        counts=counts,
    )


def open_cve(ctx: EvalContext) -> tuple[CveLock, CveSelection, FetchRecord]:
    """The lock and the record of its fetch, when the stored advisories still agree with the lock.

    Uses no network, like everything below.
    """
    lock = load_lock(ctx.pins_dir)
    selection = _selection(lock)
    record = read_record(ctx.layout, SUITE, lock.commit)
    require(Mismatch.REPOSITORY, lock.repo, record.repo)
    pinned = {case.advisory_path: case.advisory_sha256 for case in selection.cases}
    found, _, _ = digest_tree(ctx.layout.cve_advisories(lock.commit))
    require(Mismatch.TREE, tree_digest({**pinned, **selection.licence_sha256}), found)
    return lock, selection, record


def open_fixes(ctx: EvalContext, selection: CveSelection) -> list[FetchedFix]:
    """The stored changes of all entries, when parents and bytes still agree with the lock."""
    fixes: list[FetchedFix] = []
    for entry in selection.cases:
        with naming(entry.ghsa_id):
            repository = ctx.git.open_repository(ctx.layout.cve_repo(entry.repo), entry.repo)
            changes = _changes(repository, entry)
            _require_change(repository, entry, changes)
        fixes.append(FetchedFix(entry, repository, changes))
    return fixes


def count_cve(ctx: EvalContext) -> CveCounts:
    """Check the stored set against the lock, count it again and compare that with the record."""
    lock, selection, record = open_cve(ctx)
    counts = recount(lock, ctx.layout.cve_advisories(lock.commit), open_fixes(ctx, selection))
    require_counts(record.counts, counts)
    return counts

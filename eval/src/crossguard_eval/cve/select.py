"""Choose the cases and build the lock.

The result depends on the commit of the advisory database, on the criteria in ``lock.py`` and on
the fix commits. There is no option to add, skip or replace a case.
"""

from __future__ import annotations

import hashlib
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass

from ..cache import staging_dir
from ..errors import DataError, EvalError
from ..fetching import EvalContext
from ..git import BareRepository, checked_commit
from .advisories import MAX_ADVISORY_BYTES, Candidate, ScanResult, scan_advisories
from .lock import (
    CVE,
    CveEntry,
    CveLock,
    CveSelection,
    CveSuite,
    LateCriteria,
    RejectionReason,
    SelectionCounts,
    SelectionCriteria,
    criteria_of,
    load_lock,
)
from .probe import Accepted, CandidateProbe

type Probe = Callable[[Candidate], Accepted | RejectionReason]


@dataclass(frozen=True)
class SelectionOutcome:
    entries: tuple[CveEntry, ...]
    considered: int
    probed: int
    rejected: Mapping[RejectionReason, int]


def _entry(candidate: Candidate, accepted: Accepted) -> CveEntry:
    return CveEntry(
        ghsa_id=candidate.ghsa_id,
        cve_id=candidate.cve_id,
        package=candidate.package,
        repo=candidate.repo,
        fix_sha=candidate.fix_sha,
        parent_sha=accepted.parent_sha,
        # The scan gives the instant in UTC, so this is the UTC date.
        published=candidate.published.date(),
        cwe_ids=list(candidate.cwe_ids),
        severity=candidate.severity,
        advisory_path=candidate.advisory_path,
        advisory_sha256=candidate.advisory_sha256,
        change_sha256=accepted.change_sha256,
    )


def select_cases(
    candidates: Sequence[Candidate], probe: Probe, criteria: SelectionCriteria
) -> SelectionOutcome:
    """Decide the candidates in their order until enough are accepted.

    Only accepted cases take a place of their package or make a later one a duplicate.
    """
    entries: list[CveEntry] = []
    per_package: Counter[str] = Counter()
    cve_ids: set[str] = set()
    fixes: set[str] = set()
    rejected = dict.fromkeys(RejectionReason, 0)
    considered = probed = 0
    late = criteria if isinstance(criteria, LateCriteria) else None
    for candidate in candidates:
        if len(entries) == criteria.max_accepted:
            break
        considered += 1
        if late is not None and candidate.published.date() <= late.public_after:
            result = RejectionReason.PUBLISHED_UP_TO_CUTOFF
        elif per_package[candidate.package] == criteria.max_accepted_per_package:
            result = RejectionReason.PACKAGE_CAP
        elif candidate.cve_id in cve_ids:
            result = RejectionReason.DUPLICATE_CVE
        elif candidate.fix_sha in fixes:
            result = RejectionReason.DUPLICATE_FIX_COMMIT
        else:
            probed += 1
            result = probe(candidate)
        if isinstance(result, RejectionReason):
            rejected[result] += 1
            continue
        entries.append(_entry(candidate, result))
        per_package[candidate.package] += 1
        cve_ids.add(candidate.cve_id)
        fixes.add(candidate.fix_sha)
    return SelectionOutcome(tuple(entries), considered, probed, rejected)


def _reported(probe: Probe) -> Probe:
    """The probe, with one line on standard error per candidate."""
    accepted = 0

    def reported(candidate: Candidate) -> Accepted | RejectionReason:
        nonlocal accepted
        result = probe(candidate)
        if isinstance(result, Accepted):
            accepted += 1
        answer = "accepted" if isinstance(result, Accepted) else result.value
        print(f"{candidate.ghsa_id} {answer}, {accepted} so far", file=sys.stderr, flush=True)
        return result

    return reported


def _report_scan(scan: ScanResult) -> None:
    counts = {
        "reviewed_scanned": scan.reviewed_scanned,
        **{f"unreadable.{reason}": count for reason, count in scan.unreadable.items()},
        "withdrawn_pypi": scan.withdrawn_pypi,
        "pypi": scan.pypi,
        "package_match": scan.package_match,
        "candidates": len(scan.candidates),
    }
    for name, count in counts.items():
        print(f"{name}: {count}", file=sys.stderr, flush=True)


def _read_database(
    repository: BareRepository,
    commit: str,
    licence_paths: Sequence[str],
    criteria: SelectionCriteria,
) -> tuple[ScanResult, dict[str, str]]:
    """Scan every reviewed advisory of a commit, and take the digests of the licence files."""
    licences: dict[str, str] = {}
    paths_of: defaultdict[str, list[str]] = defaultdict(list)
    for entry in repository.list_tree(commit, [criteria.advisory_directory, *licence_paths]):
        # Escaped where it is not UTF-8. No file is written by this name, and the scan checks it.
        path = entry.path.decode("utf-8", "backslashreplace")
        if path in licence_paths:
            licences[path] = entry.oid
        else:
            paths_of[entry.oid].append(path)
    for path in licence_paths:
        if path not in licences:
            raise DataError(f"the licence file {path} is not in the commit")
    repository.fetch_blobs([*paths_of, *licences.values()])

    sizes = repository.blob_sizes(paths_of)
    too_large = {oid for oid, size in sizes.items() if size > MAX_ADVISORY_BYTES}

    def records() -> Iterator[tuple[str, bytes]]:
        for oid, data in repository.read_blobs(sizes.keys() - too_large):
            for path in paths_of[oid]:
                yield path, data
        for oid in too_large:
            for path in paths_of[oid]:
                # Its content is not read into memory. Without any it counts as unreadable.
                yield path, b""

    contents = dict(repository.read_blobs(licences.values()))
    digests = {path: hashlib.sha256(contents[oid]).hexdigest() for path, oid in licences.items()}
    return scan_advisories(records(), criteria), digests


def build_lock(ctx: EvalContext, commit: str, suite: CveSuite = CVE) -> CveLock:
    """Run the whole selection of a suite at one commit of the advisory database."""
    checked_commit(commit)
    old = load_lock(ctx.pins_dir, suite)
    criteria = criteria_of(suite)
    with staging_dir(ctx.layout.root / "cve") as staged:
        repository = ctx.git.new_repository(staged / "advisories.git", old.repo)
        repository.fetch_commit(commit)
        commit_date = repository.commit_date(commit)
        licence_paths = [licence.path for licence in old.licences]
        scan, licence_sha256 = _read_database(repository, commit, licence_paths, criteria)
    _report_scan(scan)
    outcome = select_cases(scan.candidates, _reported(CandidateProbe(ctx, criteria)), criteria)
    if not outcome.entries:
        raise EvalError("no advisory was accepted, so there is no lock to write")
    return CveLock(
        suite=old.suite,
        repo=old.repo,
        commit=commit,
        licences=old.licences,
        criteria=criteria,
        selection=CveSelection(
            commit_date=commit_date,
            licence_sha256=licence_sha256,
            counts=SelectionCounts(
                reviewed_scanned=scan.reviewed_scanned,
                unreadable=sum(scan.unreadable.values()),
                pypi=scan.pypi,
                package_match=scan.package_match,
                candidates=len(scan.candidates),
                considered=outcome.considered,
                probed=outcome.probed,
                accepted=len(outcome.entries),
                rejected=dict(outcome.rejected),
            ),
            cases=list(outcome.entries),
        ),
    )

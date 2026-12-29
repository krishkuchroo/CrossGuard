"""The pull requests of the CVE set: a whole project before and after a change."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..errors import CacheError, DataError
from ..export import FILE_MODES, check_sizes, export_stored_tree, list_export
from ..fetching import EvalContext
from ..git import BareRepository, ObjectMissing
from ..material import ExperimentCases, PlannedCase, pull_request_numbers
from ..project_manifest import manifests_for
from ..system import ChangedFile, ChangeStatus
from ..untrusted import shown
from .cases import CveCase, golden_cases
from .changes import FetchedFix, FileChange
from .fetching import naming
from .lock import CVE, CveSuite

# The mode that git gives for the side on which there is no file.
_ABSENT: Final = "000000"
_STATUS_OF: Final = {
    "A": ChangeStatus.ADDED,
    "M": ChangeStatus.MODIFIED,
    "D": ChangeStatus.REMOVED,
}
_THE_OTHER_WAY: Final = {
    ChangeStatus.ADDED: ChangeStatus.REMOVED,
    ChangeStatus.MODIFIED: ChangeStatus.MODIFIED,
    ChangeStatus.REMOVED: ChangeStatus.ADDED,
}


@dataclass(frozen=True)
class CommitTrees:
    """The trees of a pull request between two stored commits. Writing them uses no network."""

    repository: BareRepository
    base_sha: str
    head_sha: str

    def write(self, base_dir: Path, head_dir: Path) -> None:
        export_stored_tree(self.repository, self.base_sha, base_dir)
        export_stored_tree(self.repository, self.head_sha, head_dir)


def changed_files(changes: Sequence[FileChange], *, reverted: bool) -> tuple[ChangedFile, ...]:
    """What a fix changes, or what taking it back does, sorted by path."""
    found: list[ChangedFile] = []
    for change in sorted(changes, key=lambda change: change.path):
        if not {change.old_mode, change.new_mode} <= {*FILE_MODES, _ABSENT}:
            # A link or a submodule is not written, so the trees would not show the change.
            raise DataError(f"the fix changes something other than a file: {shown(change.path)}")
        status = _STATUS_OF.get(change.status)
        if status is None:
            raise DataError(f"git gave an unknown status for a change: {shown(change.status)}")
        found.append(
            ChangedFile(path=change.path, status=_THE_OTHER_WAY[status] if reverted else status)
        )
    return tuple(found)


def _require_trees(fix: FetchedFix) -> None:
    """Refuse a fix of which a file is not stored, so that no run stops at it later."""
    with naming(fix.entry.ghsa_id):
        for commit in (fix.entry.parent_sha, fix.entry.fix_sha):
            check_sizes(fix.repository, list_export(fix.repository, commit))


def _planned(each: CveCase, number: int, manifest: bytes) -> PlannedCase:
    source = each.adapted.case.source
    with naming(each.fix.entry.ghsa_id):
        files = changed_files(each.fix.changes, reverted=each.reverted)
    return PlannedCase(
        case=each.adapted.case,
        number=number,
        diff=each.adapted.diff,
        changed_files=files,
        trees=CommitTrees(each.fix.repository, source.base_sha, source.head_sha),
        manifest=manifest,
    )


def cve_experiment(ctx: EvalContext, suite: CveSuite = CVE) -> ExperimentCases:
    """One pull request per case of the fetched set. Uses no network."""
    try:
        database_commit, made = golden_cases(ctx, suite)
        for each in made:
            # Every fix has exactly one such case.
            if each.reverted:
                _require_trees(each.fix)
    except ObjectMissing as error:
        # A fetch of an earlier version stored the changed files only.
        raise CacheError(
            f"{error}; to store the whole projects: crossguard-eval fetch {suite}"
        ) from None
    made.sort(key=lambda each: each.adapted.case.case_id)
    numbers = pull_request_numbers(each.adapted.case.case_id for each in made)
    manifests = manifests_for((each.fix.entry.repo for each in made), ctx.manifests_dir)
    return ExperimentCases(
        experiment="e2",
        suite=suite,
        benchmark_version=database_commit,
        cases=tuple(
            _planned(each, numbers[each.adapted.case.case_id], manifests[each.fix.entry.repo])
            for each in made
        ),
    )

"""Fetch a suite at its pin, and read it back from the cache.

A fetch record exists only for a fetch that agreed with its pin in every point.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Final

from pydantic import TypeAdapter

from .cache import CacheLayout, remove_dir, replace_dir, staging_dir, write_atomic
from .errors import (
    CacheError,
    ContractGap,
    DataError,
    Mismatch,
    PinNotMeasured,
    VerificationError,
)
from .export import ExportStats, digest_tree, export_tree
from .git import GitClient, checked_commit
from .golden import write_cases
from .pinfile import (
    FetchRecord,
    Measurement,
    SuiteCounts,
    SuitePin,
    flat_counts,
    load_pin,
    write_pin,
)
from .project_manifest import default_manifests_dir
from .suites import SUITES
from .untrusted import parse_json, shown

_RECORD: Final = TypeAdapter(FetchRecord)


@dataclass(frozen=True)
class EvalContext:
    """What a command works with: the cache, the transport and the pins."""

    layout: CacheLayout
    git: GitClient
    pins_dir: Path
    manifests_dir: Path = field(default_factory=default_manifests_dir)


def _measured_pin(ctx: EvalContext, suite: str) -> tuple[SuitePin, Measurement]:
    pin = load_pin(suite, ctx.pins_dir)
    if pin.measured is None:
        raise PinNotMeasured(
            f"the pin of {suite} has no measurement; "
            f"to measure it: crossguard-eval pin {suite} --commit {pin.commit}"
        )
    return pin, pin.measured


def require(kind: Mismatch, expected: object, actual: object) -> None:
    if expected != actual:
        raise VerificationError(kind, shown(str(expected)), shown(str(actual)))


def _require_export(pinned: ExportStats, actual: ExportStats) -> None:
    require(Mismatch.TREE, pinned.tree_sha256, actual.tree_sha256)
    require(Mismatch.FILES, pinned.file_count, actual.file_count)
    require(Mismatch.BYTES, pinned.total_bytes, actual.total_bytes)
    require(
        Mismatch.SKIPPED,
        f"{pinned.skipped_symlinks} links and {pinned.skipped_submodules} submodules",
        f"{actual.skipped_symlinks} links and {actual.skipped_submodules} submodules",
    )


def _require_licences(pinned: dict[str, str], actual: dict[str, str]) -> None:
    for path in sorted(pinned.keys() | actual.keys()):
        require(Mismatch.LICENCE, pinned.get(path), actual.get(path))


def require_counts(pinned: SuiteCounts, actual: SuiteCounts) -> None:
    if pinned == actual:
        return
    # Both structures would be too long for one line, so the message has the first difference.
    expected, found = flat_counts(pinned), flat_counts(actual)
    keys = expected | found
    key = next((key for key in keys if expected.get(key) != found.get(key)), "")
    raise VerificationError(
        Mismatch.COUNTS,
        shown(f"{key}={expected.get(key, 'absent')}"),
        shown(f"{key}={found.get(key, 'absent')}"),
    )


def _licence_digests(pin: SuitePin, tree: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for licence in pin.licences:
        try:
            data = (tree / licence.path).read_bytes()
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            raise DataError(f"the licence file {licence.path} is not in the export") from None
        digests[licence.path] = hashlib.sha256(data).hexdigest()
    return digests


def _measure(ctx: EvalContext, pin: SuitePin, commit: str, staged: Path) -> Measurement:
    """Download a commit of the suite, export it to ``staged / "tree"`` and count its cases."""
    repository = ctx.git.new_repository(staged / "repo.git", pin.repo)
    repository.fetch_commit(commit)
    tree = staged / "tree"
    export = export_tree(repository, commit, pin.export_paths, tree)
    return Measurement(
        commit_date=repository.commit_date(commit),
        export=export,
        licence_sha256=_licence_digests(pin, tree),
        counts=SUITES[pin.suite].count(tree),
    )


def write_record(
    layout: CacheLayout,
    *,
    suite: str,
    repo: str,
    commit: str,
    export: ExportStats,
    licence_sha256: dict[str, str],
    counts: SuiteCounts,
) -> FetchRecord:
    """Record a fetch that agreed with its pin. Called last, when the files are in place."""
    record = FetchRecord(
        suite=suite,
        repo=repo,
        commit=commit,
        export=export,
        licence_sha256=licence_sha256,
        counts=counts,
        tool_version=version("crossguard-eval"),
        fetched_on=datetime.now(UTC).date(),
    )
    path = layout.record_path(suite, commit)
    write_atomic(path, record.model_dump_json(indent=2).encode() + b"\n")
    return record


def read_record(layout: CacheLayout, suite: str, commit: str) -> FetchRecord:
    """The record of the fetch of this commit. Without one the suite counts as not fetched.

    It is read as it is; ``crossguard-eval count`` compares it with the pin and the files.
    """
    try:
        data = layout.record_path(suite, commit).read_bytes()
    except FileNotFoundError:
        raise CacheError(
            f"{suite} is not in the cache: run crossguard-eval fetch {suite}"
        ) from None
    record = parse_json(_RECORD, data, f"fetch record of {suite}")
    if (record.suite, record.commit) != (suite, commit):
        raise DataError(f"the fetch record of {suite} is one of another suite or commit")
    return record


def fetch_suite(ctx: EvalContext, suite: str) -> FetchRecord:
    """Download the pinned commit, compare it with the pin and count its cases again."""
    pin, measured = _measured_pin(ctx, suite)
    record_path = ctx.layout.record_path(suite, pin.commit)
    # First of all, so that a fetch that fails never leaves the record of an earlier one.
    record_path.unlink(missing_ok=True)
    remove_dir(ctx.layout.cases_dir(suite, pin.commit))
    with staging_dir(ctx.layout.source_dir(suite, pin.commit)) as staged:
        found = _measure(ctx, pin, pin.commit, staged)
        _require_export(measured.export, found.export)
        _require_licences(measured.licence_sha256, found.licence_sha256)
        require_counts(measured.counts, found.counts)
        replace_dir(staged / "tree", ctx.layout.tree_dir(suite, pin.commit))
    return write_record(
        ctx.layout,
        suite=suite,
        repo=pin.repo,
        commit=pin.commit,
        export=found.export,
        licence_sha256=found.licence_sha256,
        counts=found.counts,
    )


def pin_suite(ctx: EvalContext, suite: str, commit: str) -> SuitePin:
    """Measure a commit and record it as the pin of the suite. Writes no fetch record."""
    checked_commit(commit)
    old = load_pin(suite, ctx.pins_dir)
    with staging_dir(ctx.layout.source_dir(suite, commit)) as staged:
        found = _measure(ctx, old, commit, staged)
    if old.measured is not None and old.commit == commit:
        # The same commit has to give the same bytes. Its counts may change with the counter.
        _require_export(old.measured.export, found.export)
        _require_licences(old.measured.licence_sha256, found.licence_sha256)
    pin = SuitePin(
        suite=old.suite,
        repo=old.repo,
        commit=commit,
        licences=old.licences,
        export_paths=old.export_paths,
        measured=found,
    )
    write_pin(pin, ctx.pins_dir)
    return pin


def open_export(ctx: EvalContext, suite: str) -> tuple[SuitePin, Path]:
    """The exported tree of a suite, when it still is what was fetched. Uses no network."""
    pin, measured = _measured_pin(ctx, suite)
    record = read_record(ctx.layout, suite, pin.commit)
    require(Mismatch.REPOSITORY, pin.repo, record.repo)
    _require_export(measured.export, record.export)
    _require_licences(measured.licence_sha256, record.licence_sha256)
    require_counts(measured.counts, record.counts)

    tree = ctx.layout.tree_dir(suite, pin.commit)
    digest, file_count, total_bytes = digest_tree(tree)
    require(Mismatch.TREE, measured.export.tree_sha256, digest)
    require(Mismatch.FILES, measured.export.file_count, file_count)
    require(Mismatch.BYTES, measured.export.total_bytes, total_bytes)
    return pin, tree


def count_suite(ctx: EvalContext, suite: str) -> SuiteCounts:
    """Count the cases in the cache again and compare them with the pin. Uses no network."""
    _, measured = _measured_pin(ctx, suite)
    _, tree = open_export(ctx, suite)
    counts = SUITES[suite].count(tree)
    require_counts(measured.counts, counts)
    return counts


def adapt_suite(ctx: EvalContext, suite: str) -> int:
    """Write the golden cases of a fetched suite to the cache; gives their number."""
    tools = SUITES[suite]
    if tools.gap is not None:
        # First, so that the answer does not depend on what was fetched.
        raise ContractGap(tools.gap)
    commit = load_pin(suite, ctx.pins_dir).commit
    # Before the checks, so that a refusal leaves no cases that look current.
    remove_dir(ctx.layout.cases_dir(suite, commit))
    pin, tree = open_export(ctx, suite)
    return write_cases(ctx.layout, suite, pin.commit, tools.adapt(tree, pin))

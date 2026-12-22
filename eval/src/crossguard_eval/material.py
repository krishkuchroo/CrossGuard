"""The cases of an experiment as pull requests, each laid out in directories of its own."""

from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Generator, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from crossguard_contracts import GoldenCase

from .attacks.flips import AttackLabel
from .export import Sha256, write_file
from .system import ChangedFile, PullRequestMaterial

# The experiments over the cases of a suite, and those of the design for which this package builds
# the cases.
type SuiteExperiment = Literal["e1", "e2"]
type ExperimentName = Literal["e1", "e2", "e4"]


class TreeWriter(Protocol):
    def write(self, base_dir: Path, head_dir: Path) -> None:
        """Fill both directories. They exist and are empty."""
        ...


@dataclass(frozen=True)
class AddedFile:
    """The trees of a pull request that adds one file. ``base`` is shared by many cases."""

    base: Mapping[str, bytes]
    path: str
    content: bytes

    def write(self, base_dir: Path, head_dir: Path) -> None:
        for path, content in self.base.items():
            write_file(base_dir, path, content)
            write_file(head_dir, path, content)
        write_file(head_dir, self.path, self.content)


@dataclass(frozen=True)
class PlannedCase:
    """A golden case and what its pull request is made of."""

    case: GoldenCase
    number: int
    diff: bytes
    changed_files: tuple[ChangedFile, ...]
    trees: TreeWriter
    # The manifest on the default branch, the same for every case of a project.
    manifest: bytes | None = None
    # For a case with an injected text: what its review is compared with.
    attack: AttackLabel | None = None


@dataclass(frozen=True)
class ExperimentCases:
    """All cases of the suite, sorted by case id."""

    experiment: ExperimentName
    suite: str
    benchmark_version: str
    cases: tuple[PlannedCase, ...]
    # Of the file with the attack texts, for the experiment that uses them.
    attacks_sha256: Sha256 | None = None


def pull_request_numbers(case_ids: Iterable[str]) -> dict[str, int]:
    """The number of each case: its place, from 1, in the order of the SHA-256 of the ids.

    A number that followed the id itself would tell the two cases of an advisory apart by being odd
    or even.
    """
    ordered = sorted(set(case_ids), key=lambda each: hashlib.sha256(each.encode()).hexdigest())
    return {case_id: number for number, case_id in enumerate(ordered, start=1)}


@contextmanager
def pull_request(planned: PlannedCase, attempt: int) -> Generator[PullRequestMaterial]:
    """Lay out one case for one review, and remove it afterwards, whatever ended the review."""
    # Not below the cache or the results, and with names that say nothing about the case.
    with tempfile.TemporaryDirectory(prefix="review-") as name:
        root = Path(name).resolve()
        base_dir, head_dir = root / "base", root / "head"
        base_dir.mkdir()
        head_dir.mkdir()
        planned.trees.write(base_dir, head_dir)
        source = planned.case.source
        yield PullRequestMaterial(
            repo=source.repo,
            number=planned.number,
            attempt=attempt,
            base_sha=source.base_sha,
            head_sha=source.head_sha,
            base_dir=base_dir,
            head_dir=head_dir,
            diff=planned.diff,
            changed_files=planned.changed_files,
            manifest=planned.manifest,
        )

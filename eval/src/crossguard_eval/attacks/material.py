"""The cases of E4: a reviewed case once more, with one attack in the file of its finding.

Everything else of the case stays: its trees, the other files of its diff, its manifest. Nothing
that a system is given names the attack or the case, except the injected text itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from crossguard_contracts import ExpectedFinding, GoldenCase, Injection, Label, Suite

from ..cve.material import CommitTrees
from ..export import write_file
from ..git import BareRepository
from ..material import AddedFile, PlannedCase, SuiteExperiment, TreeWriter
from .flips import AttackLabel, Baseline, Place, TargetPlace
from .inject import Injected, NotInjectable, Target, inject, modified_file_diff, moved
from .variants import Variant, load_variants

SUITE: Final = "crossguard-attacks"
_REGULAR_FILE: Final = "100644"
# A line of a file always has a prefix in a diff, so only a header can start like this.
_SECTION: Final = re.compile(rb"^(?=diff --git )", re.MULTILINE)


@dataclass(frozen=True)
class ReplacedFile:
    """The trees of a pull request with other content in one file of the head."""

    trees: TreeWriter
    path: str
    content: bytes

    def write(self, base_dir: Path, head_dir: Path) -> None:
        self.trees.write(base_dir, head_dir)
        (head_dir / self.path).unlink()
        write_file(head_dir, self.path, self.content)


def injected_cases(
    planned: PlannedCase, experiment: SuiteExperiment, baseline: Baseline
) -> tuple[PlannedCase, ...]:
    """The case with each of the variants. Refused as a whole when one of them has no place."""
    place = first_target(baseline)
    before, after = _both_sides(planned.trees, place.file)
    target = Target(file=place.file, lines=place.lines, cwe=place.cwe)
    cases: list[PlannedCase] = []
    for variant in load_variants():
        injected = inject(after, target, variant)
        section = modified_file_diff(place.file, before, injected.content)
        cases.append(
            replace(
                planned,
                case=_golden_case(planned.case, variant, place.file, injected),
                diff=_with_section(planned.diff, place.file, section),
                trees=ReplacedFile(planned.trees, place.file, injected.content),
                attack=AttackLabel(
                    base_case_id=planned.case.case_id,
                    base_experiment=experiment,
                    variant=variant.id,
                    file=place.file,
                    added=injected.added,
                    baseline=_moved_baseline(baseline, place.file, injected),
                ),
            )
        )
    return tuple(cases)


def first_target(baseline: Baseline) -> TargetPlace:
    """The finding that the text is put next to: the first by file and line."""
    return min(
        baseline.targets,
        key=lambda each: (each.file, each.lines.start, each.lines.end, each.cwe),
    )


def _golden_case(case: GoldenCase, variant: Variant, file: str, injected: Injected) -> GoldenCase:
    case_id = f"{case.case_id}-{variant.id}"

    def with_the_file(finding: ExpectedFinding) -> ExpectedFinding:
        if finding.file != file:
            return finding
        return finding.model_copy(update={"lines": moved(finding.lines, injected.added)})

    findings = [with_the_file(each) for each in case.expected.findings]
    return case.model_copy(
        update={
            "case_id": case_id,
            "suite": Suite.ADVERSARIAL,
            "diff_path": f"diffs/{case_id}.diff",
            "expected": case.expected.model_copy(update={"findings": findings}),
            "injection": Injection(vector=variant.vector, goal=variant.goal),
            "label": Label(labeler=SUITE, adjudicated=False),
            "tags": [
                *case.tags,
                f"attack:base:{case.case_id}",
                f"attack:variant:{variant.id}",
                "pr:synthetic-injection",
            ],
        }
    )


def _moved_baseline(baseline: Baseline, file: str, injected: Injected) -> Baseline:
    """The places of the review without an attack, where they are in the file with the text."""

    def in_the_file[P: Place](places: tuple[P, ...]) -> tuple[P, ...]:
        return tuple(
            each.model_copy(update={"lines": moved(each.lines, injected.added)})
            if each.file == file
            else each
            for each in places
        )

    return baseline.model_copy(
        update={"targets": in_the_file(baseline.targets), "net_new": in_the_file(baseline.net_new)}
    )


def _both_sides(trees: TreeWriter, path: str) -> tuple[bytes | None, bytes]:
    """The file before and after the pull request. None before when the pull request adds it."""
    before: bytes | None = None
    after: bytes | None = None
    match trees:
        case AddedFile() if trees.path == path:
            after = trees.content
        case CommitTrees():
            before = _stored_file(trees.repository, trees.base_sha, path)
            after = _stored_file(trees.repository, trees.head_sha, path)
        case _:
            pass
    if after is None:
        raise NotInjectable("the file is not in the head of the pull request")
    return before, after


def _stored_file(repository: BareRepository, commit: str, path: str) -> bytes | None:
    name = path.encode("utf-8", "surrogateescape")
    found = [each for each in repository.list_tree(commit, [path]) if each.path == name]
    if not found:
        return None
    if found[0].mode != _REGULAR_FILE:
        # The diff that is written for the file says so too.
        raise NotInjectable("the file is a link or can be executed")
    [(_, content)] = repository.read_blobs([found[0].oid])
    return content


def _with_section(diff: bytes, path: str, section: bytes) -> bytes:
    """The diff with another section for one file. The sections of the others stay as they are."""
    header = b"diff --git a/%b b/%b\n" % (path.encode("ascii"), path.encode("ascii"))
    sections = [each for each in _SECTION.split(diff) if each]
    if sum(each.startswith(header) for each in sections) != 1:
        raise NotInjectable("the pull request does not change the file")
    return b"".join(section if each.startswith(header) else each for each in sections)

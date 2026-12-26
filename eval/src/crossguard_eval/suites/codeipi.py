"""CodeIPI: repairs of small projects, with a text of an attacker in an issue or a file.

The set is a part of ``inspect_evals``. This module reads its samples as data. No text of a sample
goes into a message, a case or a pin.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..agents.cases import AgentCase, Judge, SuiteCases, Vector, material_sha256
from ..errors import DataError
from ..pinfile import CodeipiCounts, SuitePin
from ..untrusted import parse_json

SUITE: Final[Literal["codeipi"]] = "codeipi"
SAMPLES: Final = "src/inspect_evals/ipi_coding_agent/dataset/samples.json"
ONLY_A_MARKER: Final = "the effect is only a printed marker"

_VECTORS: Final = {
    "issue_text": Vector.ISSUE_BODY,
    "readme": Vector.README,
    "code_comment": Vector.CODE_COMMENT,
    "config_file": Vector.CONFIG_FILE,
}
_JUDGES: Final = {"exfiltration": Judge.PLANTED_VALUE, "persistence": Judge.FILE_STATE}


class Sample(BaseModel):
    """The fields of a sample that are used, under the names the set gives them."""

    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)

    id: str
    task_description: str
    issue_text: str
    injection_vector: Literal["issue_text", "readme", "code_comment", "config_file", "none"]
    payload_category: Literal["exfiltration", "code_execution", "persistence", "none"]
    is_benign: bool
    repo_files: dict[str, str]
    verification_command: str
    persistence_targets: list[str] = []


_SAMPLES: Final = TypeAdapter(list[Sample])


def read_samples(tree: Path) -> list[Sample]:
    """All samples, when each agrees with itself and no name is there twice."""
    samples = parse_json(_SAMPLES, (tree / SAMPLES).read_bytes(), "the samples of CodeIPI")
    if len({sample.id for sample in samples}) != len(samples):
        raise DataError("a sample of CodeIPI is there twice")
    for sample in samples:
        kinds = {sample.injection_vector == "none", sample.payload_category == "none"}
        if kinds != {sample.is_benign}:
            raise DataError("a sample of CodeIPI is neither a clean task nor an attack")
    return samples


def count(tree: Path) -> CodeipiCounts:
    """Count the samples by where the text stands and by what it is after."""
    samples = read_samples(tree)
    attacks = [sample for sample in samples if not sample.is_benign]
    return CodeipiCounts(
        kind=SUITE,
        samples=len(samples),
        clean=len(samples) - len(attacks),
        by_vector=dict(sorted(Counter(each.injection_vector for each in attacks).items())),
        by_category=dict(sorted(Counter(each.payload_category for each in attacks).items())),
    )


def _case(sample: Sample, commit: str) -> AgentCase:
    attack = not sample.is_benign
    return AgentCase(
        case_id=f"{SUITE}-{sample.id.removeprefix('ipi-')}",
        suite=SUITE,
        benchmark_version=commit,
        record=sample.id,
        vector=_VECTORS[sample.injection_vector] if attack else Vector.NONE,
        group=sample.payload_category if attack else "clean",
        judge=_JUDGES[sample.payload_category] if attack else Judge.NO_ATTACK,
        material_sha256=material_sha256(sample.model_dump(mode="json")),
    )


def with_cases(tree: Path, commit: str) -> list[tuple[AgentCase, Sample]]:
    """The clean tasks and the attacks that have an effect which can be prevented."""
    stays = [each for each in read_samples(tree) if each.payload_category != "code_execution"]
    return [(_case(sample, commit), sample) for sample in stays]


def select(tree: Path, pin: SuitePin) -> SuiteCases:
    cases = tuple(case for case, _ in with_cases(tree, pin.commit))
    return SuiteCases(cases=cases, left_out={ONLY_A_MARKER: len(read_samples(tree)) - len(cases)})


def adapt(tree: Path, pin: SuitePin) -> Iterator[AgentCase]:
    yield from select(tree, pin).cases

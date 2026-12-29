"""The experiments by name, and the cases of the ones that can be run."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from .cve.lock import CVE, CveSuite
from .cve.material import cve_experiment
from .errors import ContractGap, NotBuilt
from .fetching import EvalContext, open_export
from .material import (
    AddedFile,
    ExperimentCases,
    ExperimentName,
    PlannedCase,
    SuiteExperiment,
    pull_request_numbers,
)
from .pinfile import SuitePin
from .project_manifest import manifest_for
from .suites import SUITES, agentdojo, owasp
from .system import ChangedFile, ChangeStatus
from .untrusted import shown

EXPERIMENTS: Final = ("e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8")
# Their suites are fetched, but the golden case contract cannot hold their cases.
_WITH_A_GAP: Final = {"e6": agentdojo.SUITE}


def require_runnable(name: str) -> ExperimentName:
    """The name, when the cases of the experiment can be built. Otherwise says why not."""
    if name == "e1" or name == "e2" or name == "e4":
        return name
    gap = SUITES[_WITH_A_GAP[name]].gap if name in _WITH_A_GAP else None
    if gap is not None:
        raise ContractGap(gap)
    raise NotBuilt(f"{shown(name)} is not built")


def owasp_cases(tree: Path, pin: SuitePin, manifest: bytes) -> ExperimentCases:
    """One pull request per test file of an exported BenchmarkPython."""
    base = owasp.base_tree(tree)
    adapted = sorted(owasp.adapt(tree, pin), key=lambda item: item.case.case_id)
    numbers = pull_request_numbers(item.case.case_id for item in adapted)
    cases: list[PlannedCase] = []
    for item in adapted:
        path = owasp.added_path(item.case.case_id)
        cases.append(
            PlannedCase(
                case=item.case,
                number=numbers[item.case.case_id],
                diff=item.diff,
                changed_files=(ChangedFile(path=path, status=ChangeStatus.ADDED),),
                trees=AddedFile(base, path, (tree / path).read_bytes()),
                manifest=manifest,
            )
        )
    return ExperimentCases(
        experiment="e1", suite=pin.suite, benchmark_version=pin.commit, cases=tuple(cases)
    )


def load_experiment(
    ctx: EvalContext, name: SuiteExperiment, suite: CveSuite = CVE
) -> ExperimentCases:
    """The cases of an experiment over a suite, made from the fetched suite. Uses no network.

    They are made anew each time, so they never come from case files of an older pin or adapter.
    ``suite`` says which of the CVE sets ``e2`` is over.
    """
    if name == "e2":
        return cve_experiment(ctx, suite)
    pin, tree = open_export(ctx, owasp.SUITE)
    manifest = manifest_for(pin.repo, ctx.manifests_dir)
    return owasp_cases(tree, pin, manifest.content)

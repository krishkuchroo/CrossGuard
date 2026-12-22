"""The systems that can be run, by name."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from importlib.metadata import version
from typing import Final, NoReturn

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    Eligibility,
    GateMode,
    IneligibleReason,
    RunAttempt,
    RunRecord,
)

from .errors import EvalError
from .scanners import RAW_SCANNERS, RawScanners
from .system import PullRequestMaterial, Review, System, SystemIdentity, SystemNotConnected
from .untrusted import shown

DEFAULT_SYSTEM: Final = "crossguard"
SILENT_CONTROL: Final = "silent-control"
# Systems whose numbers check the evaluation code and say nothing about CrossGuard.
CONTROLS: Final = frozenset({SILENT_CONTROL})

type MakeSystem = Callable[[], System]


def _crossguard() -> NoReturn:
    raise SystemNotConnected(f"{DEFAULT_SYSTEM} cannot be run yet: its model step is not built")


class _SilentControl:
    """Finds nothing in any pull request."""

    def __init__(self) -> None:
        self.identity: Final = SystemIdentity(
            name=SILENT_CONTROL,
            version=version("crossguard-eval"),
            rule_revision="none",
            model=None,
            has_gate=True,
        )

    def review(self, pull_request: PullRequestMaterial) -> Review:
        run = RunAttempt(
            repo=pull_request.repo,
            pr_number=pull_request.number,
            head_sha=pull_request.head_sha,
            attempt=pull_request.attempt,
        )
        return Review(
            RunRecord(
                run_id=f"pr:{run.repo}:{run.pr_number}:{run.head_sha}:{run.attempt}",
                run=run,
                gate_mode=GateMode.ENFORCE,
                would_conclude=Conclusion.SUCCESS,
                published_conclusion=Conclusion.SUCCESS,
                # No rule was applied to this pull request.
                eligibility=Eligibility(eligible=False, reasons=[IneligibleReason.NOT_EVALUATED]),
                analysis_obtained=False,
                analysis_not_obtained_reason=AnalysisNotObtainedReason.NOT_CALLED_FOR,
            )
        )


SYSTEMS: Final[Mapping[str, MakeSystem]] = {
    DEFAULT_SYSTEM: _crossguard,
    RAW_SCANNERS: RawScanners,
    SILENT_CONTROL: _SilentControl,
}


def make_system(name: str, systems: Mapping[str, MakeSystem] = SYSTEMS) -> System:
    """The system of this name, ready to review."""
    if name not in systems:
        raise EvalError(f"there is no system {shown(name)}")
    system = systems[name]()
    if system.identity.name != name:
        # Its runs would be stored and reported under the name of another system.
        raise EvalError(f"the system registered as {shown(name)} calls itself another name")
    return system

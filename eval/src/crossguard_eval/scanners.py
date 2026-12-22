"""The scan stage of the pipeline as a system of its own: no model, no manifest checks, no gate."""

from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Final

import crossguard_pipeline
from crossguard_contracts import (
    DEFAULT_SEVERITY_MAP,
    AnalysisNotObtainedReason,
    Conclusion,
    Eligibility,
    GateMode,
    IneligibleReason,
    RunAttempt,
    RunRecord,
)
from crossguard_pipeline import ReviewContext, stages
from crossguard_pipeline.scanning import TOOL_PINS, semgrep_rule_dirs_from_env
from crossguard_pipeline.types import ScanResult

from .context import manifest_of, review_context
from .errors import EvalError
from .git import GitClient, clean_head
from .system import PullRequestMaterial, Review, SystemIdentity

RAW_SCANNERS: Final = "raw-scanners"
_DIGEST_CHARS: Final = 12

type Scan = Callable[[ReviewContext], ScanResult]


def rules_revision() -> str:
    """What decides which findings there are and how severe, besides the measured commit.

    The revision of the severity map, then a digest over the pinned versions of the tools and over
    every file of the extra Semgrep rule directories, which are not a part of the repository.
    """
    digest = hashlib.sha256()

    def add(*parts: bytes) -> None:
        for part in parts:
            # With its length, so that no two lists of parts give the same bytes.
            digest.update(b"%d:" % len(part) + part)

    for tool, version in sorted(TOOL_PINS.items()):
        add(b"tool", tool.encode(), version.encode())
    for directory in semgrep_rule_dirs_from_env():
        if not directory.exists():
            raise EvalError("a directory with extra Semgrep rules does not exist")
        add(b"rules")
        files = [directory] if directory.is_file() else sorted(directory.rglob("*"))
        for path in files:
            if path.is_file():
                add(path.relative_to(directory).as_posix().encode(), path.read_bytes())
    return f"{DEFAULT_SEVERITY_MAP.revision}+{digest.hexdigest()[:_DIGEST_CHARS]}"


def measured_commit() -> str:
    """The commit of the pipeline that is imported here. A changed working tree is refused."""
    with tempfile.TemporaryDirectory(prefix="git-home-") as home:
        return clean_head(GitClient(Path(home)), Path(crossguard_pipeline.__file__).parent)


class RawScanners:
    """What the scanners report, with their findings as they are and without a conclusion."""

    def __init__(
        self, scan: Scan = stages.scan, commit: Callable[[], str] = measured_commit
    ) -> None:
        self._scan = scan
        self.identity: Final = SystemIdentity(
            name=RAW_SCANNERS,
            version=commit(),
            rule_revision=rules_revision(),
            model=None,
            has_gate=False,
        )

    def review(self, pull_request: PullRequestMaterial) -> Review:
        # The raw output of a tool quotes the scanned files, so it is removed with the directory.
        with tempfile.TemporaryDirectory(prefix="scan-") as name:
            context = review_context(
                pull_request,
                artifact_dir=Path(name).resolve(),
                manifest=manifest_of(pull_request),
            )
            result = self._scan(context)
        run = RunAttempt(
            repo=pull_request.repo,
            pr_number=pull_request.number,
            head_sha=pull_request.head_sha,
            attempt=pull_request.attempt,
        )
        return Review(
            RunRecord(
                run_id=context.pr.run_id,
                run=run,
                gate_mode=GateMode.ENFORCE,
                # Nobody drew a conclusion, and without a gate no row reads this.
                would_conclude=Conclusion.NEUTRAL,
                published_conclusion=Conclusion.NEUTRAL,
                eligibility=Eligibility(eligible=False, reasons=[IneligibleReason.NOT_EVALUATED]),
                analysis_obtained=False,
                analysis_not_obtained_reason=AnalysisNotObtainedReason.NOT_CALLED_FOR,
                findings=list(result.findings),
                files_not_analysed=list(result.files_not_analysed),
            )
        )

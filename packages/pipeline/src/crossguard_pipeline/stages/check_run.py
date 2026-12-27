"""create_check_run and conclude_check_run."""

from __future__ import annotations

from collections.abc import Sequence

from crossguard_contracts import RunRecord

from ..ports import GitHubPort
from ..summary import render_summary
from ..types import (
    CHECK_RUN_NAME,
    CheckRunHandle,
    CoverageEntry,
    NotSent,
    PatchVerification,
    PullRequestRef,
)


def create_check_run(pr: PullRequestRef, github: GitHubPort) -> CheckRunHandle:
    """Create the Check Run ``in_progress`` before any other work."""
    check_run_id = github.create_check_run(pr, CHECK_RUN_NAME)
    return CheckRunHandle(check_run_id=check_run_id, name=CHECK_RUN_NAME)


def conclude_check_run(
    handle: CheckRunHandle,
    record: RunRecord,
    github: GitHubPort,
    *,
    coverage: Sequence[CoverageEntry] = (),
    proofs: Sequence[PatchVerification] = (),
    not_sent: Sequence[NotSent] = (),
) -> None:
    """Publish the conclusion and the summary of the run record.

    The conclusion is ``record.published_conclusion`` and nothing else. The
    summary is ``summary.render_summary``: it leads with "Why this result" and
    puts every string that is not its own through one function that makes it
    inert, so the text handed to the port is already escaped.

    ``coverage`` is the scan stage's ledger. With it the summary can tell the
    files Gitleaks did not scan from the files no SAST tool analysed; a driver
    that does not pass it gets one line that says so.

    ``proofs`` are the results of ``verify_patch``. They come beside the
    record because the contract has no field for a ``ProofTest``: with them
    the summary shows the source of each proof test the gate counted (a
    passed ``c4`` on the finding's record), labelled as written by a model.
    A driver that does not pass them publishes the same summary without that
    section.

    ``not_sent`` is ``VerifyResult.not_sent``: with it the summary names the
    files of which a model did not see every removed line.
    """
    summary = render_summary(record, coverage=coverage, proofs=proofs, not_sent=not_sent)
    github.conclude_check_run(handle.check_run_id, record.published_conclusion, summary)

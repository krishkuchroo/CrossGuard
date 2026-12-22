"""Values passed between stages. Contracts carry the data; these carry the plumbing."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal, cast

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Check,
    Conclusion,
    DecisionRecord,
    EscalationTrigger,
    Finding,
    FindingVerdict,
    GateMode,
    Manifest,
    PatchProposal,
    ProofTest,
    ReviewCommand,
    VerdictEnvelope,
)

CHECK_RUN_NAME = "CrossGuard"

ACCEPTED_PULL_REQUEST_ACTIONS = frozenset(
    {"opened", "synchronize", "reopened", "ready_for_review", "labeled"}
)


class WebhookError(ValueError):
    """The webhook payload is not one the one-shot driver can review."""


class EntryPoint(StrEnum):
    """What started a run attempt (spec 5.2 step 1, 5.4)."""

    PULL_REQUEST_EVENT = "pull_request_event"
    CHECK_RUN_REREQUESTED = "check_run_rerequested"
    ISSUE_COMMENT_COMMAND = "issue_comment_command"
    RECONCILER = "reconciler"
    ONE_SHOT = "one_shot"
    """``crossguard review --pr``: whoever ran the command named the pull request."""


@dataclass(frozen=True)
class PullRequestLocator:
    """Enough to find a pull request, for entry points whose payload does not describe it.

    A ``pull_request`` event carries the whole pull request, so it builds a
    ``PullRequestRef`` directly. A re-requested check run, an approval or waiver
    comment, the reconciler and ``crossguard review --pr`` know only where the
    pull request is; the driver turns the locator into a ``PullRequestRef`` with
    ``GitHubPort.pull_request``.

    ``repo_id`` 0 means that the entry point does not know the repository's id.
    It is no id of a repository, and the port's answer wins, as it does for
    ``head_sha``.
    """

    entry: EntryPoint
    repo: str
    repo_id: int
    pr_number: int
    installation_id: int | None
    head_sha: str | None = None
    """The head the entry point named, if it named one. The API's answer wins."""

    @classmethod
    def from_check_run_event(cls, payload: object) -> PullRequestLocator:
        """Read a ``check_run`` webhook payload with action ``rerequested``.

        Raises ``WebhookError`` on any other payload, and when the check run
        lists no pull request (GitHub lists none for a fork's head).
        """
        try:
            root = _mapping(payload)
            if root["action"] != "rerequested":
                raise WebhookError(f"unsupported check_run action: {root['action']!r}")
            check_run = _mapping(root["check_run"])
            pulls = cast("list[object]", check_run.get("pull_requests") or [])
            if len(pulls) != 1:
                raise WebhookError(f"check run lists {len(pulls)} pull requests, expected 1")
            repo = _mapping(root["repository"])
            installation = root.get("installation")
            return cls(
                entry=EntryPoint.CHECK_RUN_REREQUESTED,
                repo=_str(repo["full_name"]),
                repo_id=_int(repo["id"]),
                pr_number=_int(_mapping(pulls[0])["number"]),
                installation_id=None
                if installation is None
                else _int(_mapping(installation)["id"]),
                head_sha=_str(check_run["head_sha"]),
            )
        except (KeyError, TypeError) as exc:
            raise WebhookError(f"not a check_run webhook payload: {exc!r}") from exc

    @classmethod
    def from_issue_comment_event(cls, payload: object) -> PullRequestLocator:
        """Stub: reading an ``issue_comment`` delivery belongs to the webhook API.

        The same reader will produce the ``ReviewCommand`` the comment carries.
        """
        del payload
        raise NotImplementedError("issue_comment deliveries are not read yet")

    @classmethod
    def for_reconciler(
        cls,
        *,
        repo: str,
        repo_id: int,
        pr_number: int,
        installation_id: int | None,
        head_sha: str | None = None,
    ) -> PullRequestLocator:
        """An open pull request the reconciler found without a completed Check Run."""
        return cls(
            entry=EntryPoint.RECONCILER,
            repo=repo,
            repo_id=repo_id,
            pr_number=pr_number,
            installation_id=installation_id,
            head_sha=head_sha,
        )

    @classmethod
    def for_one_shot(cls, *, repo: str, pr_number: int) -> PullRequestLocator:
        """A pull request named on the command line by repository name and number.

        The command knows neither the repository's id nor an installation, so
        ``repo_id`` is 0 and ``installation_id`` is ``None``.
        """
        return cls(
            entry=EntryPoint.ONE_SHOT,
            repo=repo,
            repo_id=0,
            pr_number=pr_number,
            installation_id=None,
        )


@dataclass(frozen=True)
class PullRequestRef:
    """What a run needs to know about the pull request.

    Built from a ``pull_request`` webhook (``from_pull_request_event``) or, for
    every other entry point, by ``GitHubPort.pull_request`` from a
    ``PullRequestLocator``. ``base_sha`` is the tip of the base branch as the
    source reported it; it is not the merge base (see ``ReviewContext``).
    ``body`` is untrusted text written by the pull request's author.
    """

    repo: str
    repo_id: int
    pr_number: int
    head_sha: str
    base_sha: str
    base_ref: str
    head_repo_id: int
    author_id: int
    installation_id: int | None
    labels: tuple[str, ...] = ()
    attempt: int = 1
    body: str = ""
    entry: EntryPoint = EntryPoint.PULL_REQUEST_EVENT

    @property
    def run_id(self) -> str:
        return f"pr:{self.repo}:{self.pr_number}:{self.head_sha}:{self.attempt}"

    @classmethod
    def from_pull_request_event(cls, payload: object, *, attempt: int = 1) -> PullRequestRef:
        """Read a ``pull_request`` webhook payload. Raises ``WebhookError`` on anything else."""
        try:
            root = _mapping(payload)
            action = root["action"]
            if action not in ACCEPTED_PULL_REQUEST_ACTIONS:
                raise WebhookError(f"unsupported pull_request action: {action!r}")
            pr = _mapping(root["pull_request"])
            head = _mapping(pr["head"])
            base = _mapping(pr["base"])
            repo = _mapping(root["repository"])
            installation = root.get("installation")
            labels = cast("list[object]", pr.get("labels") or [])
            return cls(
                repo=_str(repo["full_name"]),
                repo_id=_int(repo["id"]),
                pr_number=_int(pr["number"]),
                head_sha=_str(head["sha"]),
                base_sha=_str(base["sha"]),
                base_ref=_str(base["ref"]),
                head_repo_id=_int(_mapping(head["repo"])["id"]),
                author_id=_int(_mapping(pr["user"])["id"]),
                installation_id=None
                if installation is None
                else _int(_mapping(installation)["id"]),
                labels=tuple(_str(_mapping(label)["name"]) for label in labels),
                attempt=attempt,
                body=_str(pr.get("body") or ""),
            )
        except (KeyError, TypeError) as exc:
            raise WebhookError(f"not a pull_request webhook payload: {exc!r}") from exc


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError("expected an object")
    return cast("dict[str, object]", value)


def _str(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a string")
    return value


def _int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected an integer")
    return value


@dataclass(frozen=True)
class ServiceAllowlist:
    """Ids the service serves. Eligibility for the model and sandbox stages needs all three."""

    installation_ids: frozenset[int] = frozenset()
    repository_ids: frozenset[int] = frozenset()
    user_ids: frozenset[int] = frozenset()


@dataclass(frozen=True)
class ChangedFile:
    """One file the pull request changes, relative to the merge base."""

    path: str
    status: Literal["added", "modified", "removed", "renamed"]
    previous_path: str | None = None
    """Set for a rename."""


@dataclass(frozen=True)
class ReviewContext:
    """Inputs every stage may read.

    Three commits and their checkouts, which are never interchangeable:

    * ``head_dir`` is the pull request's head commit, ``pr.head_sha``. Untrusted.
    * ``merge_base_dir`` is the merge base of the head and the base branch,
      ``merge_base_sha``. The differential compares the head against this, not
      against the base branch's tip ``pr.base_sha``, which may have moved on.
    * ``default_branch_dir`` is the tip of the repository's default branch.
      Tool configuration, ``manifest``, trust-anchor definitions and the tests
      the patch sandbox runs come from here and never from the pull request.

    A directory is ``None`` when the driver has not checked that commit out;
    ``merge_base_sha`` is ``None`` until the driver has computed it. ``manifest``
    is ``None`` when it is missing or invalid, which is itself a blocking finding.

    ``pr.body`` and ``commit_messages`` are untrusted text written by the pull
    request's author. ``changed_files`` is the diff's file list against the
    merge base. ``commands`` are the approval and waiver comments on the pull
    request, as parsed; the gate decides which of them count.
    """

    pr: PullRequestRef
    manifest: Manifest | None
    head_dir: Path | None = None
    merge_base_dir: Path | None = None
    default_branch_dir: Path | None = None
    merge_base_sha: str | None = None
    commit_messages: tuple[str, ...] = ()
    changed_files: tuple[ChangedFile, ...] = ()
    commands: tuple[ReviewCommand, ...] = ()
    allowlist: ServiceAllowlist = field(default_factory=ServiceAllowlist)
    artifact_dir: Path | None = None
    """Run-scoped, driver-owned directory for raw tool output (SARIF and JSON).

    Raw output can hold source text from flagged lines, so this directory is
    sensitive storage and is never published. ``None`` lets the scan stage create
    a fresh temporary directory of its own.
    """

    @property
    def gate_mode(self) -> GateMode:
        return self.manifest.gate.mode if self.manifest else GateMode.ENFORCE


@dataclass(frozen=True)
class CheckRunHandle:
    check_run_id: int
    name: str


@dataclass(frozen=True)
class CoverageEntry:
    """One changed file's line in the coverage ledger."""

    file: str
    scanned_by: tuple[str, ...]
    skipped_by: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...] = ()
    coverage: tuple[CoverageEntry, ...] = ()
    sarif_refs: tuple[str, ...] = ()
    files_not_analysed: tuple[str, ...] = ()


@dataclass(frozen=True)
class TriageResult:
    """What triage decided. It records; the gate assigns resolutions."""

    findings: tuple[Finding, ...] = ()
    """Every finding triage was given, unchanged, suppressed ones included."""
    suppressed_by_path: tuple[str, ...] = ()
    """Ids of SAST findings on a non-production surface that no production module imports."""
    escalated_finding_ids: tuple[str, ...] = ()
    triggers: tuple[EscalationTrigger, ...] = ()

    @property
    def analysis_called_for(self) -> bool:
        return bool(self.triggers)


@dataclass(frozen=True)
class VerifyResult:
    """``not_obtained_reason`` is ``None`` exactly when ``obtained`` is true."""

    envelopes: tuple[VerdictEnvelope, ...] = ()
    obtained: bool = False
    not_obtained_reason: AnalysisNotObtainedReason | None = AnalysisNotObtainedReason.NOT_CALLED_FOR

    def __post_init__(self) -> None:
        if self.obtained == (self.not_obtained_reason is not None):
            raise ValueError("not_obtained_reason is None exactly when obtained")


@dataclass(frozen=True)
class CorroboratedVerdict:
    """A grounded per-finding verdict and the checks that back it."""

    verdict: FindingVerdict
    checks: tuple[Check, ...] = ()


@dataclass(frozen=True)
class CorroboratedNetNew:
    """A grounded finding only the model reported, and what backs it.

    The gate blocks on it only with C1, C3 and a cited ``enforce: block`` rule,
    so it needs the checks and the rule next to the finding.
    """

    finding: Finding
    checks: tuple[Check, ...] = ()
    manifest_rule: str | None = None
    """The manifest rule id the model cited, if any. Equal to ``finding.manifest_rule``."""


@dataclass(frozen=True)
class CorroborationResult:
    verdicts: tuple[CorroboratedVerdict, ...] = ()
    net_new: tuple[CorroboratedNetNew, ...] = ()
    dropped_ungrounded: int = 0

    @property
    def net_new_findings(self) -> tuple[Finding, ...]:
        return tuple(n.finding for n in self.net_new)


@dataclass(frozen=True)
class PatchVerification:
    proposal: PatchProposal
    accepted: bool
    checks: tuple[Check, ...] = ()
    proof: ProofTest | None = None
    proof_holds: bool | None = None
    unverified_suggestion: bool = False
    """No deterministic check was available for it. It is shown to people as an
    unverified suggestion and never released to an agent, whatever ``accepted`` says."""


@dataclass(frozen=True)
class GateResult:
    findings: tuple[Finding, ...]
    would_conclude: Conclusion
    published_conclusion: Conclusion
    decisions: tuple[DecisionRecord, ...] = ()

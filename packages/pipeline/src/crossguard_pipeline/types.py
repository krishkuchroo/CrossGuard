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
    base_secret_files: tuple[str, ...] | None = None
    """The changed files, by their path at the head, whose merge-base version
    holds a secret or was not read for one, which includes every added file.
    ``None`` when the merge base was
    not scanned for secrets, so nothing is known about any of them."""


@dataclass(frozen=True)
class TriageResult:
    """What triage decided. It records; the gate assigns resolutions."""

    findings: tuple[Finding, ...] = ()
    """Every finding triage was given, unchanged, suppressed ones included."""
    suppressed_by_path: tuple[str, ...] = ()
    """Ids of SAST findings on a non-production surface that no production module imports."""
    escalated_finding_ids: tuple[str, ...] = ()
    triggers: tuple[EscalationTrigger, ...] = ()
    base_secret_files: tuple[str, ...] | None = None
    """``ScanResult.base_secret_files``, for the stages that show merge-base
    lines to a model. ``None`` means not known, and then none is shown."""

    @property
    def analysis_called_for(self) -> bool:
        return bool(self.triggers)


class NotSentReason(StrEnum):
    """Why a finding, or the lines of a file, got no answer from a model."""

    SECRET_FILE = "secret_file"
    """The file holds a secret finding, new or pre-existing."""
    SECRET_PATH = "secret_path"
    """The file, or the old name of a renamed file, matches the manifest's ``secret_paths``."""
    UNREADABLE_FILE = "unreadable_file"
    """No text could be read: an invalid path, a symlink, a missing file, a file
    over the size limit or one that is not text, or lines the file does not have."""
    NOT_TEXT = "not_text"
    """A changed file that is not Python and not UTF-8 text, such as an image.
    Only ever about a file's lines. It does not count as missing analysis."""
    REMOVED_LINES = "removed_lines"
    """Not every line the pull request removed from the file is shown; the input
    says how many are not. They hold or may hold a secret, are not text, could
    not be read, or found no room next to the lines of the head. Only ever
    about a file's lines. It counts as missing analysis only for a file on a
    path that needs a person's approval."""
    FILE_OVER_LIMIT = "file_over_limit"
    """The file's lines do not fit one request, and no file is ever cut."""
    DELIMITER_COLLISION = "delimiter_collision"
    """Every delimiter drawn for its request also occurred in the data."""
    CHUNK_LIMIT = "chunk_limit"
    """Its request lay beyond the most requests one run sends."""
    NOT_ATTEMPTED = "not_attempted"
    """The run ended before its request was made."""
    NO_ANSWER = "no_answer"
    """Its request was made, and every provider that was asked failed."""
    FALLBACK_OVER_CAP = "fallback_over_cap"
    """As ``no_answer``, and the fallback was not asked: the request is over its byte cap."""
    ANSWER_OVER_CAP = "answer_over_cap"
    """Its request was answered, and an entry of the answer was dropped because
    a text of it is over a cap. Names neither a finding nor a file."""
    CLAIM_WITHOUT_LINES = "claim_without_lines"
    """Its request was answered, and a finding of the model's own about this file
    was dropped: the pull request deleted or emptied the file, or left it
    without text, so there is no line of the head to cite."""
    NOTHING_TO_SEND = "nothing_to_send"
    """The run had no line of the head of any file to show. Names neither a
    finding nor a file."""


@dataclass(frozen=True)
class NotSent:
    """A finding, or lines of a file with no finding to ask about, left without an answer.

    ``finding_id`` is ``None`` for an entry about a file's lines alone.
    ``file`` is ``None`` when the path is not one a record can hold.
    """

    finding_id: str | None
    reason: NotSentReason
    file: str | None = None


@dataclass(frozen=True)
class VerifyResult:
    """``not_obtained_reason`` is ``None`` exactly when ``obtained`` is true.

    ``not_sent`` says, for everything that was to be shown and got no answer,
    the true reason, which ``not_obtained_reason`` cannot always name. The
    counters: ``schema_retries`` are answers that were not a valid verdict and
    were asked for again, ``error_retries`` are waits on a typed provider
    error, ``dropped_verdicts`` are verdicts for findings a call was not asked
    about, ``dropped_net_new`` are the model's own findings that cite a file
    their call was not given.
    """

    envelopes: tuple[VerdictEnvelope, ...] = ()
    obtained: bool = False
    not_obtained_reason: AnalysisNotObtainedReason | None = AnalysisNotObtainedReason.NOT_CALLED_FOR
    not_sent: tuple[NotSent, ...] = ()
    schema_retries: int = 0
    error_retries: int = 0
    dropped_verdicts: int = 0
    dropped_net_new: int = 0

    def __post_init__(self) -> None:
        if self.obtained == (self.not_obtained_reason is not None):
            raise ValueError("not_obtained_reason is None exactly when obtained")


@dataclass(frozen=True)
class CorroboratedVerdict:
    """A per-finding verdict as the model gave it, and the checks that were run for it.

    A verdict whose ``c1`` did not pass is kept, with that check, and counts
    for nothing at the gate. For a patch, a ``true_positive`` counts as
    confirmed only when its ``c1`` passed.
    """

    verdict: FindingVerdict
    checks: tuple[Check, ...] = ()
    no_c3: str = ""
    """Why there is no ``c3`` for a verdict the stability step was to ask about
    again: a word of ``corroboration.NoStability``. Empty when there is one, or
    when the step had no use for it."""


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
class DroppedCount:
    """How many net-new claims were dropped for one reason."""

    reason: str
    """A code-written word of the corroboration stage's closed list."""
    count: int


@dataclass(frozen=True)
class CorroborationResult:
    """What the corroboration stage hands the gate, and its counts.

    Every field has a default and holds JSON values, so a driver can store the
    result and load it again.
    """

    verdicts: tuple[CorroboratedVerdict, ...] = ()
    net_new: tuple[CorroboratedNetNew, ...] = ()
    dropped_ungrounded: int = 0
    """Verdicts whose ``c1`` failed, which stay in ``verdicts``, and net-new
    claims that failed ``c1``, which became no finding."""
    stability_envelopes: tuple[VerdictEnvelope, ...] = ()
    """One envelope for each stability call that returned a valid verdict, in
    the order of the calls."""
    stability_not_completed: int = 0
    """Stability checks that were started and got no valid answer from a run."""
    stability_skipped_by_cap: int = 0
    """Stability checks that were not started because the cap on calls was reached."""
    dropped_net_new: tuple[DroppedCount, ...] = ()
    """The dropped net-new claims by reason, sorted by reason."""
    merged_net_new: int = 0
    """Net-new claims that repeated an earlier one and were merged into it."""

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

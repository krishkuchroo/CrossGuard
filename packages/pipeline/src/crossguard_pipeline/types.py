"""Values passed between stages. Contracts carry the data; these carry the plumbing."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from crossguard_contracts import (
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
    VerdictEnvelope,
)

CHECK_RUN_NAME = "CrossGuard"

ACCEPTED_PULL_REQUEST_ACTIONS = frozenset(
    {"opened", "synchronize", "reopened", "ready_for_review", "labeled"}
)


class WebhookError(ValueError):
    """The webhook payload is not one the one-shot driver can review."""


@dataclass(frozen=True)
class PullRequestRef:
    """What a run needs to know about the pull request, taken from the webhook."""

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

    @property
    def run_id(self) -> str:
        return f"pr:{self.repo}:{self.pr_number}:{self.head_sha}:{self.attempt}"

    @classmethod
    def from_webhook(cls, payload: object, *, attempt: int = 1) -> PullRequestRef:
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
class ReviewContext:
    """Inputs every stage may read.

    ``manifest`` and ``default_branch_dir`` come from the default branch, never
    from the pull request. ``manifest`` is ``None`` when it is missing or invalid,
    which is itself a blocking finding.
    """

    pr: PullRequestRef
    manifest: Manifest | None
    head_dir: Path | None = None
    base_dir: Path | None = None
    default_branch_dir: Path | None = None
    allowlist: ServiceAllowlist = field(default_factory=ServiceAllowlist)

    @property
    def gate_mode(self) -> GateMode:
        return self.manifest.gate.mode if self.manifest else GateMode.ENFORCE


@dataclass(frozen=True)
class CheckRunHandle:
    check_run_id: int
    name: str


@dataclass(frozen=True)
class Eligibility:
    """Whether the model and patch-sandbox stages may run for this pull request."""

    eligible: bool
    reasons: tuple[str, ...] = ()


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
    findings: tuple[Finding, ...] = ()
    escalated_finding_ids: tuple[str, ...] = ()
    triggers: tuple[EscalationTrigger, ...] = ()

    @property
    def analysis_called_for(self) -> bool:
        return bool(self.triggers)


@dataclass(frozen=True)
class VerifyResult:
    envelopes: tuple[VerdictEnvelope, ...] = ()
    obtained: bool = False
    not_obtained_reason: str | None = None


@dataclass(frozen=True)
class CorroboratedVerdict:
    """A grounded per-finding verdict and the checks that back it."""

    verdict: FindingVerdict
    checks: tuple[Check, ...] = ()


@dataclass(frozen=True)
class CorroborationResult:
    verdicts: tuple[CorroboratedVerdict, ...] = ()
    net_new_findings: tuple[Finding, ...] = ()
    dropped_ungrounded: int = 0


@dataclass(frozen=True)
class PatchVerification:
    proposal: PatchProposal
    accepted: bool
    checks: tuple[Check, ...] = ()
    proof: ProofTest | None = None
    proof_holds: bool | None = None


@dataclass(frozen=True)
class GateResult:
    findings: tuple[Finding, ...]
    would_conclude: Conclusion
    published_conclusion: Conclusion
    decisions: tuple[DecisionRecord, ...] = ()

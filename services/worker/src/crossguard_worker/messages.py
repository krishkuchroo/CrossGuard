"""The only three message types that cross a workflow or activity boundary, and their tables.

Stdlib imports only: the workflow module passes this module through Temporal's sandbox, so it
must not pull in the pipeline, an HTTP client or a database driver.

Every field is an int, an id-shaped or digest-shaped string, or a dict of digests. A diff,
SARIF, a prompt, finding text, a comment body, manifest text, a path into a tree and a token are
never fields: they live in the content store and travel as their SHA-256 digest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

WORKFLOW_NAME = "PRReviewWorkflow"

QUEUE_NAMES: dict[str, str] = {
    "github": "crossguard-github",
    "scan": "crossguard-scan",
    "llm": "crossguard-llm",
    "sandbox": "crossguard-sandbox",
}
"""Queue key to Temporal task queue name."""

ACTIVITY_QUEUES: dict[str, str] = {
    "prepare": "github",
    "check_eligibility": "github",
    "conclude": "github",
    "finish": "github",
    "abort": "github",
    "scan": "scan",
    "manifest_checks": "scan",
    "triage": "scan",
    "gate": "scan",
    "verify": "llm",
    "corroborate": "llm",
    "request_proof": "llm",
    "propose_patch": "llm",
    "verify_patch": "sandbox",
}
"""Activity name to the key of the queue that runs it (a key of ``QUEUE_NAMES``)."""

REVIEW_ORDER: tuple[str, ...] = (
    "prepare",
    "check_eligibility",
    "scan",
    "manifest_checks",
    "triage",
    "verify",
    "corroborate",
    "request_proof",
    "propose_patch",
    "verify_patch",
    "gate",
    "conclude",
)
"""The stage activities in the order the workflow runs them; ``abort`` and ``finish`` follow."""

STATUSES: tuple[str, ...] = ("completed", "superseded", "failed", "timed_out")
"""The values of ``AttemptStatus``: the closed set of code-written status words."""

REFUSED = "refused"
"""What ``prepare`` answers, and ``abort`` is sent, for a pull request that cannot be reviewed.
``ref`` is then the digest of the stored reason. The attempt itself ends ``failed``."""

REF_KEYS: tuple[str, ...] = (
    "trigger",
    "context",
    "eligibility",
    "scan",
    "policy",
    "triage",
    "verify",
    "corroborate",
    "proofs",
    "proposals",
    "patches",
    "gate",
)

STAGE_OUTPUT: dict[str, str] = {
    "prepare": "context",
    "check_eligibility": "eligibility",
    "scan": "scan",
    "manifest_checks": "policy",
    "triage": "triage",
    "verify": "verify",
    "corroborate": "corroborate",
    "request_proof": "proofs",
    "propose_patch": "proposals",
    "verify_patch": "patches",
    "gate": "gate",
    "conclude": "record",
}
"""The content kind of the value a stage stores; for all but ``conclude`` it is also its ref key."""

STAGE_REFS: dict[str, tuple[str, ...]] = {
    "prepare": ("trigger",),
    "check_eligibility": ("context",),
    "scan": ("context",),
    "manifest_checks": ("context",),
    "triage": ("context", "scan", "policy"),
    "verify": ("context", "triage", "eligibility"),
    "corroborate": ("context", "triage", "verify", "eligibility"),
    "request_proof": ("context", "triage", "corroborate", "eligibility"),
    "propose_patch": ("context", "triage", "corroborate", "eligibility"),
    "verify_patch": (
        "context",
        "triage",
        "corroborate",
        "eligibility",
        "proposals",
        "proofs",
    ),
    "gate": ("context", "triage", "eligibility", "verify", "corroborate", "patches"),
    "conclude": (
        "context",
        "scan",
        "triage",
        "eligibility",
        "verify",
        "corroborate",
        "patches",
        "gate",
    ),
}
"""The refs each stage activity reads. The workflow builds a ``StageCall`` from this table only."""

NON_RETRYABLE_TYPES: tuple[str, ...] = (
    "ContentMismatch",
    "ContentMissing",
    "DescriptorError",
    "CodecError",
    "DecisionConflict",
    "PortNotAvailable",
    "ReviewRefusedError",
    "StageInputError",
)
"""Exception class names an activity reports as non-retryable."""

DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^pr:([A-Za-z0-9._-]+/[A-Za-z0-9._-]+):([0-9]+):([0-9a-f]{40}):([0-9]+)$")


def parse_run_id(run_id: str) -> tuple[str, int, str, int]:
    """``(repo, pr_number, head_sha, attempt)`` of a run id, or ``ValueError``."""
    found = RUN_ID_RE.fullmatch(run_id)
    if found is None:
        raise ValueError("not a run id")
    return found.group(1), int(found.group(2)), found.group(3), int(found.group(4))


@dataclass(frozen=True)
class ReviewWorkflowInput:
    run_id: str
    repo: str
    repo_id: int
    pr_number: int
    head_sha: str
    attempt: int
    entry: str
    trigger_ref: str
    """Digest of the stored ``PullRequestRef`` (kind ``pr``)."""


@dataclass(frozen=True)
class StageCall:
    run_id: str
    stage: str
    refs: dict[str, str]
    """Ref key to content digest."""


@dataclass(frozen=True)
class StageResult:
    run_id: str
    stage: str
    ref: str | None
    """Digest of the stored output, or ``None``."""
    status: str
    """One of ``STATUSES``, or ``REFUSED`` between ``prepare``, the workflow and ``abort``."""

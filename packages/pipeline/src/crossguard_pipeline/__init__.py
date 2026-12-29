"""CrossGuard verifier pipeline: stages, ports and the one-shot driver.

``run_review`` runs every stage once on a ``ReviewContext``. ``review`` is the
``crossguard review`` subcommand over it: ``--event`` needs a webhook file,
``--pr`` needs a caller whose GitHub port knows the pull request, and
``--repo-dir`` reads the pull request's commits from a local clone through
``local_clone``. ``REAL_STAGES`` names the stages that do their work. ``verify``
is one of them: it makes a model call through the provider the caller passes,
and ``VerifyOptions`` is what a driver may set for it. ``corroborate`` is
another: it writes the checks that back a verdict (grounding, the reason
check, stability) and, for stability, asks the same provider again, at most
``MAX_STABILITY_CALLS`` times in a run. ``CorroborationOptions`` is what a
driver may set for it; ``run_review`` takes it as ``corroboration_options``.
The stage's counts are on ``ReviewOutcome`` (``stability_not_completed``,
``stability_skipped_by_cap``, ``dropped_net_new`` as ``DroppedCount`` entries,
``merged_net_new``), and ``GroundingDetail``, ``ReasonDetail`` and
``StabilityDetail`` are the closed lists of words a check of the stage may
carry as its detail. An evaluation driver may also set
``stability_when_c2_failed`` or ``stability_for_every_dismissal`` there.

The three patch stages do their work too; no stage is a stub.
``PatchOptions`` is what a driver may set for all three (the options of the
two model calls, the caps ``MAX_PROOF_CALLS``, ``MAX_PATCH_CALLS`` and
``MAX_SANDBOX_RUNS``, and the scan configuration of the re-scan);
``run_review`` takes it as ``patch_options``. ``request_proofs`` and
``propose_patches`` are the two model stages with their counts
(``ProofRequests``, ``PatchRequests``; ``NotAsked``, ``ProofDrop`` and
``AnswerRefusal`` are the closed lists of their reasons), and ``patch_counts`` gives the
``PatchCounts`` of what ``verify_patch`` returned. All of them are on
``ReviewOutcome`` (``proof_requests``, ``patch_requests``, ``patches``,
``patch_counts``). ``PatchCheck`` names the checks of a ``PatchVerification``
and ``PatchDetail`` is the closed list of their details.
``PROOF_PROMPT_VERSION`` and ``PATCH_PROMPT_VERSION`` name the two prompts
of the patch stages; nothing of a prompt's text is exported.

A driver gets its provider from ``select_provider``, which builds the one a
mapping names (``ClaudeSubscriptionProvider``, ``OllamaProvider`` or
``AnthropicApiProvider``), and puts it into ``Ports.llm``; no stage builds one.
``requested_model_id`` gives the model id that mapping asks for, and
``PROMPT_VERSION`` is the version of the verify stage's prompt, as it stands
on every verdict envelope. ``complete_with_recovery`` is what waits and falls
back for the verify stage.

The scan plumbing later stages reuse (config, tool runner seam, scanner runs,
fingerprints, severities, recordings) is importable from here; the stage
functions ``scan``, ``scan_one`` and ``assemble_scan`` from ``.stages``.

So are the manifest-check helpers later phases depend on: the qualified-name
resolver (``resolve_qualified_name``, ``Symbol``, ``Unresolved``,
``PythonTree``), trust-anchor hashing (``definition_digest``,
``anchor_state``), the FastAPI route table and route check
(``extract_route_table``, ``RouteTable``, ``route_tables``,
``route_violations``, ``check_route_tree``) and the manifest comparator
(``compare_manifests``). The rest live in ``.conformance`` and
``.escalation``.
"""

from .audit_chain import InMemoryAuditSink, Redactor, no_redaction
from .conformance import (
    PythonTree,
    RouteTable,
    RouteViolation,
    Symbol,
    Unresolved,
    anchor_state,
    check_route_tree,
    compare_manifests,
    definition_digest,
    extract_route_table,
    resolve_qualified_name,
    route_tables,
    route_violations,
)
from .corroboration.details import GroundingDetail
from .corroboration.options import MAX_STABILITY_CALLS, CorroborationOptions
from .corroboration.stability import StabilityDetail
from .oneshot import ReviewOutcome, run_review
from .patch_acceptance.outcome import PatchCheck, PatchDetail
from .patch_acceptance.verification import PatchCounts, patch_counts
from .patch_requests.edits import AnswerRefusal
from .patch_requests.material import NotAsked
from .patch_requests.options import (
    MAX_PATCH_CALLS,
    MAX_PROOF_CALLS,
    MAX_SANDBOX_RUNS,
    PatchOptions,
)
from .patch_requests.prompts import PATCH_PROMPT_VERSION, PROOF_PROMPT_VERSION
from .patch_requests.proof_rules import ProofDrop
from .patch_requests.run import PatchRequests, ProofRequests, propose_patches, request_proofs
from .ports import (
    AuditSinkPort,
    EligibilityFacts,
    GitHubPort,
    LedgerHeadSource,
    LLMError,
    LLMErrorKind,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    PatchSandboxPort,
    PatchSandboxRequest,
    PatchSandboxResult,
    Ports,
)
from .providers import (
    AnthropicApiProvider,
    ClaudeSubscriptionProvider,
    OllamaProvider,
    ProviderConfigError,
    complete_with_recovery,
    requested_model_id,
    select_provider,
)
from .reasons.outcome import ReasonDetail
from .run_audit import RunAudit
from .scanning import (
    GITLEAKS_ALLOWLISTED_PATHS,
    TOOL_PINS,
    FileEvidence,
    RawResult,
    RecordingRunner,
    ReplayRunner,
    RunResult,
    ScanConfig,
    Scanner,
    ScannerRun,
    SubprocessRunner,
    ToolCall,
    ToolRun,
    ToolRunner,
    assign_finding_ids,
    case_context,
    fingerprint,
    materialize_case,
    record_case,
    run_scanner,
    run_scanners,
    severity_for,
)
from .stages import REAL_STAGES, STAGE_ORDER, STUB_STAGES
from .types import (
    CHECK_RUN_NAME,
    ChangedFile,
    CheckRunHandle,
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    CoverageEntry,
    DroppedCount,
    EntryPoint,
    GateResult,
    PatchVerification,
    PullRequestLocator,
    PullRequestRef,
    ReviewContext,
    ScanResult,
    ServiceAllowlist,
    TriageResult,
    VerifyResult,
    WebhookError,
)
from .verifier.options import VerifyOptions
from .verifier.prompt import PROMPT_VERSION

__all__ = [
    "CHECK_RUN_NAME",
    "GITLEAKS_ALLOWLISTED_PATHS",
    "MAX_PATCH_CALLS",
    "MAX_PROOF_CALLS",
    "MAX_SANDBOX_RUNS",
    "MAX_STABILITY_CALLS",
    "PATCH_PROMPT_VERSION",
    "PROMPT_VERSION",
    "PROOF_PROMPT_VERSION",
    "REAL_STAGES",
    "STAGE_ORDER",
    "STUB_STAGES",
    "TOOL_PINS",
    "AnswerRefusal",
    "AnthropicApiProvider",
    "AuditSinkPort",
    "ChangedFile",
    "CheckRunHandle",
    "ClaudeSubscriptionProvider",
    "CorroboratedNetNew",
    "CorroboratedVerdict",
    "CorroborationOptions",
    "CorroborationResult",
    "CoverageEntry",
    "DroppedCount",
    "EligibilityFacts",
    "EntryPoint",
    "FileEvidence",
    "GateResult",
    "GitHubPort",
    "GroundingDetail",
    "InMemoryAuditSink",
    "LLMError",
    "LLMErrorKind",
    "LLMProvider",
    "LLMRequest",
    "LLMResponse",
    "LedgerHeadSource",
    "NotAsked",
    "OllamaProvider",
    "PatchCheck",
    "PatchCounts",
    "PatchDetail",
    "PatchOptions",
    "PatchRequests",
    "PatchSandboxPort",
    "PatchSandboxRequest",
    "PatchSandboxResult",
    "PatchVerification",
    "Ports",
    "ProofDrop",
    "ProofRequests",
    "ProviderConfigError",
    "PullRequestLocator",
    "PullRequestRef",
    "PythonTree",
    "RawResult",
    "ReasonDetail",
    "RecordingRunner",
    "Redactor",
    "ReplayRunner",
    "ReviewContext",
    "ReviewOutcome",
    "RouteTable",
    "RouteViolation",
    "RunAudit",
    "RunResult",
    "ScanConfig",
    "ScanResult",
    "Scanner",
    "ScannerRun",
    "ServiceAllowlist",
    "StabilityDetail",
    "SubprocessRunner",
    "Symbol",
    "ToolCall",
    "ToolRun",
    "ToolRunner",
    "TriageResult",
    "Unresolved",
    "VerifyOptions",
    "VerifyResult",
    "WebhookError",
    "anchor_state",
    "assign_finding_ids",
    "case_context",
    "check_route_tree",
    "compare_manifests",
    "complete_with_recovery",
    "definition_digest",
    "extract_route_table",
    "fingerprint",
    "materialize_case",
    "no_redaction",
    "patch_counts",
    "propose_patches",
    "record_case",
    "request_proofs",
    "requested_model_id",
    "resolve_qualified_name",
    "route_tables",
    "route_violations",
    "run_review",
    "run_scanner",
    "run_scanners",
    "select_provider",
    "severity_for",
]

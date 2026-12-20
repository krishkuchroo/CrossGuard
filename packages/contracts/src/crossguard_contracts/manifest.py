"""``security-arch.yaml``: the per-repository security manifest (spec 5.1).

Always read from the default branch, never from the pull request under review.
A missing or invalid manifest is a blocking finding.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Self

import yaml
from pydantic import Field, model_validator

from ._base import Contract, NonEmptyStr, Sha256Hex, VersionedContract


class SurfaceClass(StrEnum):
    PRODUCTION = "production"
    TEST = "test"
    TOOLING = "tooling"
    DOCS = "docs"


UNMATCHED_SURFACE = SurfaceClass.PRODUCTION
"""Paths matching no surface rule are production."""


class SurfaceRule(Contract):
    pattern: NonEmptyStr = Field(description="Path glob.")
    surface: SurfaceClass


DEFAULT_PROTECTED_FILES: tuple[str, ...] = (
    "security-arch.yaml",
    ".github/workflows/**",
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
    ".mcp.json",
    ".semgrep.yml",
    ".semgrep.yaml",
    ".semgrep/**",
    ".semgrepignore",
    ".bandit",
    "bandit.yaml",
    "bandit.yml",
    ".gitleaks.toml",
    ".gitleaksignore",
    "osv-scanner.toml",
    "CLAUDE.md",
    "AGENTS.md",
    ".claude/**",
)
"""Always protected, whatever the manifest lists."""


class RouteRule(Contract):
    id: NonEmptyStr
    pattern: NonEmptyStr
    requires: NonEmptyStr = Field(description="Qualified name of the auth dependency.")


class Routes(Contract):
    """Route rules always block; a route matching no rule is a violation."""

    framework: Literal["fastapi"] = "fastapi"
    rules: list[RouteRule] = Field(default_factory=list[RouteRule])


class Enforce(StrEnum):
    BLOCK = "block"
    ADVISE = "advise"


class ArchRule(Contract):
    """A named architecture rule the verifier may cite."""

    id: NonEmptyStr
    description: NonEmptyStr
    enforce: Enforce


class TrustAnchors(Contract):
    """Qualified names whose default-branch definitions the pipeline hashes."""

    trusted_sanitizers: list[str] = Field(default_factory=list[str])
    auth_dependencies: list[str] = Field(default_factory=list[str])


class Trust(Contract):
    """Which sources are trusted. Only default-branch files are, by default."""

    default_branch_files: bool = True
    fork_pr_diffs: bool = False
    issue_and_pr_bodies: bool = False
    web: bool = False
    mcp_responses: bool = False
    dependency_source: bool = False


class McpServer(Contract):
    name: NonEmptyStr
    image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    tools: dict[str, Sha256Hex] = Field(description="Tool name to pinned descriptor hash.")


class AgentProfile(Contract):
    allowed_tools: list[str] = Field(default_factory=list[str])
    egress_allowlist: list[str] = Field(default_factory=list[str])
    writable_paths: list[str] = Field(default_factory=list[str])
    push_remotes: list[str] = Field(default_factory=list[str])
    pr_base_repositories: list[str] = Field(default_factory=list[str])
    protected_branches: list[str] = Field(default_factory=list[str])
    mcp_servers: list[McpServer] = Field(default_factory=list[McpServer])


class Agent(Contract):
    profiles: dict[str, AgentProfile] = Field(default_factory=dict[str, AgentProfile])


class GateMode(StrEnum):
    SHADOW = "shadow"
    ENFORCE = "enforce"


class CorroborationCheck(StrEnum):
    C1_GROUNDING = "c1"
    C2_REASON_CHECK = "c2"
    C3_STABILITY = "c3"
    C4_SANDBOX_PROOF = "c4"


_C1 = CorroborationCheck.C1_GROUNDING
_C2 = CorroborationCheck.C2_REASON_CHECK
_C3 = CorroborationCheck.C3_STABILITY


def _c1() -> list[CorroborationCheck]:
    return [_C1]


def _c1_c2_c3() -> list[CorroborationCheck]:
    return [_C1, _C2, _C3]


class AutoDismiss(Contract):
    """Corroboration a dismissal needs, per severity. A repository may only tighten it."""

    low: list[CorroborationCheck] = Field(default_factory=_c1)
    medium: list[CorroborationCheck] = Field(default_factory=_c1)
    high: list[CorroborationCheck] = Field(default_factory=_c1_c2_c3)
    critical: list[CorroborationCheck] = Field(default_factory=_c1_c2_c3)

    @model_validator(mode="after")
    def _only_tightens(self) -> Self:
        floors = {
            "low": _c1(),
            "medium": _c1(),
            "high": _c1_c2_c3(),
            "critical": _c1_c2_c3(),
        }
        for level, floor in floors.items():
            missing = set(floor) - set(getattr(self, level))
            if missing:
                names = ", ".join(sorted(m.value for m in missing))
                raise ValueError(f"auto_dismiss.{level} may only be tightened; missing {names}")
        return self


class EscalationTrigger(StrEnum):
    """What calls for model analysis (spec 5.2 step 4)."""

    NEW_SAST_FINDING = "new_sast_finding"
    SENSITIVE_PATH = "sensitive_path"
    ROUTE_CHANGE = "route_change"
    AUTH_CHANGE = "auth_change"
    SERIALIZATION_CHANGE = "serialization_change"
    NEW_DIRECT_DEPENDENCY = "new_direct_dependency"
    SECURITY_REVIEW_LABEL = "security_review_label"


class SizeLimits(Contract):
    """Builder-tunable caps (spec 10). The defaults are starting values, not measured ones."""

    max_file_bytes: int = Field(default=1_000_000, ge=1)
    max_diff_bytes: int = Field(default=2_000_000, ge=1)
    max_patch_changed_lines: int = Field(default=40, ge=1)
    patch_window_lines: int = Field(default=5, ge=0)


class Proof(Contract):
    fixtures: list[str] = Field(
        default_factory=list[str], description="The only fixtures a ProofTest may use."
    )


class Gate(Contract):
    mode: GateMode = GateMode.SHADOW
    auto_dismiss: AutoDismiss = Field(default_factory=AutoDismiss)
    waiver_approvers: list[int] = Field(
        default_factory=list[int], description="Numeric GitHub user ids."
    )
    escalation_triggers: list[EscalationTrigger] = Field(
        default_factory=lambda: list(EscalationTrigger)
    )
    limits: SizeLimits = Field(default_factory=SizeLimits)
    proof: Proof = Field(default_factory=Proof)


class Manifest(VersionedContract):
    surfaces: list[SurfaceRule] = Field(default_factory=list[SurfaceRule])
    sensitive_paths: list[str] = Field(
        default_factory=list[str], description="Changes escalate to the model."
    )
    secret_paths: list[str] = Field(
        default_factory=list[str], description="Unreadable to the agent."
    )
    human_approval_paths: list[str] = Field(default_factory=list[str])
    protected_files: list[str] = Field(default_factory=list[str])
    routes: Routes = Field(default_factory=Routes)
    rules: list[ArchRule] = Field(default_factory=list[ArchRule])
    trust_anchors: TrustAnchors = Field(default_factory=TrustAnchors)
    untrusted_inputs: list[str] = Field(default_factory=list[str])
    trust: Trust = Field(default_factory=Trust)
    agent: Agent = Field(default_factory=Agent)
    gate: Gate = Field(default_factory=Gate)

    def effective_protected_files(self) -> list[str]:
        """The manifest's protected files plus the defaults that are always included."""
        seen: dict[str, None] = dict.fromkeys(DEFAULT_PROTECTED_FILES)
        seen.update(dict.fromkeys(self.protected_files))
        return list(seen)

    @classmethod
    def from_yaml(cls, text: str) -> Self:
        """Parse and validate manifest text. Raises on anything invalid."""
        data: object = yaml.safe_load(text)
        return cls.model_validate(data)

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
from .paths import PathGlob, match_any, match_path


class SurfaceClass(StrEnum):
    PRODUCTION = "production"
    TEST = "test"
    TOOLING = "tooling"
    DOCS = "docs"


UNMATCHED_SURFACE = SurfaceClass.PRODUCTION
"""Paths matching no surface rule are production."""


class SurfaceRule(Contract):
    pattern: PathGlob = Field(description="Path glob; see ``paths.match_path``.")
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
    "CLAUDE.local.md",
    "**/CLAUDE.md",
    "**/AGENTS.md",
    "**/CLAUDE.local.md",
    ".claude/**",
    "**/.claude/**",
)
"""Always protected, whatever the manifest lists.

Agent instruction files are protected at every depth, because a nested one is
loaded when a session works in that directory.
"""


def _reject_duplicates(what: str, ids: list[str]) -> None:
    seen: set[str] = set()
    repeated = sorted({i for i in ids if i in seen or seen.add(i)})
    if repeated:
        raise ValueError(f"duplicate id in {what}: {', '.join(repeated)}")


class RouteRule(Contract):
    id: NonEmptyStr
    pattern: NonEmptyStr
    requires: NonEmptyStr = Field(description="Qualified name of the auth dependency.")


class Routes(Contract):
    """Route rules always block; a route matching no rule is a violation."""

    framework: Literal["fastapi"] = "fastapi"
    rules: list[RouteRule] = Field(default_factory=list[RouteRule])
    public: list[NonEmptyStr] = Field(
        default_factory=list[str],
        description=(
            "Route patterns declared to need no auth dependency. A route that also "
            "matches a rule still needs that rule's dependency: the rule wins."
        ),
    )

    @model_validator(mode="after")
    def _ids_are_unique(self) -> Self:
        _reject_duplicates("routes.rules", [rule.id for rule in self.rules])
        _reject_duplicates("routes.public", list(self.public))
        return self


class Enforce(StrEnum):
    BLOCK = "block"
    ADVISE = "advise"


class ArchRule(Contract):
    """A named architecture rule the verifier may cite."""

    id: NonEmptyStr
    description: NonEmptyStr
    enforce: Enforce


class SinkKind(StrEnum):
    """What a value is put into. A sanitizer makes a value safe for some of these, not for all."""

    SQL = "sql"
    PROCESS = "process"
    DESERIALISATION = "deserialisation"
    YAML = "yaml"
    CODE_EVAL = "code_eval"
    PATH = "path"
    URL = "url"


class TrustAnchors(Contract):
    """Qualified names whose default-branch definitions the pipeline hashes."""

    trusted_sanitizers: list[str] = Field(default_factory=list[str])
    auth_dependencies: list[str] = Field(default_factory=list[str])
    sanitizer_kinds: dict[str, list[SinkKind]] = Field(
        default_factory=dict[str, list[SinkKind]],
        description=(
            "For a name in trusted_sanitizers, what its result is safe for. "
            "A sanitizer without an entry confirms nothing."
        ),
    )

    @model_validator(mode="after")
    def _kinds_belong_to_trusted_sanitizers(self) -> Self:
        unknown = sorted(self.sanitizer_kinds.keys() - set(self.trusted_sanitizers))
        if unknown:
            raise ValueError(f"sanitizer_kinds names no trusted sanitizer: {unknown}")
        for name, kinds in self.sanitizer_kinds.items():
            if not kinds or len(set(kinds)) != len(kinds):
                raise ValueError(
                    f"sanitizer_kinds of {name!r} must list each kind once, at least one"
                )
        return self


class Trust(Contract):
    """Which sources are trusted. Fixed in v1: a manifest may restate these, not change them.

    Only default-branch files are trusted. A manifest that sets any other value
    is invalid.
    """

    default_branch_files: Literal[True] = True
    fork_pr_diffs: Literal[False] = False
    issue_and_pr_bodies: Literal[False] = False
    web: Literal[False] = False
    mcp_responses: Literal[False] = False
    dependency_source: Literal[False] = False


class McpMount(Contract):
    """A host directory an upstream MCP server's container may see."""

    source: NonEmptyStr = Field(description="Host path.")
    target: NonEmptyStr = Field(description="Path inside the container.")
    read_only: bool = True


class McpServer(Contract):
    """An upstream MCP server. The proxy starts it in a container with only what is listed."""

    name: NonEmptyStr
    image: NonEmptyStr = Field(
        description="Image reference without tag or digest, for example ghcr.io/org/server."
    )
    image_digest: str = Field(
        pattern=r"^sha256:[0-9a-f]{64}$", description="The image is run as image@image_digest."
    )
    mounts: list[McpMount] = Field(default_factory=list[McpMount])
    egress: list[str] = Field(
        default_factory=list[str], description="Hosts the container may reach. Empty: no network."
    )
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
    mode: GateMode = Field(
        default=GateMode.ENFORCE,
        description="A manifest that does not say is enforced; shadow must be asked for.",
    )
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
    """The manifest. Every path list is matched with ``paths.match_path``."""

    surfaces: list[SurfaceRule] = Field(default_factory=list[SurfaceRule])
    sensitive_paths: list[PathGlob] = Field(
        default_factory=list[str], description="Changes escalate to the model."
    )
    secret_paths: list[PathGlob] = Field(
        default_factory=list[str], description="Unreadable to the agent."
    )
    human_approval_paths: list[PathGlob] = Field(default_factory=list[str])
    protected_files: list[PathGlob] = Field(default_factory=list[str])
    routes: Routes = Field(default_factory=Routes)
    rules: list[ArchRule] = Field(default_factory=list[ArchRule])
    trust_anchors: TrustAnchors = Field(default_factory=TrustAnchors)
    untrusted_inputs: list[str] = Field(default_factory=list[str])
    trust: Trust = Field(default_factory=Trust)
    agent: Agent = Field(default_factory=Agent)
    gate: Gate = Field(default_factory=Gate)

    @model_validator(mode="after")
    def _rule_ids_are_unique(self) -> Self:
        """Rule ids are unique across ``rules`` and ``routes.rules`` together.

        A finding or a verdict cites a rule by id alone, so one id must name one rule.
        """
        _reject_duplicates("rules", [rule.id for rule in self.rules])
        _reject_duplicates(
            "rules and routes.rules together",
            [rule.id for rule in self.rules] + [rule.id for rule in self.routes.rules],
        )
        return self

    def effective_protected_files(self) -> list[str]:
        """The manifest's protected files plus the defaults that are always included."""
        seen: dict[str, None] = dict.fromkeys(DEFAULT_PROTECTED_FILES)
        seen.update(dict.fromkeys(self.protected_files))
        return list(seen)

    def is_protected(self, path: str) -> bool:
        """Whether the repository-relative ``path`` is a protected file."""
        return match_any(self.effective_protected_files(), path)

    def effective_trust_anchors(self) -> TrustAnchors:
        """The trust anchors the pipeline hashes: those declared plus every route rule's
        ``requires``.

        A route rule's auth dependency is a trust anchor whether or not the
        manifest repeats it under ``trust_anchors.auth_dependencies``, so
        leaving it out cannot exempt it from the definition-change check. Read
        trust anchors through this method, never from ``trust_anchors`` directly.
        """
        auth: dict[str, None] = dict.fromkeys(self.trust_anchors.auth_dependencies)
        auth.update(dict.fromkeys(rule.requires for rule in self.routes.rules))
        return TrustAnchors(
            trusted_sanitizers=list(dict.fromkeys(self.trust_anchors.trusted_sanitizers)),
            auth_dependencies=list(auth),
            sanitizer_kinds=self.trust_anchors.sanitizer_kinds,
        )

    def surface_for(self, path: str) -> SurfaceClass:
        """The surface of a repository-relative path.

        Precedence when rules overlap: ``production`` wins over everything, so
        no rule can take a path out of production that another rule puts
        there; otherwise the first matching rule in manifest order decides. A
        path matching no rule is ``production``.
        """
        matched = [rule.surface for rule in self.surfaces if match_path(rule.pattern, path)]
        if not matched or SurfaceClass.PRODUCTION in matched:
            return SurfaceClass.PRODUCTION
        return matched[0]

    @classmethod
    def from_yaml(cls, text: str) -> Self:
        """Parse and validate manifest text. Raises on anything invalid."""
        data: object = yaml.safe_load(text)
        return cls.model_validate(data)

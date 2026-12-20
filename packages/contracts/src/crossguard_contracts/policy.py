"""PolicyInput and PolicyDecision: the hook client to PDP exchange (spec 5.1).

The caller never supplies session labels: the PDP adds them itself, so there is
deliberately no label field on ``PolicyInput`` other than ``arg_labels``.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from ._base import Contract, NonEmptyStr, Sha256Hex, VersionedContract


class NormalisedArgs(Contract):
    """Tool arguments after normalisation by the hook client."""

    argv: list[str] | None = Field(default=None, description="For commands.")
    paths: list[str] = Field(
        default_factory=list[str], description="Absolute, realpath-resolved paths."
    )
    url_host: str | None = None
    params: dict[str, str] = Field(
        default_factory=dict[str, str],
        description="Other named scalar arguments of the tool, for example remote or branch.",
    )


class PolicyInput(VersionedContract):
    session_id: NonEmptyStr
    root_session: NonEmptyStr | None = Field(
        description="Launcher-issued token; a session without one is treated as tainted."
    )
    agent_id: NonEmptyStr
    seq: int = Field(ge=0, description="Per-session sequence number; a gap taints the session.")
    tool: NonEmptyStr
    args: NormalisedArgs
    args_digest: Sha256Hex
    arg_labels: list[str] = Field(default_factory=list[str])
    profile: NonEmptyStr
    manifest_digest: Sha256Hex


class PolicyOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class PolicyDecision(VersionedContract):
    decision: PolicyOutcome
    rule_id: NonEmptyStr
    reason: NonEmptyStr
    would_change_if: str
    policy_bundle_version: NonEmptyStr

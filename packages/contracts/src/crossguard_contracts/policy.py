"""PolicyInput and PolicyDecision: the hook client to PDP exchange (spec 5.1, 5.3).

The caller never supplies session labels: the PDP adds them itself, so there is
deliberately no session-label field on ``PolicyInput``. ``arg_labels`` describes
the arguments of this one call, not the session.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Self
from uuid import UUID

from pydantic import Field, model_validator

from ._base import Contract, Identifier, NonEmptyStr, Sha256Hex, VersionedContract


class PolicySource(StrEnum):
    """Which enforcement point is asking."""

    HOOK = "hook"
    """The ``PreToolUse`` hook client, for Claude Code's own tools."""
    PROXY = "proxy"
    """The MCP proxy, for its git and GitHub tools and for upstream MCP calls."""


class ArgLabel(StrEnum):
    """Facts the caller established about this call's arguments.

    The first group is what makes a call taint the session (spec 5.3: taint is
    set before the read). The second group is what the always-on and
    taint-dependent rules key on. The PDP may recompute any label it can derive
    from ``args`` and the manifest; a label can only make a decision stricter.
    """

    WEB_FETCH = "web_fetch"
    ISSUE_OR_PR_VIEW = "issue_or_pr_view"
    MCP_CALL = "mcp_call"
    UNTRACKED_FILE = "untracked_file"
    MODIFIED_FILE = "modified_file"
    DEPENDENCY_FILE = "dependency_file"
    UNLISTED_BASH_COMMAND = "unlisted_bash_command"

    SECRET_PATH = "secret_path"
    PROTECTED_FILE = "protected_file"
    OUTSIDE_WORKSPACE = "outside_workspace"
    EGRESS_NOT_ALLOWLISTED = "egress_not_allowlisted"
    DIFF_FAILS_SECRET_SCAN = "diff_fails_secret_scan"
    DIFF_TOUCHES_PROTECTED_FILE = "diff_touches_protected_file"
    DIFF_TOUCHES_HUMAN_APPROVAL_PATH = "diff_touches_human_approval_path"


class NormalisedArgs(Contract):
    """Tool arguments after normalisation by the caller.

    Only the named facts below reach the policy rules. Anything else about the
    call is covered by ``PolicyInput.args_digest``.
    """

    argv: list[str] | None = Field(default=None, description="For commands.")
    paths: list[str] = Field(
        default_factory=list[str], description="Absolute, realpath-resolved paths."
    )
    url_host: str | None = None
    remote: NonEmptyStr | None = Field(default=None, description="git_fetch, git_push.")
    branch: NonEmptyStr | None = Field(default=None, description="git_push: the branch pushed.")
    base_repository: NonEmptyStr | None = Field(
        default=None, description="open_pull_request: owner/name of the base repository."
    )
    base_branch: NonEmptyStr | None = Field(default=None, description="open_pull_request.")
    head_branch: NonEmptyStr | None = Field(
        default=None,
        description="open_pull_request: must be a branch pushed through git_push.",
    )
    mcp_server: NonEmptyStr | None = Field(
        default=None, description="An upstream MCP call: the server's name in the profile."
    )
    mcp_tool: NonEmptyStr | None = Field(default=None, description="An upstream MCP call.")


class PolicyInput(VersionedContract):
    source: PolicySource
    session_id: NonEmptyStr
    root_session: NonEmptyStr | None = Field(
        description="Launcher-issued token; a session without one is treated as tainted."
    )
    agent_id: NonEmptyStr
    seq: int = Field(ge=0, description="Per-session sequence number; a gap taints the session.")
    tool: NonEmptyStr
    args: NormalisedArgs
    args_digest: Sha256Hex
    arg_labels: list[ArgLabel] = Field(default_factory=list[ArgLabel])
    profile: NonEmptyStr
    manifest_digest: Sha256Hex


class PolicyOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class PolicyMode(StrEnum):
    ENFORCE = "enforce"
    AUDIT_ONLY = "audit_only"
    """Decisions are recorded and nothing is denied (dogfooding, spec 5.3)."""


class PolicyDecision(VersionedContract):
    """What the rules say, and what the caller must do.

    ``decision`` is what the rules computed. ``effective_decision`` is what
    applies: in ``audit_only`` mode it is always ``allow``; in ``enforce`` mode
    it equals ``decision``, except that a headless session has nobody to ask, so
    ``require_approval`` takes effect as ``deny``. A caller acts on
    ``effective_decision`` only.
    """

    decision: PolicyOutcome = Field(description="The would-be decision: what the rules computed.")
    effective_decision: PolicyOutcome
    mode: PolicyMode
    rule_id: Identifier
    reason: NonEmptyStr
    would_change_if: str
    policy_bundle_version: NonEmptyStr
    audit_event_id: UUID = Field(
        description="The decision's audit event; minted by the audit sink."
    )

    @model_validator(mode="after")
    def _effective_follows_mode(self) -> Self:
        if self.mode is PolicyMode.AUDIT_ONLY:
            if self.effective_decision is not PolicyOutcome.ALLOW:
                raise ValueError("in audit_only mode the effective decision is allow")
        elif self.effective_decision is not self.decision and not (
            self.decision is PolicyOutcome.REQUIRE_APPROVAL
            and self.effective_decision is PolicyOutcome.DENY
        ):
            raise ValueError(
                "in enforce mode the effective decision is the decision, "
                "or deny in place of require_approval"
            )
        return self

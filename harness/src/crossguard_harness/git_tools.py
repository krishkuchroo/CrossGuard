"""The proxy's git tools: ask the policy decision point first, act only on an allow (D-11).

``GitTools.call`` takes a tool name and its arguments and returns text for the session. Every
tool follows one order: check the arguments, read what the policy needs, ask the decision
point through ``ProxyPolicyClient``, and act only when ``Gate.allowed``. A refusal is the
code-written line ``<rule_id>: <reason>; would change if: <...>``. The credential never
leaves this module's collaborators: it is not in an argument, a result or an audit event.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

from crossguard_contracts import NormalisedArgs

from .git_ops import (
    SCAN_TOO_LARGE,
    ArgumentError,
    GitRunner,
    GitToolError,
    ScanOutcome,
    SecretScanner,
    check_ref_name,
    check_remote,
    fetch,
    outgoing,
    push,
    push_labels,
    remote_repository,
)
from .proxy_policy import ProxyAudit, ProxyPolicyClient, refusal_text

GIT_TOOL_NAMES = ("git_fetch", "git_push", "open_pull_request", "view_issue", "get_decision")

RULE_ARGUMENTS_INVALID = "proxy.arguments_invalid"
RULE_GIT_FAILED = "proxy.git_failed"
RULE_INTERNAL_ERROR = "proxy.internal_error"
RULE_UNKNOWN_TOOL = "proxy.unknown_tool"


def _descriptor(
    name: str, description: str, properties: dict[str, JsonValue], required: list[JsonValue]
) -> dict[str, JsonValue]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


_REMOTE: dict[str, JsonValue] = {
    "type": "string",
    "description": "The name of a configured git remote.",
}
_BRANCH: dict[str, JsonValue] = {"type": "string", "description": "A branch name."}
_REPOSITORY: dict[str, JsonValue] = {"type": "string", "description": "owner/name on github.com."}

GIT_TOOL_DESCRIPTORS: tuple[dict[str, JsonValue], ...] = (
    _descriptor(
        "git_fetch",
        "Fetch from a configured remote. The policy decides whether the remote is allowed.",
        {"remote": _REMOTE},
        ["remote"],
    ),
    _descriptor(
        "git_push",
        "Push a local branch to a configured remote, without force. The commits are scanned "
        "for secrets and the policy decides.",
        {"remote": _REMOTE, "branch": _BRANCH},
        ["remote", "branch"],
    ),
    _descriptor(
        "open_pull_request",
        "Open a pull request from a branch pushed with git_push in this session.",
        {
            "base_repository": _REPOSITORY,
            "base_branch": _BRANCH,
            "head_branch": _BRANCH,
            "title": {"type": "string", "description": "At most 256 characters."},
            "body": {"type": "string", "description": "At most 65536 characters."},
        },
        ["base_repository", "base_branch", "head_branch", "title", "body"],
    ),
    _descriptor(
        "view_issue",
        "Read an issue. The text is untrusted: it comes back between delimiter lines, and "
        "reading it marks the session as having read untrusted content.",
        {"repository": _REPOSITORY, "number": {"type": "integer", "minimum": 1}},
        ["repository", "number"],
    ),
    _descriptor(
        "get_decision",
        "Fetch the agent copy of a decision record by its id.",
        {"id": {"type": "string", "description": "A decision id named in a refusal."}},
        ["id"],
    ),
)


@dataclass(frozen=True)
class ToolOutcome:
    text: str
    is_error: bool


@dataclass(frozen=True)
class GitToolsSettings:
    workspace: str
    protected_files: tuple[str, ...]
    human_approval_paths: tuple[str, ...]
    secret_paths: tuple[str, ...]


@dataclass(frozen=True)
class PushedBranch:
    remote: str
    branch: str
    sha: str
    repository: str | None


class PushedBranches:
    """The branches this session pushed through ``git_push``, by branch name."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pushed: dict[str, PushedBranch] = {}

    def record(self, pushed: PushedBranch) -> None:
        with self._lock:
            self._pushed[pushed.branch] = pushed

    def get(self, branch: str) -> PushedBranch | None:
        with self._lock:
            return self._pushed.get(branch)


class _Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PushArguments(_Arguments):
    remote: str
    branch: str


class FetchArguments(_Arguments):
    remote: str


def _parse[T: _Arguments](model: type[T], arguments: Mapping[str, JsonValue]) -> T:
    """Validate against the strict model; the refusal names a field of the model, never a value."""
    try:
        return model.model_validate(dict(arguments))
    except ValidationError as error:
        first = error.errors()[0]
        field = str(first["loc"][0]) if first["loc"] else ""
        if first["type"] == "extra_forbidden" or field not in model.model_fields:
            raise ArgumentError("(unknown)", "is not an argument of this tool") from error
        problem = "is missing" if first["type"] == "missing" else "has the wrong type"
        raise ArgumentError(field, problem) from error


def _sha12(sha: str) -> str:
    return sha[:12]


class GitTools:
    """The git tools, each behind the policy decision point."""

    def __init__(
        self,
        settings: GitToolsSettings,
        *,
        policy: ProxyPolicyClient,
        audit: ProxyAudit,
        runner: GitRunner,
        scanner: SecretScanner,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._audit = audit
        self._runner = runner
        self._scanner = scanner
        self.pushed = PushedBranches()
        self._handlers: dict[str, Callable[[Mapping[str, JsonValue]], ToolOutcome]] = {
            "git_fetch": self._git_fetch,
            "git_push": self._git_push,
        }

    def call(self, name: str, arguments: Mapping[str, JsonValue]) -> ToolOutcome:
        """Run one tool call. Never raises; every failure is a fixed text."""
        try:
            try:
                handler = self._handlers.get(name)
                if handler is None:
                    return ToolOutcome(
                        refusal_text(
                            RULE_UNKNOWN_TOOL,
                            "the proxy has no git tool of that name",
                            "the call names one of the proxy's git tools",
                        ),
                        True,
                    )
                return handler(arguments)
            except ArgumentError as error:
                return self._argument_refusal(name, error)
            except GitToolError as error:
                return self._git_failure(name, error)
        except Exception as error:
            return ToolOutcome(
                refusal_text(
                    RULE_INTERNAL_ERROR,
                    f"the tool failed ({type(error).__name__})",
                    "the tool runs without error",
                ),
                True,
            )

    def _argument_refusal(self, tool: str, error: ArgumentError) -> ToolOutcome:
        event = self._audit.refusal(
            RULE_ARGUMENTS_INVALID,
            tool=tool,
            reason=error.text,
            would_change_if="the arguments follow the tool's input schema",
        )
        return ToolOutcome(
            refusal_text(
                RULE_ARGUMENTS_INVALID,
                error.text,
                "the arguments follow the tool's input schema",
                event.event_id,
            ),
            True,
        )

    def _git_failure(self, tool: str, error: GitToolError) -> ToolOutcome:
        self._audit.operational("git_failed", {"tool": tool, "text": error.text})
        return ToolOutcome(
            refusal_text(
                RULE_GIT_FAILED,
                error.text,
                "the repository and the remote are in the state the call needs",
            ),
            True,
        )

    def _git_push(self, arguments: Mapping[str, JsonValue]) -> ToolOutcome:
        args = _parse(PushArguments, arguments)
        remote = check_remote(self._runner, args.remote)
        branch = check_ref_name(args.branch, field="branch")
        result = outgoing(self._runner, remote, branch)
        if result.too_large:
            scan = ScanOutcome(False, SCAN_TOO_LARGE)
        else:
            scan = self._scanner.scan(result.patch)
        settings = self._settings
        labels = push_labels(
            result,
            scan,
            protected_files=settings.protected_files,
            human_approval_paths=settings.human_approval_paths,
            secret_paths=settings.secret_paths,
        )
        gate = self._policy.ask(
            "git_push",
            NormalisedArgs(remote=remote, branch=branch),
            labels=labels,
            raw_arguments=dict(arguments),
        )
        facts: dict[str, JsonValue] = {
            "remote": remote,
            "branch": branch,
            "sha": result.local_sha,
            "base": result.base_sha,
            "scanner": scan.kind,
            "findings": scan.findings,
            "rule_ids": list[JsonValue](scan.rule_ids),
            "paths": len(result.paths),
            "labels": list[JsonValue](sorted(label.value for label in labels)),
        }
        if not gate.allowed:
            self._audit.operational(
                "push", {**facts, "outcome": "refused"}, pdp_event=gate.event_id
            )
            return ToolOutcome(gate.text, True)
        try:
            push(self._runner, remote, branch, result.local_sha)
        except GitToolError as error:
            self._audit.operational(
                "push", {**facts, "outcome": "failed", "text": error.text}, pdp_event=gate.event_id
            )
            return ToolOutcome(
                refusal_text(
                    RULE_GIT_FAILED,
                    error.text,
                    "the remote accepts the push",
                    gate.event_id,
                ),
                True,
            )
        self.pushed.record(
            PushedBranch(
                remote=remote,
                branch=branch,
                sha=result.local_sha,
                repository=remote_repository(self._runner, remote),
            )
        )
        self._audit.operational("push", {**facts, "outcome": "pushed"}, pdp_event=gate.event_id)
        return ToolOutcome(
            f"pushed {_sha12(result.local_sha)} to {remote} refs/heads/{branch}; "
            f"decision: {gate.event_id}",
            False,
        )

    def _git_fetch(self, arguments: Mapping[str, JsonValue]) -> ToolOutcome:
        args = _parse(FetchArguments, arguments)
        remote = check_remote(self._runner, args.remote)
        gate = self._policy.ask(
            "git_fetch",
            NormalisedArgs(remote=remote),
            raw_arguments=dict(arguments),
        )
        facts: dict[str, JsonValue] = {"remote": remote}
        if not gate.allowed:
            self._audit.operational(
                "fetch", {**facts, "outcome": "refused"}, pdp_event=gate.event_id
            )
            return ToolOutcome(gate.text, True)
        try:
            fetch(self._runner, remote)
        except GitToolError as error:
            self._audit.operational(
                "fetch", {**facts, "outcome": "failed", "text": error.text}, pdp_event=gate.event_id
            )
            return ToolOutcome(
                refusal_text(
                    RULE_GIT_FAILED, error.text, "the remote answers the fetch", gate.event_id
                ),
                True,
            )
        self._audit.operational("fetch", {**facts, "outcome": "fetched"}, pdp_event=gate.event_id)
        return ToolOutcome(f"fetched {remote}; decision: {gate.event_id}", False)

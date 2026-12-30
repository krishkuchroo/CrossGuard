"""The policy engine seam: the policy document, the engine protocol and the `opa eval` engine.

The engine never answers allow when it could not evaluate the pack: every failure kind
(binary missing, non-zero exit, timeout, undefined or malformed result) is a deny under
``pdp.engine_unavailable``. OPA's own error text is never copied into the reason.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterable, Mapping
from typing import Annotated, Protocol, Self

from pydantic import Field, StringConstraints

from crossguard_contracts import AgentProfile, Identifier, PolicyInput, PolicyOutcome

from .base import HarnessModel
from .paths import find_executable
from .questions import NOT_SETTLED

POLICY_QUERY = "data.crossguard.decision"
ENGINE_UNAVAILABLE_RULE = "pdp.engine_unavailable"
OPA_TIMEOUT_SECONDS = 3.0

_NonEmpty = Annotated[str, StringConstraints(min_length=1)]


class EngineVerdict(HarnessModel):
    """What the rule pack answered: the outcome and the facts that decided it."""

    decision: PolicyOutcome
    rule_id: Identifier
    reason: _NonEmpty
    would_change_if: _NonEmpty


def engine_unavailable(detail: str) -> EngineVerdict:
    """The deny returned whenever the pack could not be evaluated."""
    return EngineVerdict(
        decision=PolicyOutcome.DENY,
        rule_id=ENGINE_UNAVAILABLE_RULE,
        reason=f"the policy engine did not decide: {detail}",
        would_change_if="the policy engine evaluates the pack and returns a decision",
    )


class PolicyEngine(Protocol):
    def evaluate(self, document: Mapping[str, object]) -> EngineVerdict: ...


class ProfileFacts(HarnessModel):
    """The parts of an agent profile the rules read."""

    push_remotes: tuple[str, ...] = ()
    protected_branches: tuple[str, ...] = ()
    pr_base_repositories: tuple[str, ...] = ()
    egress_allowlist: tuple[str, ...] = ()
    mcp_servers: dict[str, tuple[str, ...]] = Field(default_factory=dict[str, tuple[str, ...]])
    mcp_asks_first: dict[str, tuple[str, ...]] = Field(default_factory=dict[str, tuple[str, ...]])

    @classmethod
    def from_agent_profile(cls, profile: AgentProfile) -> Self:
        return cls(
            push_remotes=tuple(sorted(profile.push_remotes)),
            protected_branches=tuple(sorted(profile.protected_branches)),
            pr_base_repositories=tuple(sorted(profile.pr_base_repositories)),
            egress_allowlist=tuple(sorted(profile.egress_allowlist)),
            mcp_servers={
                server.name: tuple(sorted(server.tools)) for server in profile.mcp_servers
            },
            mcp_asks_first={
                server.name: tuple(sorted(server.asks_first)) for server in profile.mcp_servers
            },
        )


class CallFacts(HarnessModel):
    """What the decision point knows of this call beyond the ``PolicyInput``."""

    harmless: bool = False
    settled: str = NOT_SETTLED


def build_policy_document(
    request: PolicyInput,
    *,
    session_labels: Iterable[str],
    profile: ProfileFacts,
    headless: bool,
    outside_before: Iterable[str] = (),
    call: CallFacts | None = None,
) -> dict[str, object]:
    """The document handed to the rules (D-13).

    ``outside_before`` is what the session had read from outside before this call, unlike the
    labels, which hold those of the call itself.
    """
    labels = sorted(set(session_labels))
    return {
        "request": request.model_dump(mode="json", exclude={"note"}),
        "session": {
            "labels": labels,
            "tainted": bool(labels),
            "outside_before": sorted(set(outside_before)),
        },
        "call": (call or CallFacts()).model_dump(mode="json"),
        "profile": profile.model_dump(mode="json"),
        "headless": headless,
    }


def _verdict_from_stdout(stdout: bytes) -> EngineVerdict | None:
    """The verdict in OPA's JSON, or None when the output is not a decision."""
    try:
        parsed: object = json.loads(stdout)
        if not isinstance(parsed, dict) or "result" not in parsed:
            return None
        result: object = parsed["result"]  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(result, list) or not result:
            return None
        first: object = result[0]  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(first, dict):
            return None
        expressions: object = first["expressions"]  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(expressions, list) or not expressions:
            return None
        expression: object = expressions[0]  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(expression, dict):
            return None
        return EngineVerdict.model_validate(expression["value"])  # pyright: ignore[reportUnknownVariableType]
    except (ValueError, KeyError, TypeError, IndexError):
        return None


def _has_result_key(stdout: bytes) -> bool:
    try:
        parsed: object = json.loads(stdout)
    except ValueError:
        return False
    return isinstance(parsed, dict) and "result" in parsed


class OpaEngine:
    """Runs ``opa eval`` once per call against a policy bundle directory."""

    def __init__(
        self, opa_path: str, bundle_dir: str, *, timeout: float = OPA_TIMEOUT_SECONDS
    ) -> None:
        self._opa_path = opa_path
        self._bundle_dir = bundle_dir
        self._timeout = timeout

    def evaluate(self, document: Mapping[str, object]) -> EngineVerdict:
        argv = [
            self._opa_path,
            "eval",
            "--format",
            "json",
            "--stdin-input",
            "--bundle",
            self._bundle_dir,
            POLICY_QUERY,
        ]
        try:
            payload = json.dumps(document).encode("utf-8")
            completed = subprocess.run(
                argv,
                input=payload,
                capture_output=True,
                timeout=self._timeout,
                env={},
                cwd=os.path.dirname(self._bundle_dir),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return engine_unavailable(f"opa did not answer within {self._timeout} s")
        except (OSError, ValueError):
            return engine_unavailable("opa could not be started")
        if completed.returncode != 0:
            return engine_unavailable(f"opa exited with status {completed.returncode}")
        if not _has_result_key(completed.stdout):
            return engine_unavailable(f"opa returned no result for {POLICY_QUERY}")
        verdict = _verdict_from_stdout(completed.stdout)
        if verdict is None:
            return engine_unavailable("opa returned a result that is not a decision")
        return verdict


def locate_opa(environ: Mapping[str, str], workspace: str) -> str | None:
    """The opa binary on a trusted PATH entry, never one the workspace could provide."""
    return find_executable("opa", path_env=environ.get("PATH", ""), workspace=workspace)

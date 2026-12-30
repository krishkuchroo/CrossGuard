"""How the proxy asks the policy decision point, and how it records what it did (D-09, D-11, D-17).

``ProxyPolicyClient`` sends ``source: proxy`` requests under its own session id and its own
sequence counter, so its calls are not gaps in the hook's sequence. A tool acts only when the
answer's ``effective_decision`` is allow; every other answer, and every failure to get one,
becomes a refusal text written by code. The proxy cannot ask the person, so a decision that
needs approval is a refusal here, unless the hook has asked about this very call.

``ProxyAudit`` writes the proxy's own hash chain, ``proxy-audit.jsonl``. The chain is
separate from the policy decision point's chain so two processes never append to one file; an
event links to the decision it follows through ``links``.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from pydantic import JsonValue, TypeAdapter, ValidationError

from crossguard_contracts import (
    ArgLabel,
    AuditEvent,
    AuditEventDraft,
    ChainLink,
    Check,
    DecisionRecord,
    Identifier,
    NormalisedArgs,
    PolicyDecision,
    PolicyOutcome,
    PolicySource,
    Subject,
    SubjectKind,
    Surface,
    new_event_id,
)

from .audit_sink import AuditSink, SessionAuditSink
from .hook import reason_line
from .hook_input import args_digest
from .install import workspace_id
from .pdp_client import CallNote, NotedInput, PdpClient, PdpUnreachable
from .proxy_calls import BY_DECISION_POINT, NOT_SENT, REFUSED, UNKNOWN, CallFact

PROXY_AGENT_ID = "crossguard-proxy"
PROXY_AUDIT_LOG_NAME = "proxy-audit.jsonl"
PROXY_COMPONENT = "harness.proxy"
RULE_PDP_UNAVAILABLE = "proxy.pdp_unavailable"
REDACTED = "[redacted]"

_IDENTIFIER = TypeAdapter(Identifier)


def refusal_text(
    rule_id: str, reason: str, would_change_if: str, event_id: UUID | str | None = None
) -> str:
    """``<rule_id>: <reason>; would change if: <...>``, then ``decision: <id>`` when one is known.

    The id lets the session ask ``get_decision`` for the agent copy of the record.
    """
    line = reason_line(rule_id, reason, would_change_if)
    return line if event_id is None else f"{line}\ndecision: {event_id}"


@dataclass(frozen=True)
class Gate:
    """The answer a tool acts on: ``allowed``, else ``text`` is the refusal."""

    allowed: bool
    text: str
    decision: PolicyDecision | None

    @property
    def fact(self) -> CallFact:
        """What is known once the decision point was asked; an allowed call has no end yet."""
        if self.decision is None:
            return CallFact(NOT_SENT, rule_id=RULE_PDP_UNAVAILABLE)
        return CallFact(
            stage=UNKNOWN if self.allowed else REFUSED,
            by=None if self.allowed else BY_DECISION_POINT,
            rule_id=self.decision.rule_id,
            decision=self.decision.effective_decision.value,
            event_id=str(self.decision.audit_event_id),
        )

    @property
    def event_id(self) -> UUID | None:
        return None if self.decision is None else self.decision.audit_event_id


class ProxyPolicyClient:
    """Asks the policy decision point on behalf of the proxy's tools."""

    def __init__(
        self,
        client: PdpClient,
        *,
        root_session: str,
        profile: str,
        manifest_digest: str,
        agent_id: str = PROXY_AGENT_ID,
    ) -> None:
        self._client = client
        self._root_session = root_session
        self._profile = profile
        self._manifest_digest = manifest_digest
        self._agent_id = agent_id
        self._lock = threading.Lock()
        self._next_seq = 0
        self.session_id = f"proxy:{root_session}"

    def ask(
        self,
        tool: str,
        args: NormalisedArgs,
        *,
        labels: Iterable[ArgLabel] = (),
        raw_arguments: dict[str, JsonValue],
        call_id: str | None = None,
    ) -> Gate:
        """Ask once. Only an effective allow is ``allowed``; nothing here raises.

        With ``call_id`` the decision point finds what the hook decided about the same call, and
        whether a person said yes to it.
        """
        try:
            with self._lock:
                seq = self._next_seq
                self._next_seq += 1
                request = NotedInput(
                    source=PolicySource.PROXY,
                    session_id=self.session_id,
                    root_session=self._root_session,
                    agent_id=self._agent_id,
                    seq=seq,
                    tool=tool,
                    args=args,
                    args_digest=args_digest(raw_arguments),
                    arg_labels=sorted(set(labels)),
                    profile=self._profile,
                    manifest_digest=self._manifest_digest,
                    note=CallNote(tool_use_id=call_id),
                )
                decision = self._client.decide(request)
        except Exception as error:
            kind = error.kind if isinstance(error, PdpUnreachable) else type(error).__name__
            return Gate(
                allowed=False,
                text=refusal_text(
                    RULE_PDP_UNAVAILABLE,
                    f"the policy decision point did not answer ({kind})",
                    "the policy decision point answers",
                ),
                decision=None,
            )
        if decision.effective_decision is PolicyOutcome.ALLOW:
            return Gate(allowed=True, text="", decision=decision)
        return Gate(
            allowed=False,
            text=refusal_text(
                decision.rule_id,
                decision.reason,
                decision.would_change_if,
                decision.audit_event_id,
            ),
            decision=decision,
        )


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _redact(value: JsonValue, secrets: Sequence[str]) -> JsonValue:
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, REDACTED)
        return value
    if isinstance(value, list):
        return [_redact(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item, secrets) for key, item in value.items()}
    return value


class ProxyAudit:
    """The proxy's audit chain: ``harness-proxy:<root_session>``, one writer, one lock."""

    def __init__(
        self,
        sink: AuditSink,
        *,
        root_session: str,
        workspace_root: str,
        clock: Callable[[], datetime] = _utc_now,
        secrets: Callable[[], Iterable[str]] = lambda: (),
    ) -> None:
        self._sink = sink
        self._root_session = root_session
        self._repo = f"workspace:{workspace_id(workspace_root)}"
        self._clock = clock
        self._secrets = secrets
        self._lock = threading.Lock()
        self._operations = 0
        self._refusals = 0
        self.chain_id = f"harness-proxy:{root_session}"

    def _emit(self, draft: AuditEventDraft) -> AuditEvent:
        secrets = [secret for secret in self._secrets() if secret]
        if secrets:
            draft = draft.model_copy(update={"body": _redact(draft.body, secrets)})
        return self._sink.emit(draft)

    def operational(
        self, kind: str, body: dict[str, JsonValue], *, pdp_event: UUID | None = None
    ) -> AuditEvent:
        """Something the proxy did; linked to the policy decision that allowed it when known."""
        with self._lock:
            self._operations += 1
            links = (
                []
                if pdp_event is None
                else [ChainLink(chain_id=f"harness:{self._root_session}", event_id=pdp_event)]
            )
            return self._emit(
                AuditEventDraft(
                    ts=self._clock(),
                    surface=Surface.OPERATIONAL,
                    trace_id=self.chain_id,
                    span_id=f"proxy-op:{self._operations}",
                    run_id=self.chain_id,
                    repo=self._repo,
                    component=PROXY_COMPONENT,
                    body={"kind": kind, **body},
                    chain_id=self.chain_id,
                    links=links,
                )
            )

    def refusal(
        self,
        rule_id: str,
        *,
        tool: str,
        reason: str,
        would_change_if: str,
        checks: Sequence[Check] = (),
    ) -> AuditEvent:
        """A deny the proxy decided itself, written like a policy decision."""
        with self._lock:
            self._refusals += 1
            plain = f"proxy:{self._root_session}:{self._refusals}"
            try:
                subject_id = _IDENTIFIER.validate_python(plain)
            except ValidationError:
                subject_id = f"proxy:refusal:{self._refusals}"
            record = DecisionRecord(
                decision=PolicyOutcome.DENY,
                rule_id=rule_id,
                subject=Subject(kind=SubjectKind.TOOL_CALL, id=subject_id),
                checks=list(checks),
                would_change_if=would_change_if,
                audit_event_id=new_event_id(),
            )
            record_json: JsonValue = record.model_dump(
                mode="json", exclude={"audit_event_id"}, exclude_none=True
            )
            return self._emit(
                AuditEventDraft(
                    ts=self._clock(),
                    surface=Surface.DECISION,
                    trace_id=self.chain_id,
                    span_id=subject_id,
                    run_id=self.chain_id,
                    repo=self._repo,
                    component=PROXY_COMPONENT,
                    body={
                        "decision_record": record_json,
                        "tool": tool,
                        "reason": reason,
                        "effective_decision": PolicyOutcome.DENY.value,
                    },
                    chain_id=self.chain_id,
                )
            )


def open_proxy_audit(
    session_dir: str,
    *,
    root_session: str,
    workspace_root: str,
    clock: Callable[[], datetime] = _utc_now,
    secrets: Callable[[], Iterable[str]] = lambda: (),
) -> ProxyAudit:
    """Open (or continue) ``<session_dir>/proxy-audit.jsonl`` as the proxy's chain."""
    sink = SessionAuditSink.open(os.path.join(session_dir, PROXY_AUDIT_LOG_NAME))
    return ProxyAudit(
        sink,
        root_session=root_session,
        workspace_root=workspace_root,
        clock=clock,
        secrets=secrets,
    )

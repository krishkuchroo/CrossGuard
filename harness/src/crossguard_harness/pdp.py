"""The policy decision point: one unix socket, two operations, taint before every decision.

``python -I -m crossguard_harness.pdp --session-dir <abs>`` serves ``<session dir>/pdp.sock``.
A connection carries one JSON line ``{"op": "decide", "input": <PolicyInput>}`` and gets one
JSON line back: a ``PolicyDecision`` or ``{"error": <code>}``. ``{"op": "ran", "tool_use_id": ...}``
says that a call ran, which after a question means that the person said yes; it changes
nothing for a call that nobody was asked about. The model never decides
anything here: labels are added, the policy engine answers, and the mode and headless flag
shape the effective outcome. Every decision is written to the session audit log first, and
the decision names that event.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import socketserver
import stat
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime
from types import FrameType
from typing import cast
from uuid import UUID

from pydantic import JsonValue, TypeAdapter, ValidationError

from crossguard_contracts import (
    ArgLabel,
    AuditEventDraft,
    Check,
    DecisionRecord,
    Identifier,
    PolicyDecision,
    PolicyInput,
    PolicyMode,
    PolicyOutcome,
    PolicySource,
    Subject,
    SubjectKind,
    Surface,
    new_event_id,
)

from .audit_sink import AUDIT_LOG_NAME, AuditSink, SessionAuditSink
from .base import HarnessError
from .hook_after import OP_RAN
from .hook_seq import SEQ_DIR_NAME, counter_name
from .install import SOCKET_NAME, workspace_id
from .labels import TAINT_LABELS, derive_labels
from .outside import (
    OUTSIDE_RESUMED,
    OWN_TOOL_PREFIX,
    outside_labels,
    outside_of_earlier,
    outside_read,
)
from .pdp_client import MAX_LINE_BYTES, OP_DECIDE, CallNote, NotedInput, note_of, read_line
from .pdp_config import PdpConfig, read_pdp_config
from .policy_bundle import (
    SNAPSHOT_DIR_NAME,
    bundle_version,
    check_policy_dir,
    default_policy_dir,
    snapshot_bundle,
)
from .policy_engine import (
    ENGINE_UNAVAILABLE_RULE,
    CallFacts,
    EngineVerdict,
    OpaEngine,
    PolicyEngine,
    build_policy_document,
    engine_unavailable,
)
from .proxy_calls import valid_call_id
from .questions import NOT_SETTLED, SETTLED_BEFORE, SETTLED_BY_PERSON, Questions
from .taint_store import (
    FOREIGN_ROOT_SESSION,
    NO_ROOT_SESSION,
    SEQ_GAP,
    TaintStore,
    recorded_labels,
)

ACCEPTED_OPERATIONS: frozenset[str] = frozenset({OP_DECIDE, OP_RAN})
CONNECTION_TIMEOUT_SECONDS = 5.0
COMPONENT = "harness.pdp"
SESSION_MISMATCH_RULE = "pdp.session_mismatch"
ANSWER_KIND = "question_answered"

ERROR_LINE_TOO_LONG = "line_too_long"
ERROR_INVALID_JSON = "invalid_json"
ERROR_UNKNOWN_OP = "unknown_op"
ERROR_INVALID_INPUT = "invalid_input"
ERROR_INTERNAL = "internal_error"

_IDENTIFIER = TypeAdapter(Identifier)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def subject_id(session_id: str, seq: int) -> str:
    """``tc:<session_id>:<seq>``; a session id that is not an identifier is replaced by its hash."""
    plain = f"tc:{session_id}:{seq}"
    try:
        return _IDENTIFIER.validate_python(plain)
    except ValidationError:
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:16]
        return f"tc:sha256-{digest}:{seq}"


def effective_outcome(
    decision: PolicyOutcome, *, mode: PolicyMode, headless: bool
) -> PolicyOutcome:
    """What applies: audit_only allows, a headless session cannot ask, otherwise the decision."""
    if mode is PolicyMode.AUDIT_ONLY:
        return PolicyOutcome.ALLOW
    if headless and decision is PolicyOutcome.REQUIRE_APPROVAL:
        return PolicyOutcome.DENY
    return decision


def _session_mismatch(request: PolicyInput, config: PdpConfig) -> EngineVerdict | None:
    """A deny when the request names another profile or manifest than the session's."""
    differing: list[str] = []
    if request.profile != config.profile:
        differing.append("profile")
    if request.manifest_digest != config.manifest_digest:
        differing.append("manifest_digest")
    if not differing:
        return None
    return EngineVerdict(
        decision=PolicyOutcome.DENY,
        rule_id=SESSION_MISMATCH_RULE,
        reason="the request's " + " and ".join(differing) + " differ from this session's",
        would_change_if=(
            "the hook belongs to the session this policy decision point was started for"
        ),
    )


def _error_line(code: str) -> bytes:
    return json.dumps({"error": code}).encode("utf-8") + b"\n"


class PolicyDecisionPoint:
    """Holds the session's taint, asks the engine, audits the answer."""

    def __init__(
        self,
        config: PdpConfig,
        *,
        engine: PolicyEngine,
        taint: TaintStore,
        sink: AuditSink,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._config = config
        self._engine = engine
        self._taint = taint
        self._sink = sink
        self._clock = clock
        self._last_seq: dict[str, int] = {}
        self._questions = Questions()
        self._conversations: set[str] = set()

    def _read_earlier(self, session_id: str) -> frozenset[str]:
        """What the conversation had read from outside before this session, on its first call here.

        The agent can go on with an old conversation, also in the middle of a session. What that
        one had read is in its text. Earlier sessions of this harness home that had calls of it left
        a record. Without one, only the first conversation of a resumed session is taken for old.
        """
        if session_id in self._conversations:
            return frozenset()
        own = os.path.basename(self._config.session_dir)
        sessions = os.path.dirname(self._config.session_dir)
        name = counter_name(session_id)
        earlier = [
            recorded_labels(os.path.join(sessions, entry))
            for entry in os.listdir(sessions)
            if entry != own and os.path.lexists(os.path.join(sessions, entry, SEQ_DIR_NAME, name))
        ]
        # Only now: when the look failed, the call is refused and the next one looks again.
        first = not self._conversations
        self._conversations.add(session_id)
        if not earlier:
            return frozenset({OUTSIDE_RESUMED} if self._config.resumed and first else ())
        return frozenset[str]().union(*(outside_of_earlier(labels) for labels in earlier))

    def _settled(self, request: PolicyInput, note: CallNote) -> tuple[str, UUID | None]:
        """Whether this call needs no question any more, and the question that a yes answered."""
        if request.source is PolicySource.HOOK:
            approved = self._questions.is_approved(note.fingerprint)
            return (SETTLED_BY_PERSON if approved else NOT_SETTLED), None
        found = self._questions.take(
            note.tool_use_id, tool=request.tool, args_digest=request.args_digest
        )
        if found is None:
            return NOT_SETTLED, None
        return (SETTLED_BEFORE if found.question is None else SETTLED_BY_PERSON), found.question

    def decide(self, request: PolicyInput) -> PolicyDecision:
        config = self._config
        facts = config.profile_facts
        self._taint.check_present()
        derived = derive_labels(
            request.tool,
            request.args,
            workspace_root=config.workspace_root,
            secret_paths=config.secret_paths,
            protected_files=config.protected_files,
            egress_allowlist=facts.egress_allowlist,
        )
        effective = set(request.arg_labels) | set(derived)
        note = note_of(request)
        if request.source is PolicySource.HOOK:
            self._bring_in(self._read_earlier(request.session_id))
        root_matches = request.root_session == config.root_session
        expected_seq = self._last_seq.get(request.session_id, -1) + 1
        seq_in_order = request.seq == expected_seq
        self._last_seq[request.session_id] = max(
            self._last_seq.get(request.session_id, -1), request.seq
        )
        to_record = {label.value for label in effective & TAINT_LABELS}
        if request.root_session is None:
            to_record.add(NO_ROOT_SESSION)
        elif not root_matches:
            to_record.add(FOREIGN_ROOT_SESSION)
        if not seq_in_order:
            to_record.add(SEQ_GAP)
        self._taint.add(to_record)
        session_labels = self._taint.labels()
        outside_before = outside_read(session_labels)
        settled, question = self._settled(request, note)
        ordered = sorted(effective)
        labelled = request.model_copy(update={"arg_labels": ordered})
        mismatch = _session_mismatch(request, config)
        engine_ok = mismatch is None
        if mismatch is not None:
            verdict = mismatch
        else:
            document = build_policy_document(
                labelled,
                session_labels=session_labels,
                profile=facts,
                headless=config.headless,
                outside_before=outside_before,
                call=CallFacts(harmless=note.harmless, settled=settled),
            )
            try:
                verdict = self._engine.evaluate(document)
            except Exception as error:
                verdict = engine_unavailable(f"the engine raised {type(error).__name__}")
            engine_ok = verdict.rule_id != ENGINE_UNAVAILABLE_RULE
        effective_decision = effective_outcome(
            verdict.decision, mode=config.mode, headless=config.headless
        )
        if effective_decision is not PolicyOutcome.DENY:
            self._bring_in(outside_labels(labelled))
        subject = Subject(
            kind=SubjectKind.TOOL_CALL, id=subject_id(request.session_id, request.seq)
        )
        checks = [
            Check(name="root_session_matches", passed=root_matches),
            Check(name="seq_in_order", passed=seq_in_order),
            Check(
                name="session_untainted",
                passed=not session_labels,
                detail=",".join(sorted(session_labels)),
            ),
            Check(
                name="engine_answered",
                passed=engine_ok,
                detail="" if mismatch is None else "the engine was not asked",
            ),
        ]
        decision = self._emit(
            request,
            verdict=verdict,
            effective_decision=effective_decision,
            subject=subject,
            checks=checks,
            arg_labels=ordered,
            session_labels=session_labels,
            outside_before=outside_before,
            settled=settled,
        )
        if question is not None and effective_decision is PolicyOutcome.ALLOW:
            self._record_yes(question, request.tool)
        self._remember(request, note, decision)
        return decision

    def _bring_in(self, labels: Collection[str]) -> None:
        """Outside content is about to come in: on disk before the call gets its answer."""
        if labels:
            self._taint.add(labels)
            self._questions.outside_came_in()

    def _remember(self, request: PolicyInput, note: CallNote, decision: PolicyDecision) -> None:
        """Keep what a later message about this call needs: the proxy's request, or that it ran."""
        outcome = decision.effective_decision
        if (
            request.source is not PolicySource.HOOK
            or note.tool_use_id is None
            or outcome is PolicyOutcome.DENY
        ):
            return
        asked = outcome is PolicyOutcome.REQUIRE_APPROVAL
        if request.tool.startswith(OWN_TOOL_PREFIX):
            self._questions.hand_over(
                note.tool_use_id,
                tool=request.tool.removeprefix(OWN_TOOL_PREFIX),
                args_digest=request.args_digest,
                question=decision.audit_event_id if asked else None,
            )
        elif asked:
            self._questions.ask(
                note.tool_use_id,
                event_id=decision.audit_event_id,
                tool=request.tool,
                fingerprint=note.fingerprint,
            )

    def ran(self, tool_use_id: str) -> None:
        question = self._questions.ran(tool_use_id)
        if question is not None:
            self._record_yes(question.event_id, question.tool)

    def _record_yes(self, question: UUID, tool: str) -> None:
        """The person's yes, in the same chain as the question it names."""
        chain_id = f"harness:{self._config.root_session}"
        self._sink.emit(
            AuditEventDraft(
                ts=self._clock(),
                surface=Surface.OPERATIONAL,
                trace_id=chain_id,
                span_id=f"answer:{question}",
                run_id=chain_id,
                repo=f"workspace:{workspace_id(self._config.workspace_root)}",
                component=COMPONENT,
                body={
                    "kind": ANSWER_KIND,
                    "answer": "yes",
                    "question": str(question),
                    "tool": tool,
                },
                chain_id=chain_id,
            )
        )

    def _emit(
        self,
        request: PolicyInput,
        *,
        verdict: EngineVerdict,
        effective_decision: PolicyOutcome,
        subject: Subject,
        checks: list[Check],
        arg_labels: list[ArgLabel],
        session_labels: frozenset[str],
        outside_before: Sequence[str],
        settled: str,
    ) -> PolicyDecision:
        config = self._config

        def record_with(audit_event_id: UUID) -> DecisionRecord:
            return DecisionRecord(
                decision=verdict.decision,
                rule_id=verdict.rule_id,
                subject=subject,
                checks=checks,
                would_change_if=verdict.would_change_if,
                audit_event_id=audit_event_id,
            )

        record_json: JsonValue = record_with(new_event_id()).model_dump(
            mode="json", exclude={"audit_event_id"}, exclude_none=True
        )
        chain_id = f"harness:{config.root_session}"
        draft = AuditEventDraft(
            ts=self._clock(),
            surface=Surface.DECISION,
            trace_id=chain_id,
            span_id=subject.id,
            run_id=chain_id,
            repo=f"workspace:{workspace_id(config.workspace_root)}",
            component=COMPONENT,
            body={
                "decision_record": record_json,
                "request": _request_copy(request, arg_labels),
                "session_labels": list[JsonValue](sorted(session_labels)),
                "tainted": bool(session_labels),
                "outside_before": list[JsonValue](outside_before),
                "settled": settled,
                "reason": verdict.reason,
                "effective_decision": effective_decision.value,
                "mode": config.mode.value,
                "headless": config.headless,
                "policy_bundle_version": config.policy_bundle_version,
            },
            chain_id=chain_id,
        )
        event = self._sink.emit(draft)
        record_with(event.event_id)
        return PolicyDecision(
            decision=verdict.decision,
            effective_decision=effective_decision,
            mode=config.mode,
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            would_change_if=verdict.would_change_if,
            policy_bundle_version=config.policy_bundle_version,
            audit_event_id=event.event_id,
        )

    def handle_line(self, line: bytes) -> bytes:
        """One request line in, one answer line out; never raises."""
        try:
            parsed: object = json.loads(line)
        except ValueError:
            return _error_line(ERROR_INVALID_JSON)
        if not isinstance(parsed, dict):
            return _error_line(ERROR_INVALID_JSON)
        message: dict[str, object] = {str(key): value for key, value in parsed.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
        operation = message.get("op")
        if not isinstance(operation, str) or operation not in ACCEPTED_OPERATIONS:
            return _error_line(ERROR_UNKNOWN_OP)
        if operation == OP_RAN:
            return self._handle_ran(message)
        if not {"op", "input"} <= set(message) <= {"op", "input", "note"}:
            return _error_line(ERROR_INVALID_INPUT)
        try:
            plain = PolicyInput.model_validate(message["input"])
            note = CallNote.model_validate(message.get("note", {}))
            request = NotedInput(**dict(plain), note=note)
        except ValidationError:
            return _error_line(ERROR_INVALID_INPUT)
        try:
            decision = self.decide(request)
        except Exception:
            return _error_line(ERROR_INTERNAL)
        return decision.model_dump_json().encode("utf-8") + b"\n"

    def _handle_ran(self, message: Mapping[str, object]) -> bytes:
        call_id = valid_call_id(message.get("tool_use_id"))
        if set(message) != {"op", "tool_use_id"} or call_id is None:
            return _error_line(ERROR_INVALID_INPUT)
        try:
            self.ran(call_id)
        except Exception:
            return _error_line(ERROR_INTERNAL)
        return b"{}\n"


def _request_copy(request: PolicyInput, arg_labels: list[ArgLabel]) -> dict[str, JsonValue]:
    """The request as audited: no command text, only how many tokens it had."""
    copy: dict[str, JsonValue] = request.model_dump(mode="json")
    argv = request.args.argv
    args: dict[str, JsonValue] = dict(request.args.model_dump(mode="json"))
    args["argv"] = None
    copy["args"] = args
    copy["argv_tokens"] = None if argv is None else len(argv)
    copy["caller_arg_labels"] = [label.value for label in request.arg_labels]
    copy["arg_labels"] = [label.value for label in arg_labels]
    return copy


class _PdpHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        connection: socket.socket = self.request
        connection.settimeout(CONNECTION_TIMEOUT_SECONDS)
        try:
            line = read_line(connection, limit=MAX_LINE_BYTES)
            if not line:
                return
            answer = cast(PdpServer, self.server).pdp.handle_line(line)
        except ValueError:
            answer = _error_line(ERROR_LINE_TOO_LONG)
        except OSError:
            return
        try:
            connection.sendall(answer)
        except OSError:
            return


def bind_socket(listener: socket.socket, socket_path: str) -> None:
    """Bind ``listener`` to ``socket_path`` as a private unix socket, or refuse.

    The directory must be mode 0700 and owned by this user. An existing socket file is
    replaced; anything else at the path is refused. The socket ends up mode 0600.
    """
    parent = os.path.dirname(socket_path)
    info = os.stat(parent)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise HarnessError(
            f"the session directory {parent!r} is not private (mode 0700, owned by this user)",
            remedy="create the session directory through the launcher",
        )
    try:
        existing = os.lstat(socket_path)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(existing.st_mode):
            raise HarnessError(f"{socket_path!r} exists and is not a socket")
        os.unlink(socket_path)
    previous = os.umask(0o177)
    try:
        listener.bind(socket_path)
    finally:
        os.umask(previous)
    os.chmod(socket_path, 0o600)
    if stat.S_IMODE(os.lstat(socket_path).st_mode) != 0o600:
        raise HarnessError(f"{socket_path!r} is not mode 0600")


class PdpServer(socketserver.UnixStreamServer):
    """Serves one connection at a time on a unix socket; there is no other listener."""

    def __init__(self, socket_path: str, pdp: PolicyDecisionPoint) -> None:
        self.pdp = pdp
        super().__init__(socket_path, _PdpHandler)

    def server_bind(self) -> None:
        bind_socket(self.socket, str(self.server_address))

    def handle_error(self, request: object, client_address: object) -> None:
        return None


def serve(
    pdp: PolicyDecisionPoint,
    socket_path: str,
    *,
    on_ready: Callable[[PdpServer], None] | None = None,
) -> None:
    """Bind ``socket_path`` and serve until the server is shut down or an exception leaves."""
    server = PdpServer(socket_path, pdp)
    try:
        if on_ready is not None:
            on_ready(server)
        server.serve_forever()
    finally:
        server.server_close()
        if os.path.lexists(socket_path):
            os.unlink(socket_path)


class _StopRequested(BaseException):
    """Raised by the signal handler to leave ``serve_forever``."""


def _raise_stop(signum: int, frame: FrameType | None) -> None:
    raise _StopRequested


def _refuse(message: str) -> HarnessError:
    return HarnessError(message, remedy="start the policy decision point through the launcher")


def _run(session_dir: str, policy_dir_option: str | None) -> None:
    if not os.path.isabs(session_dir):
        raise _refuse(f"--session-dir {session_dir!r} is not an absolute path")
    config = read_pdp_config(session_dir)
    policy_dir = check_policy_dir(
        policy_dir_option if policy_dir_option is not None else default_policy_dir(),
        workspace_root=config.workspace_root,
    )
    if policy_dir != os.path.realpath(config.policy_dir):
        raise _refuse(
            f"the policy directory {policy_dir!r} is not the one this session recorded, "
            f"{config.policy_dir!r}"
        )
    found = bundle_version(policy_dir)
    if found != config.policy_bundle_version:
        raise _refuse(
            f"the policy bundle is {found}, but this session recorded "
            f"{config.policy_bundle_version}"
        )
    snapshot = os.path.join(session_dir, SNAPSHOT_DIR_NAME)
    copied = snapshot_bundle(policy_dir, snapshot)
    if copied != config.policy_bundle_version:
        raise _refuse(
            f"the copied policy bundle is {copied}, but this session recorded "
            f"{config.policy_bundle_version}"
        )
    pdp = PolicyDecisionPoint(
        config,
        engine=OpaEngine(config.opa_path, snapshot),
        taint=TaintStore.open(session_dir, config.root_session, clock=_utc_now),
        sink=SessionAuditSink.open(os.path.join(session_dir, AUDIT_LOG_NAME)),
    )
    signal.signal(signal.SIGTERM, _raise_stop)
    signal.signal(signal.SIGINT, _raise_stop)
    serve(pdp, os.path.join(session_dir, SOCKET_NAME))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crossguard_harness.pdp")
    parser.add_argument("--session-dir", required=True)
    parser.add_argument("--policy-dir", default=None)
    args = parser.parse_args(argv)
    try:
        _run(str(args.session_dir), None if args.policy_dir is None else str(args.policy_dir))
    except _StopRequested:
        return 0
    except HarnessError as error:
        print(f"crossguard pdp: {error.message}", file=sys.stderr)
        if error.remedy:
            print(f"crossguard pdp: {error.remedy}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"crossguard pdp: {error.strerror or type(error).__name__}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

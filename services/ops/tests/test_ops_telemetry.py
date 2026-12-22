"""Spans and metrics in memory. Nothing here reaches a collector."""

from __future__ import annotations

import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import requests
from requests.adapters import HTTPAdapter

from crossguard_contracts import PatchProposal, Provider
from crossguard_contracts.run import AnalysisNotObtainedReason
from crossguard_ops import names
from crossguard_ops.llm import TracedProvider
from crossguard_ops.review import TracedRunner, TracedSandbox, review_ended
from crossguard_ops.telemetry import (
    ReviewIds,
    Tally,
    build_telemetry,
    endpoint_problem,
    root_span_id_of,
    trace_id_of,
)
from crossguard_ops.testing import recording_telemetry
from crossguard_pipeline import (
    LLMError,
    LLMErrorKind,
    LLMRequest,
    LLMResponse,
    PatchSandboxRequest,
    PatchSandboxResult,
    RunResult,
    ToolCall,
)
from crossguard_testkit.examples import run_record

SHA = "a" * 40
RUN_ID = f"pr:example-org/acme-ledger:12:{SHA}:1"
IDS = ReviewIds(RUN_ID, "example-org/acme-ledger", 12, SHA)
MARKER = "marker-91c0de"


def test_the_ids_of_a_run_id() -> None:
    assert ReviewIds.from_run_id(RUN_ID) == IDS
    assert ReviewIds.from_run_id("pr:example-org/acme-ledger:12:abc:1") is None
    assert trace_id_of(RUN_ID) == hashlib.sha256(RUN_ID.encode()).hexdigest()[:32]
    expected = hashlib.sha256(f"pr_review:{RUN_ID}".encode()).hexdigest()[:16]
    assert root_span_id_of(RUN_ID) == expected


def test_stage_child_and_root_are_one_trace() -> None:
    seen = recording_telemetry()
    telemetry = seen.telemetry
    with telemetry.stage(IDS, "verify", driver="temporal", queue="llm", attempt=2) as stage:
        with telemetry.child(IDS, "sandbox_run") as child:
            assert telemetry.current() is child
            header = f"00-{child.ref.trace_id}-{child.ref.span_id}-01"
            assert telemetry.traceparent() == header
        assert telemetry.place(IDS) == stage.ref
    assert telemetry.current() is None
    assert telemetry.traceparent() is None
    started = datetime.now(UTC) - timedelta(seconds=30)
    telemetry.write_root(IDS, started=started, attributes={"crossguard.status": "completed"})
    spans = {span.name: span for span in seen.spans()}
    assert set(spans) == {"invoke_agent verifier", "sandbox_run", "pr_review"}
    for span in spans.values():
        assert span.context is not None
        assert f"{span.context.trace_id:032x}" == trace_id_of(RUN_ID)
        assert {key: (span.attributes or {})[key] for key in names.ID_ATTRIBUTES} == {
            "run_id": RUN_ID,
            "repo": IDS.repo,
            "pr_number": 12,
            "commit_sha": SHA,
        }
    root, verify, sandbox = (
        spans[name] for name in ("pr_review", "invoke_agent verifier", "sandbox_run")
    )
    assert root.context is not None and verify.context is not None
    assert root.parent is None
    assert f"{root.context.span_id:016x}" == root_span_id_of(RUN_ID)
    assert verify.parent is not None and verify.parent.span_id == root.context.span_id
    assert sandbox.parent is not None and sandbox.parent.span_id == verify.context.span_id
    assert (verify.attributes or {})["crossguard.try"] == 2
    assert telemetry.problems == ()


def test_a_failure_is_its_class_name_and_the_same_exception() -> None:
    seen = recording_telemetry()
    error = ValueError(MARKER)
    with (
        pytest.raises(ValueError) as caught,
        seen.telemetry.stage(IDS, "scan", driver="temporal"),
    ):
        raise error
    assert caught.value is error
    (span,) = seen.spans()
    assert (span.attributes or {})["error.type"] == "ValueError"
    assert (span.attributes or {})["crossguard.outcome"] == "failed"
    assert MARKER not in seen.text()
    assert "ValueError" in seen.text()  # control: what is allowed is there


def test_an_unlisted_key_and_free_text_are_not_exported() -> None:
    seen = recording_telemetry()
    with seen.telemetry.stage(IDS, "gate", driver="temporal") as span:
        span.set("prompt", MARKER)
        span.set("harness.gate.conclusion", MARKER)
    seen.telemetry.add(names.REVIEWS, 1, {"run_id": MARKER, "crossguard.status": MARKER})
    with seen.telemetry.child(IDS, f"chat {MARKER} and more"):
        pass
    assert MARKER not in seen.text()
    assert "chat other" in seen.text()
    assert seen.telemetry.problems == ("UnlistedAttribute", "UnlistedAttribute")


def test_without_ids_there_is_a_metric_and_no_span() -> None:
    seen = recording_telemetry()
    with seen.telemetry.stage(None, "scan", driver="temporal", queue="scan"):
        pass
    assert seen.spans() == []
    assert [name for name, _, _ in seen.metrics()] == [names.STAGE_DURATION]


class CancelledError(Exception):
    """Has the name of the Temporal SDK's stop signal."""


def test_only_the_stop_signal_passes_the_guard() -> None:
    telemetry = recording_telemetry().telemetry

    def fail(error: Exception) -> None:
        raise error

    telemetry.guarded(lambda: fail(RuntimeError(MARKER)), None)
    assert telemetry.problems == ("RuntimeError",)
    with pytest.raises(CancelledError):
        telemetry.guarded(lambda: fail(CancelledError()), None)


# ---------------------------------------------------------------- GitHub requests


class Store:
    def begun_at(self, run_id: str) -> datetime | None:
        del run_id
        return datetime.now(UTC) - timedelta(seconds=5)

    def run_record(self, run_id: str) -> str | None:
        raise OSError(MARKER)


@pytest.mark.parametrize("begun_here", [True, False])
def test_only_a_complete_count_reaches_the_histogram(begun_here: bool) -> None:
    seen = recording_telemetry()
    telemetry = seen.telemetry
    if begun_here:
        telemetry.review_begun(RUN_ID)
    with telemetry.stage(IDS, "prepare", driver="temporal"):
        telemetry.github_request("GET", "/repos/{repo}", "2xx")
        telemetry.github_request("GET", "/repos/{repo}", "transport")
    review_ended(telemetry, Store(), RUN_ID, "completed", requests_final=True)
    root = dict(seen.spans()[-1].attributes or {})
    assert root["crossguard.github.requests"] == 2
    assert root["crossguard.github.requests_complete"] is begun_here
    assert root["harness.gate.conclusion"] == "none"  # its record could not be read
    counted = [value for name, _, value in seen.metrics() if name == names.REVIEW_GITHUB_REQUESTS]
    assert counted == ([{"count": 1, "sum": 2}] if begun_here else [])
    assert telemetry.problems == ("OSError",)
    assert MARKER not in seen.text()


def test_the_counts_are_bounded_and_a_dropped_one_is_not_complete() -> None:
    telemetry = recording_telemetry().telemetry
    telemetry.review_begun("first")
    for number in range(2048):
        telemetry.review_begun(str(number))
    assert telemetry.take_tally("first") == Tally(0, False)
    assert telemetry.take_tally("0") == Tally(0, True)
    assert telemetry.take_tally("0") == Tally(0, False)


# ---------------------------------------------------------------- the ports

REQUEST = LLMRequest(
    purpose="verdict",
    system_prompt=MARKER,
    input_text=MARKER,
    json_schema={},
    model_id="model-7b",
)


class Model:
    provider = Provider.OLLAMA

    def __init__(self, answer: LLMResponse | Exception) -> None:
        self.answer = answer

    def complete(self, request: LLMRequest) -> LLMResponse:
        assert request is REQUEST
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def test_a_model_call_exports_its_numbers_and_none_of_its_text() -> None:
    seen = recording_telemetry()
    answer = LLMResponse(MARKER, "model-7b:latest", Provider.OLLAMA, 11, 3, 0.5)
    with seen.telemetry.stage(IDS, "verify", driver="temporal") as stage:
        provider = TracedProvider(Model(answer), seen.telemetry, IDS)
        assert provider.complete(REQUEST) is answer
        assert provider.provider is Provider.OLLAMA
    chat = seen.spans()[0]
    values = dict(chat.attributes or {})
    assert chat.name == "chat model-7b"
    assert chat.parent is not None and f"{chat.parent.span_id:016x}" == stage.ref.span_id
    assert values["gen_ai.provider.name"] == "ollama"
    assert values["gen_ai.usage.input_tokens"] == 11
    assert values["harness.cost.usd"] == 0.5
    assert values["crossguard.llm.outcome"] == "completed"
    assert {name for name, _, _ in seen.metrics()} == {
        names.STAGE_DURATION,
        names.TOKEN_USAGE,
        names.OPERATION_DURATION,
        names.COST,
    }
    assert MARKER not in seen.text()
    assert "model-7b" in seen.text()
    assert seen.telemetry.problems == ()


@pytest.mark.parametrize(
    ("error", "outcome"),
    [(LLMError(LLMErrorKind.RATE_LIMIT, MARKER), "rate_limit"), (OSError(MARKER), "failed")],
)
def test_a_failed_model_call_raises_the_same_exception(error: Exception, outcome: str) -> None:
    seen = recording_telemetry()
    with pytest.raises(type(error)) as caught:
        TracedProvider(Model(error), seen.telemetry, IDS).complete(REQUEST)
    assert caught.value is error
    (chat,) = seen.spans()
    assert chat.parent is not None
    assert f"{chat.parent.span_id:016x}" == root_span_id_of(RUN_ID)
    assert (chat.attributes or {})["crossguard.llm.outcome"] == outcome
    assert (chat.attributes or {})["error.type"] == type(error).__name__
    assert MARKER not in seen.text()


def test_a_scanner_in_a_pool_thread_is_under_its_stage() -> None:
    seen = recording_telemetry()
    results = {
        "gitleaks": RunResult(1, MARKER.encode(), MARKER.encode()),
        "semgrep": RunResult(None, timed_out=True),
        MARKER: RunResult(None, not_found=True),
    }

    def inner(call: ToolCall, /) -> RunResult:
        return results[Path(call.argv[0]).name]

    with seen.telemetry.stage(IDS, "scan", driver="temporal") as stage:
        runner = TracedRunner(inner, seen.telemetry, IDS)
        with ThreadPoolExecutor(max_workers=1) as pool:
            for tool, result in results.items():
                call = ToolCall((f"/opt/{tool}", MARKER), Path(MARKER), {"X": MARKER}, 5.0)
                assert pool.submit(runner, call).result() is result
    spans = {span.name: span for span in seen.spans()}
    for name in ("scan gitleaks", "scan semgrep", "scan other"):
        span = spans[name]
        assert span.parent is not None
        assert f"{span.parent.span_id:016x}" == stage.ref.span_id
        assert [(span.attributes or {})[key] for key in names.ID_ATTRIBUTES] == [
            RUN_ID,
            IDS.repo,
            12,
            SHA,
        ]
    assert (spans["scan gitleaks"].attributes or {})["crossguard.scan.exit_code"] == 1
    assert (spans["scan semgrep"].attributes or {})["crossguard.outcome"] == "stopped"
    assert MARKER not in seen.text()


def test_a_sandbox_run_passes_its_result_and_its_exception() -> None:
    seen = recording_telemetry()
    request: Any = PatchSandboxRequest(None, None, PatchProposal.model_construct(), ())
    result = PatchSandboxResult(True, True, exit_code=0, log_ref=MARKER)
    error = RuntimeError(MARKER)

    class Sandbox:
        fail = False

        def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
            del request
            if self.fail:
                raise error
            return result

    inner = Sandbox()
    traced = TracedSandbox(inner, seen.telemetry, IDS)
    assert traced.run(request) is result
    inner.fail = True
    with pytest.raises(RuntimeError) as caught:
        traced.run(request)
    assert caught.value is error
    good, bad = (dict(span.attributes or {}) for span in seen.spans())
    assert good["harness.tests.passed"] is True and good["harness.sandbox.exit_code"] == 0
    assert (bad["crossguard.outcome"], bad["error.type"]) == ("failed", "RuntimeError")
    assert MARKER not in seen.text()


# ---------------------------------------------------------------- export


@pytest.mark.parametrize(
    "address",
    [
        "ftp://collector:4318",
        "http://user:word@collector:4318",
        "http://collector:4318?x=1",
        "http://collector:4318/#x",
        "http://:4318",
        "http://collector:99999",
        "http://col lector",
        "",
    ],
)
def test_an_unfit_collector_address_is_refused(address: str) -> None:
    assert endpoint_problem(address) is not None
    assert endpoint_problem("http://otel-collector:4318") is None  # control


def test_the_environment_adds_no_header_to_an_export(monkeypatch: pytest.MonkeyPatch) -> None:
    private = "api-" + "key"
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", f"{private}={MARKER},authorization={MARKER}")
    sent: list[tuple[str, dict[str, str]]] = []

    def capture(_self: HTTPAdapter, request: requests.PreparedRequest, **_: object) -> object:
        sent.append((str(request.url), {k.lower(): str(v) for k, v in request.headers.items()}))
        answer = requests.Response()
        answer.status_code = 200
        return answer

    monkeypatch.setattr(HTTPAdapter, "send", capture)
    telemetry = build_telemetry("test", "http://otel-collector:4318")
    with telemetry.stage(IDS, "scan", driver="temporal"):
        pass
    telemetry.shutdown()
    assert {url for url, _ in sent} == {
        "http://otel-collector:4318/v1/traces",
        "http://otel-collector:4318/v1/metrics",
    }
    for _, headers in sent:
        assert "content-type" in headers  # control
        assert private not in headers and "authorization" not in headers
        assert MARKER not in str(headers)


def test_a_collector_that_refuses_connections_costs_no_more_than_the_wait() -> None:
    telemetry = build_telemetry("test", "http://127.0.0.1:1")
    with telemetry.stage(IDS, "scan", driver="temporal"):
        pass
    begun = time.monotonic()
    telemetry.shutdown()
    assert time.monotonic() - begun < 6
    assert telemetry.problems == ()


def test_a_review_with_a_trigger_is_counted_as_escalated() -> None:
    escalated = run_record()
    quiet = escalated.model_copy(
        update={
            "triggers_fired": [],
            "analysis_obtained": False,
            "analysis_not_obtained_reason": AnalysisNotObtainedReason.NOT_CALLED_FOR,
        }
    )

    class Stored(Store):
        def __init__(self, text: str) -> None:
            self.text = text

        def run_record(self, run_id: str) -> str | None:
            del run_id
            return self.text

    for record, word in ((escalated, "yes"), (quiet, "no")):
        seen = recording_telemetry()
        store = Stored(record.model_dump_json())
        review_ended(seen.telemetry, store, RUN_ID, "completed", requests_final=True)
        (labels,) = (labels for name, labels, _ in seen.metrics() if name == names.REVIEWS)
        assert labels["escalated"] == word
        assert labels["harness.gate.conclusion"] == record.published_conclusion.value
        assert seen.telemetry.problems == ()

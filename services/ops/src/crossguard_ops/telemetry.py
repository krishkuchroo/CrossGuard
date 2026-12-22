"""The one place that makes spans and metrics.

A span is made only here, only with the four ids of a review, and carries only keys and values
that ``names`` allows. A failure is a status with the exception's class name: no exception text,
prompt, answer, path or URL is ever an attribute.

All spans of a review share one trace. Its id and the id of its root span follow from the run id,
so every process that works on the review computes the same ones and nothing about the trace
passes through Temporal. The root is written once, when the attempt ends. A review whose process
dies has no root span, and a stop signal that arrives while a span is being closed can lose that
span.

Telemetry never changes a review: each public method runs its work through one guard, which notes
the class name of a fault and goes on. The one exception it passes on is the Temporal SDK's stop
signal, which can be raised at any point of an activity's thread and must reach the activity.

No global OpenTelemetry provider is set. Export runs in background threads of the SDK with a
bounded queue. It has never reached a real collector.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from types import TracebackType
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

from opentelemetry import trace as trace_api
from opentelemetry.context import Context
from opentelemetry.sdk.metrics import AlwaysOffExemplarFilter, MeterProvider
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.id_generator import RandomIdGenerator
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import (
    NonRecordingSpan,
    Span,
    SpanContext,
    Status,
    StatusCode,
    TraceFlags,
)

from . import names

if TYPE_CHECKING:
    import requests
    from opentelemetry.metrics import Counter, Histogram
    from opentelemetry.sdk.metrics.export import MetricReader
    from opentelemetry.sdk.trace import SpanProcessor
    from opentelemetry.sdk.trace.export import SpanExporter

_LOG = logging.getLogger("crossguard_ops.telemetry")

_RUN_ID: Final = re.compile(
    r"pr:([A-Za-z0-9._-]+/[A-Za-z0-9._-]+):([0-9]{1,18}):([0-9a-f]{40}):([0-9]+)"
)
_MAX_PROBLEMS: Final = 100
_MAX_TALLIES: Final = 2048
_EXPORT_TIMEOUT_SECONDS: Final = 5.0
_SCOPE: Final = "crossguard"
_STOP_SIGNAL: Final = "CancelledError"
"""Compared by name: this package does not depend on temporalio."""


def trace_id_of(run_id: str) -> str:
    """The trace id of a review: 32 hex digits."""
    return hashlib.sha256(run_id.encode()).hexdigest()[:32]


def root_span_id_of(run_id: str) -> str:
    """The id of a review's root span: 16 hex digits."""
    return hashlib.sha256(f"{names.ROOT_SPAN}:{run_id}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class ReviewIds:
    """What every span and every audit event of a review carries."""

    run_id: str
    repo: str
    pr_number: int
    commit_sha: str

    @classmethod
    def from_run_id(cls, run_id: str) -> ReviewIds | None:
        """The ids inside ``pr:<repo>:<number>:<40 hex>:<attempt>``; ``None`` for other text."""
        found = _RUN_ID.fullmatch(run_id)
        if found is None:
            return None
        return cls(run_id, found.group(1), int(found.group(2)), found.group(3))


@dataclass(frozen=True)
class SpanRef:
    """Where a span is, in hex, as an audit event names it."""

    trace_id: str
    span_id: str
    parent_span_id: str | None


NO_SPAN: Final = SpanRef("0" * 32, "0" * 16, None)


@dataclass(frozen=True)
class Tally:
    """The GitHub requests of one review. ``complete`` is false when some may be missing."""

    requests: int
    complete: bool


class _PresetIds(RandomIdGenerator):
    """Random ids, except in the thread that starts a root span inside ``preset``."""

    def __init__(self) -> None:
        self._local = threading.local()

    @contextmanager
    def preset(self, trace_id: int, span_id: int) -> Generator[None]:
        self._local.ids = (trace_id, span_id)
        try:
            yield
        finally:
            self._local.ids = None

    def _ids(self) -> tuple[int, int] | None:
        found: tuple[int, int] | None = getattr(self._local, "ids", None)
        return found

    def generate_trace_id(self) -> int:
        ids = self._ids()
        return super().generate_trace_id() if ids is None else ids[0]

    def generate_span_id(self) -> int:
        ids = self._ids()
        return super().generate_span_id() if ids is None else ids[1]

    def is_trace_id_random(self) -> bool:
        return self._ids() is None


@dataclass
class _Open:
    """What this module remembers about an open span."""

    span: Span | None
    labels: dict[str, object]
    previous: SpanHandle | None
    begun: float
    outcome: str = "completed"
    error_type: str | None = None
    closed: bool = False


class SpanHandle:
    """An open span. Every method is safe to call when there is no span behind it."""

    def __init__(
        self,
        telemetry: Telemetry,
        ids: ReviewIds | None,
        span: Span | None,
        ref: SpanRef,
        *,
        stage: str | None = None,
        labels: Mapping[str, object] | None = None,
        previous: SpanHandle | None = None,
    ) -> None:
        self.ids = ids
        self.ref = ref
        self.stage = stage
        self.open = _Open(span, dict(labels or {}), previous, time.monotonic())
        self._telemetry = telemetry

    @property
    def recorded(self) -> bool:
        """Whether a span stands behind this handle, so that ``ref`` names one."""
        return self.open.span is not None

    @property
    def has_failed(self) -> bool:
        return self.open.error_type is not None

    def set(self, key: str, value: object) -> None:
        """Put one attribute on the span; an unlisted key or an unfit value is left out."""
        self._telemetry.guarded(lambda: self._telemetry.put(self.open.span, key, value), None)

    def outcome(self, word: str) -> None:
        self.open.outcome = word

    def failed(self, word: str, error_type: str) -> None:
        """The work ended with an exception of this class; its text is never asked for."""
        self.open.outcome = word
        self.open.error_type = error_type


_CURRENT: ContextVar[SpanHandle | None] = ContextVar("crossguard_span", default=None)


class _Opened:
    """The context manager behind ``stage`` and ``child``.

    A class and not a generator: ``__exit__`` returns ``None``, so the exception that passes
    through it is the same object with nothing added.
    """

    def __init__(self, telemetry: Telemetry, start: Callable[[], SpanHandle]) -> None:
        self._telemetry = telemetry
        self._start = start
        self._handle: SpanHandle | None = None

    def __enter__(self) -> SpanHandle:
        self._handle = self._start()
        return self._handle

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        handle = self._handle
        if handle is None:
            return
        if kind is not None and not handle.has_failed:
            stopped = kind.__name__ == _STOP_SIGNAL
            handle.failed("stopped" if stopped else "failed", kind.__name__)
        self._telemetry.close(handle)


class Telemetry:
    """Spans and metrics of one process. Built by ``build_telemetry``."""

    def __init__(
        self,
        tracer_provider: TracerProvider,
        meter_provider: MeterProvider,
        ids: _PresetIds,
        instance_id: str,
    ) -> None:
        self.instance_id = instance_id
        """``service.instance.id``: random, one per process."""
        self._tracer_provider = tracer_provider
        self._meter_provider = meter_provider
        self._ids = ids
        self._tracer = tracer_provider.get_tracer(_SCOPE)
        self._counters: dict[str, Counter] = {}
        self._histograms: dict[str, Histogram] = {}
        meter = meter_provider.get_meter(_SCOPE)
        for name, metric in names.METRICS.items():
            if metric.kind == "counter":
                self._counters[name] = meter.create_counter(name, unit=metric.unit)
            else:
                self._histograms[name] = meter.create_histogram(
                    name, unit=metric.unit, explicit_bucket_boundaries_advisory=list(metric.bounds)
                )
        self._problems: list[str] = []
        self._tally_lock = threading.Lock()
        self._tallies: OrderedDict[str, Tally] = OrderedDict()

    # ------------------------------------------------------------ the guard

    @property
    def problems(self) -> tuple[str, ...]:
        """What went wrong in here: class names and fixed words, at most 100."""
        return tuple(self._problems)

    def _note(self, word: str) -> None:
        if len(self._problems) < _MAX_PROBLEMS:
            self._problems.append(word)

    def guarded[T](self, work: Callable[[], T], default: T) -> T:
        """``work()``, or ``default`` when it raises anything but the SDK's stop signal."""
        try:
            return work()
        except Exception as exc:
            name = type(exc).__name__
            if name == _STOP_SIGNAL:
                raise
            self._note(name)
            return default

    # ------------------------------------------------------------ spans

    def stage(
        self,
        ids: ReviewIds | None,
        stage: str,
        *,
        driver: str,
        queue: str = "none",
        attempt: int = 1,
    ) -> _Opened:
        """The span and the duration metric of one stage; without ``ids`` only the metric."""
        return _Opened(
            self,
            lambda: self.open_stage(ids, stage, driver=driver, queue=queue, attempt=attempt),
        )

    def open_stage(
        self,
        ids: ReviewIds | None,
        stage: str,
        *,
        driver: str,
        queue: str = "none",
        attempt: int = 1,
    ) -> SpanHandle:
        """``stage`` in two calls: the caller ends it with ``close`` in the same thread."""
        labels: dict[str, object] = {
            "crossguard.stage": stage,
            "crossguard.queue": queue,
            "crossguard.driver": driver,
        }

        def start() -> SpanHandle:
            name = names.STAGE_SPANS.get(stage, names.OTHER)
            span, ref = self._begin(ids, name, None, {**labels, "crossguard.try": attempt})
            return SpanHandle(
                self, ids, span, ref, stage=stage, labels=labels, previous=_CURRENT.get()
            )

        fallback = SpanHandle(
            self, ids, None, NO_SPAN, stage=stage, labels=labels, previous=_CURRENT.get()
        )
        handle = self.guarded(start, fallback)
        _CURRENT.set(handle)
        return handle

    def rename_stage(self, handle: SpanHandle, stage: str) -> None:
        """Call an open stage by another name, when it turns out to be another one."""

        def rename() -> None:
            handle.stage = stage
            handle.open.labels["crossguard.stage"] = stage
            if handle.open.span is not None:
                handle.open.span.update_name(names.STAGE_SPANS.get(stage, names.OTHER))
                self.put(handle.open.span, "crossguard.stage", stage)

        self.guarded(rename, None)

    def child(
        self, ids: ReviewIds | None, name: str, *, parent_span_id: str | None = None
    ) -> _Opened:
        """A span inside a stage, for one call.

        Its parent is the one given, else the current span of that review, else the root. Without
        ``ids`` it belongs to the review of the current span; without either there is no span.
        """

        def start() -> SpanHandle:
            current = _CURRENT.get()
            own = ids if ids is not None or current is None else current.ids
            parent = parent_span_id
            if parent is None and current is not None and current.recorded and current.ids == own:
                parent = current.ref.span_id
            span, ref = self._begin(own, self._child_name(name), parent, {})
            stage = None if current is None else current.stage
            return SpanHandle(self, own, span, ref, stage=stage, previous=current)

        def open_child() -> SpanHandle:
            current = _CURRENT.get()
            stage = None if current is None else current.stage
            fallback = SpanHandle(self, ids, None, NO_SPAN, stage=stage, previous=current)
            handle = self.guarded(start, fallback)
            _CURRENT.set(handle)
            return handle

        return _Opened(self, open_child)

    def close(self, handle: SpanHandle) -> None:
        """End an open span and record a stage's duration; a second call does nothing."""
        if handle.open.closed:
            return
        handle.open.closed = True
        try:
            self.guarded(lambda: self._describe_end(handle), None)
        finally:
            _CURRENT.set(handle.open.previous)
            span = handle.open.span
            if span is not None:
                self.guarded(span.end, None)
        if handle.open.labels:
            self.record(
                names.STAGE_DURATION,
                time.monotonic() - handle.open.begun,
                {**handle.open.labels, "crossguard.outcome": handle.open.outcome},
            )

    def write(
        self,
        ids: ReviewIds,
        name: str,
        *,
        started: datetime,
        attributes: Mapping[str, object],
    ) -> None:
        """A span under the root that began at ``started`` and ends now."""

        def work() -> None:
            span, _ = self._begin(ids, self._child_name(name), None, attributes, started=started)
            if span is not None:
                span.end()

        self.guarded(work, None)

    def write_root(
        self, ids: ReviewIds, *, started: datetime, attributes: Mapping[str, object]
    ) -> None:
        """The root span of a review, from ``started`` to now. The caller writes it once."""

        def work() -> None:
            trace_id, span_id = trace_id_of(ids.run_id), root_span_id_of(ids.run_id)
            with self._ids.preset(int(trace_id, 16), int(span_id, 16)):
                span = self._start(ids, names.ROOT_SPAN, Context(), attributes, started)
            span.end()

        self.guarded(work, None)

    def current(self) -> SpanHandle | None:
        """The open span of this thread."""
        return _CURRENT.get()

    def annotate(self, attributes: Mapping[str, object]) -> None:
        """Put attributes on the open span of this thread, if there is one."""
        handle = _CURRENT.get()
        if handle is not None:
            for key, value in attributes.items():
                handle.set(key, value)

    def place(self, ids: ReviewIds) -> SpanRef:
        """The ids an audit event of this review takes: those of the open span, if it is this
        review's, else the review's trace, a random span id and the root as parent."""
        handle = _CURRENT.get()
        if handle is not None and handle.recorded and handle.ids == ids:
            return handle.ref
        return SpanRef(trace_id_of(ids.run_id), uuid.uuid4().hex[:16], root_span_id_of(ids.run_id))

    def traceparent(self) -> str | None:
        """The W3C value of the open span, or ``None``."""
        handle = _CURRENT.get()
        if handle is None or not handle.recorded:
            return None
        return f"00-{handle.ref.trace_id}-{handle.ref.span_id}-01"

    # ------------------------------------------------------------ span internals

    def _begin(
        self,
        ids: ReviewIds | None,
        name: str,
        parent_span_id: str | None,
        attributes: Mapping[str, object],
        *,
        started: datetime | None = None,
    ) -> tuple[Span | None, SpanRef]:
        if ids is None:
            return None, NO_SPAN
        trace_id = trace_id_of(ids.run_id)
        parent = root_span_id_of(ids.run_id) if parent_span_id is None else parent_span_id
        remote = SpanContext(
            int(trace_id, 16), int(parent, 16), is_remote=True, trace_flags=TraceFlags(1)
        )
        context = trace_api.set_span_in_context(NonRecordingSpan(remote), Context())
        span = self._start(ids, name, context, attributes, started)
        return span, SpanRef(trace_id, f"{span.get_span_context().span_id:016x}", parent)

    def _start(
        self,
        ids: ReviewIds,
        name: str,
        context: Context,
        attributes: Mapping[str, object],
        started: datetime | None,
    ) -> Span:
        fixed = {
            "run_id": ids.run_id,
            "repo": ids.repo,
            "pr_number": ids.pr_number,
            "commit_sha": ids.commit_sha,
        }
        if any(names.clean(names.ATTRIBUTES[key], value) is None for key, value in fixed.items()):
            raise ValueError("a review id has an unexpected form")
        span = self._tracer.start_span(
            name,
            context=context,
            start_time=None if started is None else int(started.timestamp() * 1_000_000) * 1000,
            record_exception=False,
            set_status_on_exception=False,
        )
        for key, value in {**attributes, **fixed}.items():
            self.put(span, key, value)
        return span

    def put(self, span: Span | None, key: str, value: object) -> None:
        """Set one attribute if ``names`` lists the key and the value fits; else note it."""
        kind = names.ATTRIBUTES.get(key)
        if kind is None:
            self._note("UnlistedAttribute")
            return
        cleaned = names.clean(kind, value)
        if cleaned is None:
            self._note("UnfitValue")
        elif span is not None:
            span.set_attribute(key, cleaned)

    def _child_name(self, name: str) -> str:
        """``name`` if it is a listed one; the part after a prefix is checked like an attribute."""
        for prefix, key in (
            (names.CHAT_PREFIX, "gen_ai.request.model"),
            (names.SCAN_PREFIX, "harness.scanner.name"),
        ):
            if name.startswith(prefix):
                return f"{prefix}{names.clean(names.ATTRIBUTES[key], name[len(prefix) :])}"
        if name in (names.WEBHOOK_SPAN, names.SANDBOX_SPAN):
            return name
        self._note("UnlistedSpanName")
        return names.OTHER

    def _describe_end(self, handle: SpanHandle) -> None:
        span = handle.open.span
        if span is None:
            return
        self.put(span, "crossguard.outcome", handle.open.outcome)
        if handle.open.error_type is not None:
            error_type = str(names.clean(names.CLASS_NAME, handle.open.error_type))
            self.put(span, "error.type", error_type)
            span.set_status(Status(StatusCode.ERROR, error_type))

    # ------------------------------------------------------------ metrics

    def add(self, metric: str, value: float, attributes: Mapping[str, object]) -> None:
        """Add to a counter."""
        self.guarded(
            lambda: self._counters[metric].add(value, self._labels(metric, attributes)), None
        )

    def record(self, metric: str, value: float, attributes: Mapping[str, object]) -> None:
        """Record one value in a histogram."""
        self.guarded(
            lambda: self._histograms[metric].record(value, self._labels(metric, attributes)), None
        )

    def _labels(
        self, metric: str, attributes: Mapping[str, object]
    ) -> dict[str, str | int | float | bool]:
        allowed = names.METRICS[metric].attributes
        labels: dict[str, str | int | float | bool] = {}
        for key, value in attributes.items():
            if key not in allowed:
                self._note("UnlistedAttribute")
                continue
            kind = names.ATTRIBUTES.get(key) or names.METRIC_ATTRIBUTES[key]
            cleaned = names.clean(kind, value)
            if cleaned is not None:
                labels[key] = cleaned
        return labels

    # ------------------------------------------------------------ GitHub requests of a review

    # Counted in this process only, and one API process is assumed. A request that no stage made
    # (the lookup before an attempt begins, the reconciler) is in the metric under ``outside`` and
    # in no review's count.

    def review_begun(self, run_id: str) -> None:
        """Count the requests of this review from its beginning, so that the count is complete."""
        self.guarded(lambda: self._keep_tally(run_id, Tally(0, True)), None)

    def github_request(self, method: str, endpoint: str, outcome: str) -> None:
        """One HTTP request was sent. ``endpoint`` is a template, never an address."""

        def work() -> None:
            handle = _CURRENT.get()
            stage = None if handle is None else handle.stage
            self.add(
                names.GITHUB_REQUESTS,
                1,
                {
                    "http.request.method": method,
                    "crossguard.github.endpoint": endpoint,
                    "crossguard.github.outcome": outcome,
                    "crossguard.step": names.OUTSIDE if stage is None else stage,
                },
            )
            if handle is None or handle.ids is None:
                return
            run_id = handle.ids.run_id
            with self._tally_lock:
                old = self._tallies.get(run_id, Tally(0, False))
                self._keep_locked(run_id, Tally(old.requests + 1, old.complete))

        self.guarded(work, None)

    def take_tally(self, run_id: str) -> Tally:
        """The requests of a review, which are then forgotten; not complete for an unknown one."""

        def work() -> Tally:
            with self._tally_lock:
                return self._tallies.pop(run_id, Tally(0, False))

        return self.guarded(work, Tally(0, False))

    def _keep_tally(self, run_id: str, tally: Tally) -> None:
        with self._tally_lock:
            self._keep_locked(run_id, tally)

    def _keep_locked(self, run_id: str, tally: Tally) -> None:
        self._tallies[run_id] = tally
        while len(self._tallies) > _MAX_TALLIES:
            self._tallies.popitem(last=False)

    # ------------------------------------------------------------ the end

    def shutdown(self, timeout_seconds: float = 5.0) -> None:
        """Send what is left and stop, waiting at most ``timeout_seconds``."""

        def stop() -> None:
            self.guarded(self._tracer_provider.shutdown, None)
            self.guarded(self._meter_provider.shutdown, None)

        def work() -> None:
            thread = threading.Thread(target=stop, name="crossguard-telemetry-stop", daemon=True)
            thread.start()
            thread.join(timeout=timeout_seconds)

        self.guarded(work, None)


# ---------------------------------------------------------------- export


def endpoint_problem(url: str) -> str | None:
    """Why ``url`` cannot be the address of a collector, or ``None``. Never quotes it."""
    if any(char.isspace() or not char.isprintable() for char in url):
        return "it contains a space or a control character"
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "it is not a URL"
    if parts.scheme not in ("http", "https"):
        return "it is not an http or https URL"
    if "@" in parts.netloc:
        return "it contains user info"
    if "?" in url or "#" in url:
        return "it has a query or a fragment"
    if not parts.hostname or port == 0:
        return "it names no host or no usable port"
    return None


_OTLP_HEADERS: Final = frozenset(
    {
        "accept",
        "accept-encoding",
        "connection",
        "content-encoding",
        "content-length",
        "content-type",
        "transfer-encoding",
        "user-agent",
    }
)


def _session() -> requests.Session:
    """A session that takes nothing from the environment.

    The exporter adds the headers of ``OTEL_EXPORTER_OTLP_HEADERS`` by itself, and a session reads
    proxies and logins from the environment by default. The collector needs none of these: no
    service holds a credential for it, so every other header is removed before sending.
    """
    import requests
    from requests.adapters import HTTPAdapter

    class _PlainAdapter(HTTPAdapter):
        def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> Any:
            for name in list(request.headers):
                if name.lower() not in _OTLP_HEADERS:
                    del request.headers[name]
            return super().send(request, *args, **kwargs)

    session = requests.Session()
    session.trust_env = False
    for scheme in ("http://", "https://"):
        session.mount(scheme, _PlainAdapter())
    return session


def _export(address: str) -> tuple[SpanProcessor, MetricReader]:
    if endpoint_problem(address) is not None:
        raise ValueError("not the address of a collector")
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    # its messages name the collector's address and nothing of a review
    logging.getLogger("opentelemetry").setLevel(logging.WARNING)
    base = address.rstrip("/")
    processor = BatchSpanProcessor(
        OTLPSpanExporter(
            endpoint=f"{base}/v1/traces", timeout=_EXPORT_TIMEOUT_SECONDS, session=_session()
        ),
        max_queue_size=2048,
    )
    reader = PeriodicExportingMetricReader(
        OTLPMetricExporter(
            endpoint=f"{base}/v1/metrics", timeout=_EXPORT_TIMEOUT_SECONDS, session=_session()
        ),
        export_interval_millis=30_000,
        export_timeout_millis=_EXPORT_TIMEOUT_SECONDS * 1000,
    )
    return processor, reader


def build_telemetry(
    service_name: str,
    otlp_endpoint: str | None,
    *,
    span_exporter: SpanExporter | None = None,
    metric_reader: MetricReader | None = None,
) -> Telemetry:
    """The telemetry of a process. Without an address nothing is exported; spans still have ids.

    ``span_exporter`` and ``metric_reader`` are for tests. If the export to ``otlp_endpoint``
    cannot be built, that is logged and the process goes on without it.
    """
    instance_id = uuid.uuid4().hex
    resource = Resource({"service.name": service_name, "service.instance.id": instance_id})
    ids = _PresetIds()
    tracers = TracerProvider(
        sampler=ALWAYS_ON, resource=resource, shutdown_on_exit=False, id_generator=ids
    )
    if span_exporter is not None:
        tracers.add_span_processor(SimpleSpanProcessor(span_exporter))
    readers = [] if metric_reader is None else [metric_reader]
    if otlp_endpoint is not None:
        try:
            processor, reader = _export(otlp_endpoint)
            tracers.add_span_processor(processor)
            readers.append(reader)
        except Exception as exc:
            _LOG.warning("telemetry is not exported error=%s", type(exc).__name__)
    meters = MeterProvider(
        metric_readers=readers,
        resource=resource,
        exemplar_filter=AlwaysOffExemplarFilter(),
        shutdown_on_exit=False,
    )
    return Telemetry(tracers, meters, ids, instance_id)

"""Telemetry that keeps what it would export, for tests."""

from __future__ import annotations

from dataclasses import dataclass, field

from opentelemetry.sdk.metrics.export import HistogramDataPoint, InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from .telemetry import Telemetry, build_telemetry


@dataclass
class Recorded:
    telemetry: Telemetry
    _exporter: InMemorySpanExporter = field(repr=False)
    _reader: InMemoryMetricReader = field(repr=False)

    def spans(self) -> list[ReadableSpan]:
        """Every span that ended, in the order they ended."""
        return list(self._exporter.get_finished_spans())

    def metrics(self) -> list[tuple[str, dict[str, object], object]]:
        """Name, attributes and value of every time series.

        The value of a histogram is ``{"count": ..., "sum": ...}``.
        """
        found: list[tuple[str, dict[str, object], object]] = []
        data = self._reader.get_metrics_data()
        if data is None:
            return found
        for resource in data.resource_metrics:
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    for point in metric.data.data_points:
                        value: object = (
                            {"count": point.count, "sum": point.sum}
                            if isinstance(point, HistogramDataPoint)
                            else getattr(point, "value", None)
                        )
                        found.append((metric.name, dict(point.attributes or {}), value))
        return found

    def text(self) -> str:
        """Everything exported, as one JSON text to search in."""
        data = self._reader.get_metrics_data()
        parts = [span.to_json() for span in self.spans()]
        if data is not None:
            parts.append(data.to_json())
        return "\n".join(parts)


def recording_telemetry() -> Recorded:
    exporter, reader = InMemorySpanExporter(), InMemoryMetricReader()
    telemetry = build_telemetry("test", None, span_exporter=exporter, metric_reader=reader)
    return Recorded(telemetry, exporter, reader)

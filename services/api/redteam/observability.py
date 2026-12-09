"""Metrics (Prometheus) and tracing (OpenTelemetry) setup."""
from __future__ import annotations

import logging

from prometheus_client import Counter, Histogram

from redteam.config import get_settings

HTTP_REQUESTS = Counter("rt_http_requests_total", "API requests", ["method", "route", "status"])
HTTP_LATENCY = Histogram("rt_http_request_seconds", "API latency", ["method", "route"])
TASKS = Counter("rt_agent_tasks_total", "Agent tasks by final status", ["tool", "status"])


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        import json

        from redteam.security.redaction import redact_text

        return json.dumps({"level": record.levelname, "logger": record.name,
                           "msg": redact_text(record.getMessage()), "time": self.formatTime(record)})


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)


def configure_tracing(app) -> None:
    endpoint = get_settings().otel_exporter_endpoint
    if not endpoint:
        return
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        logging.getLogger(__name__).warning("OTLP exporter not installed; tracing disabled")
        return
    provider = TracerProvider(resource=Resource.create({"service.name": "redteam-api"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)

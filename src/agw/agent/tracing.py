"""W3C Trace Context for agent1 (PROJECT_SPEC.md Phase 5 task 1).

A global SDK TracerProvider (no exporter) is what makes the MCP SDK inject `_meta.traceparent`;
it only does so while a span is active.
"""

from collections.abc import Mapping

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

_PROPAGATOR = TraceContextTextMapPropagator()


def setup() -> None:
    if not isinstance(trace.get_tracer_provider(), TracerProvider):
        trace.set_tracer_provider(TracerProvider())


def tracer() -> trace.Tracer:
    return trace.get_tracer("agw.agent1")


def extract(headers: Mapping[str, str]) -> otel_context.Context:
    """The getter is case-sensitive, so lowercase the keys first."""
    return _PROPAGATOR.extract({k.lower(): v for k, v in headers.items()})


def inject(carrier: dict[str, str] | None = None) -> dict[str, str]:
    carrier = {} if carrier is None else carrier
    _PROPAGATOR.inject(carrier)
    return carrier


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None

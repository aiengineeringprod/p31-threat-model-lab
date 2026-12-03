"""Metrics and tracing. Spans and counters carry outcomes and codes, never prompts, tokens or tenant text."""

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import Counter, Histogram

REQUESTS = Counter("p31_requests_total", "API requests by route and status", ["route", "status"])
LATENCY = Histogram("p31_request_seconds", "Request latency by route", ["route"])
POLICY_DENIALS = Counter("p31_policy_denials_total", "Denied requests by error code", ["code"])
ASSESSMENTS = Counter("p31_assessments_total", "Assessments by verdict", ["verdict"])
DRAFT_PROPOSALS = Counter("p31_draft_proposals_total", "Drafted proposals by review outcome", ["outcome"])
TRACER = trace.get_tracer("p31-threat-model-lab")


def configure_tracing(endpoint: str | None) -> TracerProvider | None:
    """Export spans over OTLP/HTTP when an endpoint is configured. Otherwise tracing stays a no-op."""
    if not endpoint:
        return None
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    provider = TracerProvider(resource=Resource.create({"service.name": "p31-threat-model-lab"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces")))
    trace.set_tracer_provider(provider)
    return provider

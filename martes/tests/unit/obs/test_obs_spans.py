"""The allowlist span processor and the span helper (T-8 "Export field allowlist"; K-33).

The processor is exercised on a real OpenTelemetry SDK pipeline: the allowlist processor
first, then an exporter. What the exporter receives is what would leave the process.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator

import pytest
from obs_child import run_python
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Link, Status, StatusCode

from martes.obs.redaction import secret_registry
from martes.obs.schema import export_attribute_allowed, validate_log_line
from martes.obs.telemetry import EXPORT_RESOURCE, AllowlistSpanProcessor

CANARY = "CANARY-" + uuid.uuid4().hex
SHA = "ab" * 32


@pytest.fixture
def pipeline() -> Iterator[tuple[TracerProvider, InMemorySpanExporter]]:
    provider = TracerProvider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(AllowlistSpanProcessor())
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    yield provider, exporter
    provider.shutdown()


def test_only_allowlisted_attributes_reach_the_exporter(
    pipeline: tuple[TracerProvider, InMemorySpanExporter],
) -> None:
    provider, exporter = pipeline
    tracer = provider.get_tracer("third.party")
    with tracer.start_as_current_span("llm_call") as span:
        span.set_attributes(
            {
                "run_id": "abc123",
                "model_tag": "glm-5.3-flash:cloud",
                "input_tokens": 12,
                "latency_ms": 3.5,
                "prompt_sha256": SHA,
                "status_code": 200,
                "gen_ai.prompt": CANARY,
                "http.url": f"https://h/x?k={CANARY}",
                "authorization": CANARY,
                "run_id_alias": CANARY,
                "input_count": -1,
                "path": f"/x?{CANARY}",
                "error_type": "ValueError",  # events only
                "tags": ["a", "b"],
            }
        )
    (exported,) = exporter.get_finished_spans()
    assert dict(exported.attributes or {}) == {
        "run_id": "abc123",
        "model_tag": "glm-5.3-flash:cloud",
        "input_tokens": 12,
        "latency_ms": 3.5,
        "prompt_sha256": SHA,
        "status_code": 200,
    }
    assert CANARY not in exported.to_json()


def test_exception_events_are_reduced_and_status_text_dropped(
    pipeline: tuple[TracerProvider, InMemorySpanExporter],
) -> None:
    provider, exporter = pipeline
    tracer = provider.get_tracer("third.party")
    with pytest.raises(RuntimeError), tracer.start_as_current_span("daemon_call"):
        raise RuntimeError(CANARY)
    (exported,) = exporter.get_finished_spans()
    (event,) = exported.events
    assert event.name == "exception"
    assert dict(event.attributes or {}) == {
        "error_type": "RuntimeError",
        "reason_code": "unclassified_error",
    }
    assert exported.status.status_code is StatusCode.ERROR
    assert exported.status.description is None
    assert CANARY not in exported.to_json()


def test_names_links_and_resource_are_rewritten(
    pipeline: tuple[TracerProvider, InMemorySpanExporter],
) -> None:
    provider, exporter = pipeline
    tracer = provider.get_tracer("third.party")
    with tracer.start_as_current_span("seed") as seed:
        context = seed.get_span_context()
    with tracer.start_as_current_span(
        f"GET /x {CANARY}", links=[Link(context, {"note": CANARY})]
    ) as span:
        span.add_event(f"Free text {CANARY}", {"reason_code": "retrying", "detail": CANARY})
        span.add_event("retry_scheduled", {"reason_code": "retrying", "attempt_count": 2})
        span.set_status(Status(StatusCode.ERROR, CANARY))
    exported = exporter.get_finished_spans()[-1]
    assert exported.name == "span"
    assert [e.name for e in exported.events] == ["event", "retry_scheduled"]
    assert dict(exported.events[0].attributes or {}) == {"reason_code": "retrying"}
    assert dict(exported.events[1].attributes or {}) == {
        "reason_code": "retrying",
        "attempt_count": 2,
    }
    assert [dict(link.attributes or {}) for link in exported.links] == [{}]
    assert exported.links[0].context == context
    assert exported.resource is EXPORT_RESOURCE
    assert exported.status.description is None
    assert CANARY not in exported.to_json()


def test_registered_values_are_dropped_even_when_the_shape_is_allowed(
    pipeline: tuple[TracerProvider, InMemorySpanExporter],
) -> None:
    provider, exporter = pipeline
    value = "a" + uuid.uuid4().hex[:20]
    assert export_attribute_allowed("output_mode", value)
    registry = secret_registry()
    registry.register("MARTES_SEARCH_KEY", value)
    try:
        with provider.get_tracer("t").start_as_current_span("call") as span:
            span.set_attribute("output_mode", value)
    finally:
        registry.register("MARTES_SEARCH_KEY", "")
    (exported,) = exporter.get_finished_spans()
    assert dict(exported.attributes or {}) == {}


def test_span_helper_filters_at_source_and_reduces_exceptions() -> None:
    result = run_python(
        f"""
        import json, sys
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
        from martes.obs import install_logging, run_scope, span, stage, record_exception
        install_logging(deployment="container")
        exporter = InMemorySpanExporter()
        provider = TracerProvider()
        # No allowlist processor here: this checks the helper's own source filtering.
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        trace.set_tracer_provider(provider)

        class Denied(Exception):
            reason_code = "refused_address"

        with run_scope("run9"):
            with stage("fetch") as handle:
                handle.set_attribute("prompt_sha256", "{SHA}")
                handle.set_attribute("note", "{CANARY}")
                handle.add_event("retry_scheduled", reason_code="retrying", detail="{CANARY}")
            try:
                with span("egress_call", reason_code="egress_failed", endpoint_id="ollama"):
                    raise Denied("{CANARY}")
            except Denied:
                pass
            try:
                with span("daemon_call", reason_code="daemon_failed"):
                    raise ValueError("{CANARY}")
            except ValueError:
                pass
            with span("handled") as h:
                record_exception(KeyError("{CANARY}"), reason_code="lookup_failed")
        out = []
        for s in exporter.get_finished_spans():
            out.append({{
                "name": s.name,
                "attributes": dict(s.attributes or {{}}),
                "events": [[e.name, dict(e.attributes or {{}})] for e in s.events],
                "status": s.status.status_code.name,
                "description": s.status.description,
            }})
        sys.stderr.write(json.dumps(out))
        """
    )
    assert result.returncode == 0
    assert CANARY.encode() not in result.stdout + result.stderr
    spans = {s["name"]: s for s in json.loads(result.stderr)}
    assert spans["fetch"]["attributes"] == {
        "stage": "fetch",
        "run_id": "run9",
        "prompt_sha256": SHA,
    }
    assert spans["fetch"]["events"] == [["retry_scheduled", {"reason_code": "retrying"}]]
    assert spans["egress_call"]["events"] == [
        ["exception", {"error_type": "Denied", "reason_code": "refused_address"}]
    ]
    assert spans["egress_call"]["attributes"] == {"endpoint_id": "ollama", "run_id": "run9"}
    assert spans["daemon_call"]["events"] == [
        ["exception", {"error_type": "ValueError", "reason_code": "daemon_failed"}]
    ]
    for name in ("egress_call", "daemon_call", "handled"):
        assert spans[name]["status"] == "ERROR"
        assert spans[name]["description"] is None
    assert spans["handled"]["events"] == [
        ["exception", {"error_type": "KeyError", "reason_code": "lookup_failed"}]
    ]
    for line in result.stdout.splitlines():
        assert validate_log_line(line) == []


def test_span_names_must_be_snake_case() -> None:
    from martes.obs import span

    with pytest.raises(ValueError, match="snake_case"), span("Not Snake"):
        pass

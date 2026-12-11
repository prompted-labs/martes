"""The martes span helper (C-23; design T-8 "Correlation" and "Export field allowlist").

Spans come from C-23 only. The helper filters attributes at the source with the export
allowlist (the allowlist span processor filters again at export, for any span), and it reduces
an exception to an ``exception`` event carrying ``error_type`` and ``reason_code`` only: the
SDK's own exception recording, which would serialise the message and the stack, is turned off
(T-8: "On the gate, C-04 and C-06 paths, each exception event becomes an event carrying
``error_type`` and ``reason_code`` only").

``stage`` is the per-stage unit: one span, the stage name bound for log lines, and the
``stage_started`` / ``stage_finished`` (or ``stage_failed``) lines with ``duration_ms``.
"""

from __future__ import annotations

import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Final

from opentelemetry import trace
from opentelemetry.trace import Span, Status, StatusCode

from martes.obs.context import current_run_id, is_snake_case, stage_context
from martes.obs.counters import counter
from martes.obs.log import get_logger
from martes.obs.records import error_type_name, reason_code_for
from martes.obs.redaction import default_redactor
from martes.obs.schema import export_attribute_allowed

__all__ = [
    "EXCEPTION_EVENT",
    "SpanHandle",
    "allowed_attributes",
    "record_exception",
    "span",
    "stage",
]

TRACER_NAME: Final = "martes"
EXCEPTION_EVENT: Final = "exception"
DEFAULT_REASON: Final = "unclassified_error"


def allowed_attributes(attributes: Mapping[str, Any], *, on_event: bool = False) -> dict[str, Any]:
    """Keep only attributes the export allowlist admits whose value redaction leaves unchanged."""
    redactor = default_redactor()
    kept: dict[str, Any] = {}
    dropped = 0
    for key, value in attributes.items():
        if isinstance(value, str) and redactor.changes(value):
            dropped += 1
            continue
        if export_attribute_allowed(key, value, on_event=on_event):
            kept[key] = value
        else:
            dropped += 1
    if dropped:
        counter("span_attributes_dropped_at_source_count").add(dropped)
    return kept


def reduced_exception_attributes(exc: BaseException, reason_code: str | None) -> dict[str, str]:
    return {
        "error_type": error_type_name(type(exc)),
        "reason_code": reason_code_for(exc, reason_code or DEFAULT_REASON),
    }


def record_exception(
    exc: BaseException, *, reason_code: str | None = None, target: Span | None = None
) -> None:
    """Record ``exc`` on a span (default: the current one) as a reduced exception event."""
    current = target if target is not None else trace.get_current_span()
    current.add_event(EXCEPTION_EVENT, reduced_exception_attributes(exc, reason_code))
    current.set_status(Status(StatusCode.ERROR))


class SpanHandle:
    """A started span whose attribute writes go through the export allowlist."""

    def __init__(self, otel_span: Span) -> None:
        self._span = otel_span

    @property
    def otel_span(self) -> Span:
        return self._span

    def set_attribute(self, key: str, value: Any) -> None:
        self.set_attributes({key: value})

    def set_attributes(self, attributes: Mapping[str, Any]) -> None:
        kept = allowed_attributes(attributes)
        if kept:
            self._span.set_attributes(kept)

    def add_event(self, name: str, **attributes: Any) -> None:
        if not is_snake_case(name):
            raise ValueError("span event names must be snake_case")
        self._span.add_event(name, allowed_attributes(attributes, on_event=True))

    def record_exception(self, exc: BaseException, *, reason_code: str | None = None) -> None:
        record_exception(exc, reason_code=reason_code, target=self._span)


@contextmanager
def span(name: str, *, reason_code: str | None = None, **attributes: Any) -> Iterator[SpanHandle]:
    """Open a child span of the current context. ``reason_code`` names a failure inside it."""
    if not is_snake_case(name):
        raise ValueError("span names must be snake_case")
    run_id = current_run_id()
    if run_id is not None:
        attributes.setdefault("run_id", run_id)
    tracer = trace.get_tracer(TRACER_NAME)
    with tracer.start_as_current_span(
        name,
        attributes=allowed_attributes(attributes),
        record_exception=False,
        set_status_on_exception=False,
    ) as otel_span:
        try:
            yield SpanHandle(otel_span)
        except BaseException as exc:
            record_exception(exc, reason_code=reason_code, target=otel_span)
            raise


@contextmanager
def stage(name: str, *, component: str = "martes.stage") -> Iterator[SpanHandle]:
    """One pipeline stage: a span, the bound stage name, and boundary lines with duration_ms."""
    log = get_logger(component)
    with stage_context(name):
        started = time.monotonic()
        log.info("stage_started")
        try:
            with span(name, stage=name) as handle:
                yield handle
        except BaseException as exc:
            log.exception_event(
                "stage_failed",
                exc,
                reason_code="stage_failed",
                duration_ms=_elapsed_ms(started),
            )
            raise
        log.info("stage_finished", duration_ms=_elapsed_ms(started))


def _elapsed_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000.0, 3)

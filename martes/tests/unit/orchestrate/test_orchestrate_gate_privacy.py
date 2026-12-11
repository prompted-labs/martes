"""The gate comes first, and no request text is kept (plan S-47; DoD 2, 3, 4; MF-4, MF-10).

A refused run makes zero remote-role calls and leaves exactly one audit row (the refusal); a
passing run makes the classifier call before any remote-role call. In both, a canary planted in the
request is searched for in every sink a run writes: audit rows, the run row, log lines and their
fields, spans, the rendered result and the errors with their chains.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from typing import Any

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from martes.audit import read_rows
from martes.egress import DependencyUnavailable
from martes.llm import ModelUnavailable
from martes.obs.telemetry import AllowlistSpanProcessor
from martes.policy import PolicyRefusal
from martes.state import RunRow
from martes.state import read_run as _read_run


def read_run(database: Any, run_id: str) -> RunRow:
    row = _read_run(database, run_id)
    assert row is not None
    return row


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="martes")
    return caplog


@pytest.fixture
def spans(monkeypatch: pytest.MonkeyPatch) -> Iterator[InMemorySpanExporter]:
    provider = TracerProvider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(AllowlistSpanProcessor())
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(
        "martes.obs.spans.trace.get_tracer", lambda *a, **k: provider.get_tracer("test")
    )
    yield exporter
    provider.shutdown()


def everything(
    world: Any,
    log: pytest.LogCaptureFixture,
    spans: InMemorySpanExporter,
    *others: object,
) -> str:
    """Every sink the request could leak into."""
    parts = [
        json.dumps([dict(r.fields) for r in read_rows(world.database, world.key)], default=str)
    ]
    row = read_run(world.database, "orch1")
    parts.append(repr(row))
    for record in log.records:
        parts.append(record.getMessage())
        parts.append(json.dumps(getattr(record, "martes_fields", {}), default=str))
        parts.append(str(record.exc_info))
    parts.extend(span.to_json() for span in spans.get_finished_spans())
    for item in others:
        link = item if isinstance(item, BaseException) else None
        while link is not None:
            parts.append(f"{link} {link!r} {vars(link)}")
            link = link.__cause__ or link.__context__
        if not isinstance(item, BaseException):
            parts.append(str(item))
    return "\n".join(parts)


def test_a_refused_request_makes_zero_remote_calls_and_leaves_one_audit_row(
    world: Any, log: pytest.LogCaptureFixture, spans: InMemorySpanExporter
) -> None:
    world.daemon.classification = "dual_use"

    with pytest.raises(PolicyRefusal) as caught:
        world.run()

    assert caught.value.exit_code == 2
    # The boot probe (S-83) precedes the gate; the refusal still follows it.
    assert world.daemon.events == [
        "read_tags",
        *(["classify_fixed:shape_validation"] * 4),
        "classify_fixed:policy_decision",
        "classify",
    ]
    assert world.daemon.remote_calls == 0
    assert world.mp.calls == 0
    assert [r.kind for r in read_rows(world.database, world.key)] == ["request_refused"]
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("refused", 2)
    assert row.query_spec is None
    assert world.daemon.closed is True
    assert world.canary not in everything(world, log, spans, caught.value)


def test_a_layer_one_refusal_never_reaches_the_classifier_or_a_remote_role(
    world: Any, log: pytest.LogCaptureFixture, spans: InMemorySpanExporter
) -> None:
    request = f"{world.canary} synthesize zorbium"

    with pytest.raises(PolicyRefusal) as caught:
        world.run(request)

    assert caught.value.exit_code == 2
    # The probe runs before the gate and is the boot's, not the request's; layer 1 refuses
    # before the classifier is ever called, so no ``classify`` event exists.
    assert world.daemon.events == [
        "read_tags",
        *(["classify_fixed:shape_validation"] * 4),
        "classify_fixed:policy_decision",
    ]
    assert [r.kind for r in read_rows(world.database, world.key)] == ["request_refused"]
    assert world.canary not in everything(world, log, spans, caught.value)


@pytest.mark.parametrize(
    "failure",
    [ModelUnavailable("classifier", "tag_absent"), DependencyUnavailable("daemon", "unreachable")],
)
def test_a_classifier_that_cannot_answer_is_exit_3_with_zero_remote_calls(
    world: Any, failure: Exception
) -> None:
    world.daemon.classification = failure

    with pytest.raises(PolicyRefusal) as caught:
        world.run()

    assert (caught.value.exit_code, caught.value.reason_code) == (3, "classifier_unavailable")
    assert world.daemon.remote_calls == 0
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("failed", 3)


def test_policy_classified_precedes_every_remote_role_call(
    world: Any, log: pytest.LogCaptureFixture
) -> None:
    world.run()

    events = [r.getMessage() for r in log.records if r.name.startswith("martes.")]
    classified = events.index("policy_classified")
    assert classified < events.index("gate_pass_issued") < events.index("triage_interpret")
    assert world.daemon.events[0] == "read_tags"  # the probe opens the boot (S-83)


def test_a_passing_run_keeps_the_request_out_of_every_sink(
    world: Any, log: pytest.LogCaptureFixture, spans: InMemorySpanExporter
) -> None:
    outcome = world.run()

    sinks = everything(world, log, spans, outcome.rendered, outcome.result_json)
    assert world.canary not in sinks
    assert world.request not in sinks
    # the spans exist and carry the stage names only
    names = {s.name for s in spans.get_finished_spans()}
    assert {"triage_interpret", "triage_fetch", "triage_dossier", "triage_rank"} <= names
    assert {"triage_writeup", "triage_validate", "triage_render"} <= names

"""MF-4 error-text canary, run and proven (plan S-50; DoD 3; CP-S0 MF-4).

The instrument is ``tests/scans/code/mf4_canary.py``. This module runs it on the shipped contracts
and on a whole offline triage, and proves it fails when hide-input is removed:

* **direct-parse limb**: each request-derived or classifier-output contract is parsed with a
  canary in every field, straight through ``model_validate`` and ``model_validate_json``. Planted
  subclasses with ``hide_input_in_errors`` off make the limb report every one of them;
* **sink limb**: an invalid interpret output and an invalid write-up are run through the real C-19
  triage (the S-47 offline fixture: real store, audit chain, gate, evidence, rank, validate and
  render stages; a scripted C-06 daemon; no network and no port 11434). The canary must be absent
  from stderr and stdout, the run row, the audit rows, the log lines and their fields, the spans
  and the errors with their whole cause chain. A planted pydantic error kept as a cause with
  hide-input off is found in the cause chain.

The S-47 ``world`` fixture is loaded from its conftest by path, not copied.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import BaseModel, ConfigDict

from martes.audit import read_rows
from martes.contracts.policy_decision import PolicyDecision
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import RankResult
from martes.contracts.write_up import WriteUp, WriteUpSentence
from martes.llm import TypedOutputFailed
from martes.obs.telemetry import AllowlistSpanProcessor
from martes.orchestrate import failure_of
from martes.state import read_run

HERE = Path(__file__).resolve().parent
SCANS = HERE.parents[1]
TESTS = HERE.parents[2]


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


mf4: Any = _load("martes_mf4_canary", SCANS / "code" / "mf4_canary.py")
_orchestrate_conftest = _load(
    "martes_s47_orchestrate_conftest", TESTS / "unit" / "orchestrate" / "conftest.py"
)
world = _orchestrate_conftest.world  # the S-47 offline fixture, used as it is

CANARY: str = mf4.CANARY
CONTRACTS: tuple[type[BaseModel], ...] = (QuerySpec, WriteUp, RankResult, PolicyDecision)


def hide_input_off(model: type[BaseModel]) -> type[BaseModel]:
    """A subclass of ``model`` that turns hide-input off: the regression the scan must catch."""
    return type(
        f"Planted{model.__name__}",
        (model,),
        {"model_config": ConfigDict(hide_input_in_errors=False), "__module__": __name__},
    )


# --- the direct-parse limb ----------------------------------------------------------------------


@pytest.mark.parametrize("model", CONTRACTS, ids=lambda m: m.__name__)
def test_every_planted_document_is_invalid_so_the_limb_is_not_vacuous(
    model: type[BaseModel],
) -> None:
    from pydantic import ValidationError

    for planted in mf4.plants(model):
        with pytest.raises(ValidationError):
            model.model_validate(planted)


def test_no_shipped_contract_echoes_the_canary_on_a_direct_parse() -> None:
    assert mf4.direct_parse_leaks(CONTRACTS) == []


def test_the_direct_parse_limb_reports_every_contract_whose_hide_input_is_removed() -> None:
    planted = [hide_input_off(m) for m in CONTRACTS]
    leaks = mf4.direct_parse_leaks(planted)
    for model in planted:
        assert f"{model.__name__}:model_validate" in leaks, model.__name__
        assert f"{model.__name__}:model_validate_json" in leaks, model.__name__


def test_the_untrusted_entry_point_is_a_second_layer_and_is_checked_on_its_own() -> None:
    """``from_untrusted`` hides the input even where hide-input is off: its text is checked too."""
    for model in CONTRACTS:
        for planted in mf4.plants(model):
            try:
                model.from_untrusted(planted)  # type: ignore[attr-defined]
            except Exception as error:  # noqa: BLE001 - the text is what is checked
                assert CANARY not in mf4.exception_text(error), model.__name__
    planted_model = hide_input_off(QuerySpec)
    with pytest.raises(Exception) as caught:  # noqa: PT011 - any error; the text is checked
        planted_model.from_untrusted(mf4.plants(planted_model)[0])  # type: ignore[attr-defined]
    assert CANARY not in mf4.exception_text(caught.value)


# --- the sink limb ------------------------------------------------------------------------------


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


def sinks(
    world: Any,
    log: pytest.LogCaptureFixture,
    spans: InMemorySpanExporter,
    capfd: pytest.CaptureFixture[str],
    *,
    errors: tuple[object, ...] = (),
    outputs: tuple[object, ...] = (),
) -> str:
    captured = capfd.readouterr()
    return mf4.sink_text(
        audit_rows=read_rows(world.database, world.key),
        run_row=read_run(world.database, "orch1"),
        log_records=log.records,
        spans=spans.get_finished_spans(),
        streams=(captured.out, captured.err),
        errors=errors,
        outputs=outputs,
    )


def bad_spec() -> QuerySpec:
    """A spec that passes no validation: built without it, carrying the canary as a material."""
    return QuerySpec.model_construct(
        material_class=CANARY, hard_filters=[], preferences=[], fuzzy_defaults=[], mode="triage"
    )


def invalid_interpret_outputs() -> dict[str, Any]:
    return {
        "canary-as-a-material": bad_spec(),
        "typed-error-with-a-pydantic-cause": mf4.invalid_output_error(
            QuerySpec, "interpret", TypedOutputFailed
        ),
    }


@pytest.mark.parametrize("variant", sorted(invalid_interpret_outputs()))
def test_a_canary_in_an_invalid_interpret_output_reaches_no_sink(
    variant: str,
    world: Any,
    log: pytest.LogCaptureFixture,
    spans: InMemorySpanExporter,
    capfd: pytest.CaptureFixture[str],
) -> None:
    world.daemon.spec = invalid_interpret_outputs()[variant]

    with pytest.raises(TypedOutputFailed) as caught:
        world.run()

    assert failure_of(caught.value).exit_code == 4
    text = sinks(world, log, spans, capfd, errors=(caught.value, failure_of(caught.value)))
    assert CANARY not in text
    assert world.canary not in text  # the request's own canary, which is also not kept


def invalid_writeups() -> dict[str, Any]:
    def foreign(_document: dict[str, Any]) -> WriteUp:
        return WriteUp(
            sentences=[
                WriteUpSentence(
                    text=f"Candidate 1 {CANARY} is excellent.",
                    evidence_ids=["db:not-in-this-run"],
                    candidate_slot=1,
                )
            ]
        )

    def typed_error(_document: dict[str, Any]) -> BaseException:
        failure: BaseException = mf4.invalid_output_error(WriteUp, "writeup", TypedOutputFailed)
        return failure

    return {
        "sentence-with-a-canary-fails-validation": foreign,
        "typed-error-with-a-cause": typed_error,
    }


@pytest.mark.parametrize("variant", sorted(invalid_writeups()))
def test_a_canary_in_an_invalid_write_up_reaches_no_sink(
    variant: str,
    world: Any,
    log: pytest.LogCaptureFixture,
    spans: InMemorySpanExporter,
    capfd: pytest.CaptureFixture[str],
) -> None:
    world.daemon.writeup = invalid_writeups()[variant]

    outcome = world.run()

    assert outcome.result.writeup_status.state == "withheld"
    text = sinks(
        world,
        log,
        spans,
        capfd,
        outputs=(outcome.rendered, outcome.result_json, repr(outcome.result)),
    )
    assert CANARY not in text


def test_the_sink_limb_finds_a_canary_in_the_cause_chain_when_hide_input_is_removed(
    world: Any,
    log: pytest.LogCaptureFixture,
    spans: InMemorySpanExporter,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """The planted regression: the typed error's cause is a pydantic error with the input shown."""
    world.daemon.spec = mf4.invalid_output_error(
        hide_input_off(QuerySpec), "interpret", TypedOutputFailed
    )

    with pytest.raises(TypedOutputFailed) as caught:
        world.run()

    assert CANARY in sinks(world, log, spans, capfd, errors=(caught.value,))


def test_every_kind_of_sink_is_read_so_an_absent_canary_means_something() -> None:
    """Positive controls: the canary is found in each sink the scan reads."""

    class Record:
        def __init__(self, message: str, fields: dict[str, str]) -> None:
            self._message = message
            self.martes_fields = fields
            self.exc_info = None

        def getMessage(self) -> str:  # noqa: N802 - the logging.LogRecord spelling
            return self._message

    class Span:
        def __init__(self, text: str) -> None:
            self._text = text

        def to_json(self) -> str:
            return self._text

    class Row:
        def __init__(self, fields: dict[str, str]) -> None:
            self.fields = fields

    empty: dict[str, Any] = {
        "audit_rows": [],
        "run_row": "row",
        "log_records": [],
        "spans": [],
    }
    assert CANARY not in mf4.sink_text(**empty)
    assert CANARY in mf4.sink_text(**{**empty, "audit_rows": [Row({"k": CANARY})]})
    assert CANARY in mf4.sink_text(**{**empty, "run_row": f"RunRow(x={CANARY})"})
    assert CANARY in mf4.sink_text(**{**empty, "log_records": [Record(CANARY, {})]})
    assert CANARY in mf4.sink_text(**{**empty, "log_records": [Record("m", {"f": CANARY})]})
    assert CANARY in mf4.sink_text(**{**empty, "spans": [Span(CANARY)]})
    assert CANARY in mf4.sink_text(**empty, streams=[CANARY])
    assert CANARY in mf4.sink_text(**empty, outputs=[CANARY])
    chained = RuntimeError("outer")
    chained.__cause__ = ValueError(CANARY)
    assert CANARY in mf4.sink_text(**empty, errors=[chained])

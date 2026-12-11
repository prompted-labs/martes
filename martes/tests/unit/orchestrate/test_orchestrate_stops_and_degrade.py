"""Stops, partial answers and degraded write-ups (plan S-47; T-4 exit codes; B-3, B-4; MF-4).

A named failure ends the run with its exit code and a finished run row; a withheld write-up, an
unavailable optional source, a truncated provider or a skipped dossier never stop it, and each is
said in the coverage gaps. A bad interpret output leaves no input value in the error.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.contracts.query_spec import QuerySpec
from martes.contracts.write_up import WriteUp, WriteUpSentence
from martes.egress import DependencyAuthFailed, DependencyUnavailable
from martes.llm import TypedOutputFailed
from martes.obs.counters import m1_counter
from martes.obs.records import m1_event_issues
from martes.orchestrate import SpendCapReached, TriageOptions
from martes.state import RunRow
from martes.state import read_run as _read_run


def read_run(database: Any, run_id: str) -> RunRow:
    row = _read_run(database, run_id)
    assert row is not None
    return row


STAGES = ("interpret", "fetch", "dossier", "rank", "writeup", "validate", "render")


def stage_lines(log: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    """Every stage and bind-check line as a log record dict, as the registry check reads it."""
    lines = []
    for r in log.records:
        if r.getMessage().startswith("triage_") or r.getMessage() == "daemon_bind_check":
            lines.append(
                {
                    "ts": "2026-11-29T12:00:00.000Z",
                    "level": r.levelname.lower(),
                    "component": "martes.orchestrate",
                    "event": r.getMessage(),
                    "schema": "martes.log/1",
                    "run_id": "orch1",
                    **dict(getattr(r, "martes_fields", {})),
                }
            )
    return lines


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="martes")
    return caplog


def bad_spec(value: str) -> QuerySpec:
    """A spec that passes no validation: built without it, carrying ``value`` as a material."""
    return QuerySpec.model_construct(
        material_class=value, hard_filters=[], preferences=[], fuzzy_defaults=[], mode="triage"
    )


# ---------------------------------------------------------------------- interpret


def test_an_invalid_interpret_output_is_exit_4_and_leaves_no_input_value_in_the_error(
    world: Any, log: pytest.LogCaptureFixture
) -> None:
    world.daemon.spec = bad_spec(world.canary)

    with pytest.raises(TypedOutputFailed) as caught:
        world.run()

    link: BaseException | None = caught.value
    text = []
    while link is not None:
        text.append(f"{link} {link!r} {vars(link)}")
        link = link.__cause__ or link.__context__
    assert world.canary not in "\n".join(text)
    assert caught.value.reason_code == "query_spec_invalid"
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code, row.query_spec) == ("failed", 4, None)
    assert world.mp.calls == 0 and world.daemon.remote_calls == 1
    everything = " ".join(
        f"{r.getMessage()} {getattr(r, 'martes_fields', {})} {r.exc_info}" for r in log.records
    )
    assert world.canary not in everything


def test_an_interpret_output_of_the_wrong_contract_is_exit_4(world: Any) -> None:
    world.daemon.spec = WriteUp(
        sentences=[WriteUpSentence(text="A sentence.", evidence_ids=["db:x"], candidate_slot=1)]
    )

    with pytest.raises(TypedOutputFailed) as caught:
        world.run()

    assert caught.value.reason_code == "query_spec_wrong_contract"
    assert read_run(world.database, "orch1").exit_code == 4


def test_a_spec_for_the_other_mode_is_refused(world: Any) -> None:
    world.daemon.spec = world.daemon.spec.model_copy(update={"mode": "ask"})

    with pytest.raises(TypedOutputFailed) as caught:
        world.run()

    assert caught.value.reason_code == "query_spec_mode_mismatch"


# ---------------------------------------------------------------------- spend and time


def test_reaching_the_spend_cap_after_interpret_is_exit_7_before_the_fetch(world: Any) -> None:
    config = world.configured(extra="[spend]\ncap_per_run = 0.0004\n")

    with pytest.raises(SpendCapReached) as caught:
        world.run(config=config)

    assert caught.value.exit_code == 7
    assert world.mp.calls == 0
    assert world.daemon.events[-1] == "chat:martes.prompt.query_spec"
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("failed", 7)


def test_a_cap_of_zero_refuses_the_first_remote_call(world: Any) -> None:
    config = world.configured(extra="[spend]\ncap_per_run = 0.0\n")

    with pytest.raises(SpendCapReached):
        world.run(config=config)

    assert world.daemon.remote_calls == 0


def test_answer_on_spend_cap_returns_the_ranking_with_the_write_up_skipped(world: Any) -> None:
    config = world.configured(extra="[spend]\ncap_per_run = 0.0004\n")

    outcome = world.run(config=config, options=TriageOptions(answer_on_spend_cap=True))

    assert (outcome.exit_code, outcome.status) == (1, "partial")
    assert outcome.partial_reasons == ("spend_cap",)
    assert world.daemon.events[-1] == "chat:martes.prompt.query_spec"
    result = outcome.result
    assert (result.writeup_status.state, result.writeup_status.reason) == ("withheld", "spend_cap")
    assert [c.rank for c in result.candidates] == [1, 2, 3]
    assert "spend_cap_reached" in result.coverage.gaps
    assert outcome.rendered
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("partial", 1)


def test_an_exhausted_time_budget_skips_the_write_up_and_is_a_partial_answer(world: Any) -> None:
    outcome = world.run(options=TriageOptions(budget_minutes=1e-9))

    assert (outcome.exit_code, outcome.partial_reasons) == (1, ("time_budget",))
    assert outcome.result.writeup_status.reason == "time_budget"
    assert "time_budget_reached" in outcome.result.coverage.gaps
    assert [c.rank for c in outcome.result.candidates] == [1, 2, 3]


def test_a_write_up_that_outlasts_the_time_budget_is_cut_and_the_ranking_stands(
    world: Any,
) -> None:
    world.daemon.writeup_delay = 5.0

    outcome = world.run(options=TriageOptions(budget_minutes=0.05 / 60))

    assert (outcome.exit_code, outcome.partial_reasons) == (1, ("time_budget",))
    assert outcome.result.writeup_status.reason == "time_budget"
    assert read_run(world.database, "orch1").status == "partial"


def test_bad_flags_are_configuration_errors_before_anything_is_sent(world: Any) -> None:
    for options in (TriageOptions(budget_minutes=0), TriageOptions(preset="no_such_preset")):
        with pytest.raises(ConfigInvalid):
            world.run(options=options)
    assert world.daemon.events == [] and world.opened == 0


# ---------------------------------------------------------------------- a degraded write-up


def test_a_write_up_the_model_cannot_type_is_withheld_and_the_run_still_completes(
    world: Any,
) -> None:
    world.daemon.writeup = lambda _document: TypedOutputFailed("writeup")

    outcome = world.run()

    assert (outcome.exit_code, outcome.status) == (0, "complete")
    assert outcome.result.writeup_status.state == "withheld"
    assert outcome.result.writeup_status.reason == "validation"
    assert [c.rank for c in outcome.result.candidates] == [1, 2, 3]
    assert all(c.rationale_sentences == [] for c in outcome.result.candidates)
    assert outcome.rendered


def test_a_write_up_that_fails_validation_is_withheld_whole(
    world: Any, log: pytest.LogCaptureFixture
) -> None:
    def foreign(document: dict[str, Any]) -> WriteUp:
        return WriteUp(
            sentences=[
                WriteUpSentence(
                    text="Candidate 1 is excellent.",
                    evidence_ids=["db:not-in-this-run"],
                    candidate_slot=1,
                )
            ]
        )

    world.daemon.writeup = foreign
    failed = m1_counter("triage_validate_count")
    before = failed.value(outcome="failed", reason_code="validation_failed")

    outcome = world.run()

    assert outcome.exit_code == 0
    assert outcome.result.writeup_status.state == "withheld"
    assert failed.value(outcome="failed", reason_code="validation_failed") == before + 1
    validate = [line for line in stage_lines(log) if line["event"] == "triage_validate"]
    assert [(line["level"], line["reason_code"]) for line in validate] == [
        ("error", "validation_failed")
    ]
    assert all(m1_event_issues(line) == [] for line in validate)


def test_no_ranked_candidate_means_no_write_up_call(world: Any) -> None:
    world.mp.docs = []

    outcome = world.run()

    assert world.daemon.events == [
        "read_tags",
        *(["classify_fixed:shape_validation"] * 4),
        "classify_fixed:policy_decision",
        "classify",
        "chat:martes.prompt.query_spec",
    ]
    assert outcome.result.candidates == []
    assert outcome.result.writeup_status.reason == "no_candidates"
    assert (outcome.exit_code, outcome.status) == (0, "complete")


# ---------------------------------------------------------------------- coverage gaps


def test_an_unavailable_optional_source_is_a_gap_and_not_a_stop(world: Any) -> None:
    world.optimade["cod"].error = DependencyUnavailable("optimade-cod", "egress_timeout")

    outcome = world.run()

    result = outcome.result
    assert outcome.exit_code == 0
    assert "unavailable_cod" in result.coverage.gaps
    assert [s.provider for s in result.sources] == ["materials_project", "oqmd"]


def test_a_truncated_provider_is_reported_and_reaches_the_ranker(world: Any) -> None:
    world.optimade["oqmd"].more = True

    outcome = world.run()

    assert "truncated_oqmd" in outcome.result.coverage.gaps


def test_a_required_source_that_fails_is_its_own_named_error(world: Any) -> None:
    world.mp.error = DependencyAuthFailed("materials_project", "credential_rejected")

    with pytest.raises(DependencyAuthFailed):
        world.run()

    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("failed", 3)
    assert world.daemon.events[-1] == "chat:martes.prompt.query_spec"


# ---------------------------------------------------------------------- an internal error


def test_an_unnamed_error_leaves_the_run_row_running_as_a_crash_does(
    world: Any, log: pytest.LogCaptureFixture
) -> None:
    world.mp.error = RuntimeError(f"boom {world.canary}")

    with pytest.raises(RuntimeError):
        world.run()

    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("running", None)
    fetch = [line for line in stage_lines(log) if line["event"] == "triage_fetch"]
    assert [(line["level"], line["reason_code"], line["error_type"]) for line in fetch] == [
        ("error", "internal_error", "UnclassifiedError")
    ]
    assert world.canary not in json.dumps(stage_lines(log))


# ---------------------------------------------------------------------- the stage lines


def test_every_stage_line_and_counter_is_a_valid_registry_event(
    world: Any, log: pytest.LogCaptureFixture
) -> None:
    before = {s: m1_counter(f"triage_{s}_count").value(outcome="ok") for s in STAGES}

    world.run()

    lines = stage_lines(log)
    assert [line["event"] for line in lines if line["event"].startswith("triage_")] == [
        f"triage_{s}" for s in STAGES
    ]
    for line in lines:
        assert m1_event_issues(line) == [], line
        assert line["level"] == "info"
    assert all("duration_ms" in line for line in lines if line["event"].startswith("triage_"))
    for stage in STAGES:
        assert m1_counter(f"triage_{stage}_count").value(outcome="ok") == before[stage] + 1


def test_a_failed_stage_line_carries_the_closed_reason_and_its_error_class(
    world: Any, log: pytest.LogCaptureFixture
) -> None:
    world.daemon.spec = bad_spec("x")

    with pytest.raises(TypedOutputFailed):
        world.run()

    (line,) = [x for x in stage_lines(log) if x["event"] == "triage_interpret"]
    assert (line["level"], line["reason_code"]) == ("error", "typed_output_failed")
    assert m1_event_issues(line) == []

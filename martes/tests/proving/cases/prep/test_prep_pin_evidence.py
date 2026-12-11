"""S-56 (S-53a): the pin-evidence case refuses on any daemon transport or ``/api/tags`` read.

Offline. The three refusals (a daemon client, zone or transport; a socket connect to the daemon
port, which is where an ``/api/tags`` read has to go; the harness's ``base_site`` bootstrap read),
the daemon-zone counter reading, the evidence collection over a synthetic fetcher, and the judge.
No network is used: the guard tests connect only to a loopback listener the test itself opens, and
the daemon-port tests are refused by the guard before any connect.

The engine program (``proving.cases.engine.prog_pin_evidence``, C-3 Route A) is tested here too:
its guard must be a byte-identical copy of this module's (precondition P2, so the control cannot
drift), its execution context must equal this module's constant, its stdin document takes only
``request_key``/``query_spec`` (never member material), its count-only key check scrubs the
report before writing and refuses to write the key, and the relay leg's body refuses an
unscoped or mismatched run id and an unreadable report.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import io
import json
import os
import socket
from collections.abc import Sequence
from dataclasses import fields
from pathlib import Path
from typing import Any, Final

import pytest

import proving.cases.prep.flows as flows_module
import proving.cases.prep.pin_evidence as pin_evidence_module
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.query_spec import QuerySpec
from martes.egress import DaemonZone
from martes.evidence import FetchOutcome
from martes.evidence.errors import CasRefused, EvidenceQueryUnderspecified
from martes.evidence.fetch import SourceStatus
from martes.evidence.normalize import MP_PROVIDER
from martes.llm import DaemonClient
from martes.obs.counters import counter, counters_snapshot
from martes.state import Database, prepare_data_directory
from martes.state.errors import DataDirectoryUnsafe
from martes.state.evidence_schema import StoredEvidence, insert_evidence
from proving.cases import harness as harness_module
from proving.cases.engine import prog_pin_evidence
from proving.cases.prep.pin_evidence import (
    EXECUTION_CONTEXT,
    PIN_EVIDENCE_SCHEMA,
    REPORT_NAME,
    REQUESTS_FILE,
    REQUIRED_PROVIDER,
    S56_BUDGET_MARGIN_S,
    S56_BUDGET_PER_REQUEST_S,
    S56_MEASURED_MAX_PER_REQUEST_S,
    S56_MEASURED_MEAN_PER_REQUEST_S,
    SINK_REPORT_ROOT,
    ZeroDaemonGuard,
    collect_evidence,
    daemon_zone_total,
    fetch_pin_evidence,
    judge_pin_evidence,
    load_pinned_specs,
    pin_evidence_budget,
    refuse_base_site,
    refuse_daemon_objects,
    relay_body,
    spec_payload,
)
from proving.cases.pt10.pins import MARTES_ROOT
from proving.runner.budget import LegBudget
from proving.runner.compose import ComposeInvocation
from proving.runner.errors import RunnerRefused

DAEMON_PORT: Final = 11434
TS: Final = "2026-11-29T10:00:00Z"
ENGINE_PROGRAM_SOURCE: Final = Path(prog_pin_evidence.__file__).resolve()


# ------------------------------------------------------------------ the three refusals


def test_the_guard_refuses_and_counts_a_connect_to_the_daemon_port() -> None:
    with ZeroDaemonGuard() as guard:
        client = socket.socket()
        try:
            with pytest.raises(RunnerRefused) as caught:
                client.connect(("127.0.0.1", DAEMON_PORT))
            assert caught.value.reason_code == "daemon_contact_refused"
            with pytest.raises(RunnerRefused):
                client.connect_ex(("host.docker.internal", DAEMON_PORT))
        finally:
            client.close()
    assert guard.refused == 2


def test_the_guard_lets_other_loopback_ports_through_and_restores_the_socket() -> None:
    original = socket.socket.connect
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        with ZeroDaemonGuard() as guard, socket.socket() as client:
            client.connect(("127.0.0.1", port))
        assert guard.refused == 0
    assert socket.socket.connect is original


def test_the_guard_restores_the_socket_after_an_error() -> None:
    original = socket.socket.connect
    with pytest.raises(RuntimeError), ZeroDaemonGuard():
        raise RuntimeError("inside")
    assert socket.socket.connect is original


@pytest.mark.parametrize("cls", [DaemonClient, DaemonZone])
def test_a_daemon_client_or_zone_is_refused(cls: type) -> None:
    with pytest.raises(RunnerRefused) as caught:
        refuse_daemon_objects(object(), object.__new__(cls))
    assert caught.value.reason_code == "daemon_transport_refused"


def test_other_objects_are_not_refused() -> None:
    refuse_daemon_objects(object(), "text", 1)


class FakeHarness:
    def base_site(self) -> dict[str, Any]:  # the real one reads GET /api/tags
        return {"read": "tags"}


def test_the_harness_bootstrap_read_is_replaced_by_a_refusal() -> None:
    harness = FakeHarness()
    assert harness.base_site() == {"read": "tags"}
    refuse_base_site(harness)
    with pytest.raises(RunnerRefused) as caught:
        harness.base_site()
    assert caught.value.reason_code == "bootstrap_reads_tags_refused"


def test_the_fetch_refuses_a_daemon_client_as_its_fetcher(tmp_path: Path) -> None:
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        with pytest.raises(RunnerRefused) as caught:
            asyncio.run(
                fetch_pin_evidence(
                    object.__new__(DaemonClient),
                    database,
                    [],
                    run_prefix="x",
                    preset_elements=lambda _spec: (),
                )
            )
        assert caught.value.reason_code == "daemon_transport_refused"
    finally:
        database.close()


# ------------------------------------------------------------------ the counter reading


def test_the_daemon_zone_total_counts_daemon_series_and_daemon_denials_only() -> None:
    before = counters_snapshot()
    assert daemon_zone_total(before, counters_snapshot()) == 0
    counter("egress_endpoint_refused_count").add(zone="internal", reason_code="x")
    counter("egress_denied_count").add(zone="service", reason_code="x")
    assert daemon_zone_total(before, counters_snapshot()) == 0
    counter("egress_daemon_admitted_count").add(1, path="/api/tags", model_tag="none")
    counter("egress_denied_count").add(zone="daemon", reason_code="x")
    assert daemon_zone_total(before, counters_snapshot()) == 2


# ------------------------------------------------------------------ the collection


class RowFetcher:
    """A fetcher that writes one synthetic normalised row per request (no network)."""

    def __init__(self, *, version: str | None = "2026.09.28", status: str = "ok") -> None:
        self.version = version
        self.status = status
        self.calls: list[str] = []

    async def fetch(
        self,
        spec: QuerySpec,
        *,
        run_id: str,
        database: Database,
        preset_required_elements: Sequence[str] = (),
    ) -> FetchOutcome:
        self.calls.append(run_id)
        record = EvidenceRecord(
            evidence_id=f"db:{run_id}-1",
            kind="composition",
            provider="materials_project",
            source_record_id="mp-1",
            formula="NaCl",
            source_url="https://next-gen.materialsproject.org/materials/mp-1",
            retrieved_at=TS,
            content_hash="a" * 64,
            database_version=self.version,
        )
        insert_evidence(
            database,
            [
                StoredEvidence(
                    record=record, fetch_run_id=run_id, anchor="record", body_sha256="b" * 64
                )
            ],
        )
        status = SourceStatus(
            provider="materials_project",
            required=True,
            status=self.status,  # type: ignore[arg-type]
            reason_code=None if self.status == "ok" else "unavailable",
            database_version=self.version,
            record_count=1,
            truncated=False,
        )
        return FetchOutcome(run_id=run_id, sources=(status,), evidence_count=1)


class Unplannable(RowFetcher):
    """Refuses the second request exactly as the product's planner does (the B1 shape)."""

    async def fetch(self, spec: QuerySpec, **kwargs: Any) -> FetchOutcome:
        if len(self.calls) == 1:
            self.calls.append("unplannable")
            raise EvidenceQueryUnderspecified("no_required_elements")
        return await super().fetch(spec, **kwargs)


def _specs(count: int = 2) -> list[tuple[str, QuerySpec]]:
    return load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)[:count]


def test_the_pinned_requests_load_as_seven_query_specs() -> None:
    specs = load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)
    assert len(specs) == 7
    assert len({key for key, _ in specs}) == 7


def _report(tmp_path: Path, fetcher: RowFetcher, count: int = 2) -> dict[str, Any]:
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        return asyncio.run(
            fetch_pin_evidence(
                fetcher,
                database,
                _specs(count),
                run_prefix="r",
                preset_elements=lambda _spec: (),
            )
        )
    finally:
        database.close()


def test_the_collection_records_rows_by_request_and_reads_zero_daemon_contact(
    tmp_path: Path,
) -> None:
    fetcher = RowFetcher()
    report = _report(tmp_path, fetcher)
    assert fetcher.calls == ["r0", "r1"]
    assert report["schema"] == PIN_EVIDENCE_SCHEMA
    assert report["context"] == EXECUTION_CONTEXT
    assert report["daemon_zone_total"] == 0
    assert report["daemon_contact_refused"] == 0
    assert report["tags_reads_logged"] == 0
    assert report["raw_bodies_stored"] == 0
    rows = [r for body in report["requests"].values() for r in body["evidence"]]
    assert len(rows) == 2
    assert {r["provider"] for r in rows} == {"materials_project"}
    assert all(r["retrieved_at"] == TS and r["database_version"] for r in rows)
    assert not any("body" in key for r in rows for key in r)


def test_a_fetcher_that_reaches_for_the_daemon_is_refused_and_counted(tmp_path: Path) -> None:
    class Reaching(RowFetcher):
        async def fetch(self, spec: QuerySpec, **kwargs: Any) -> FetchOutcome:
            with socket.socket() as sock:
                sock.connect(("127.0.0.1", DAEMON_PORT))
            raise AssertionError("unreachable")  # pragma: no cover

    with pytest.raises(RunnerRefused) as caught:
        _report(tmp_path, Reaching())
    assert caught.value.reason_code == "daemon_contact_refused"


def test_collect_evidence_alone_also_refuses_a_daemon_fetcher(tmp_path: Path) -> None:
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        with pytest.raises(RunnerRefused):
            asyncio.run(
                collect_evidence(object.__new__(DaemonClient), database, [], run_prefix="r")
            )
    finally:
        database.close()


# ------------------------------------------------------------------ the judge


def _judged(report: dict[str, Any] | None, expected: int = 2) -> Any:
    return judge_pin_evidence("S-56.pinevidence", report, expected_requests=expected)


def test_a_complete_zero_daemon_report_holds(tmp_path: Path) -> None:
    outcome = _judged(_report(tmp_path, RowFetcher()))
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["daemon_zone_total"] == 0
    assert outcome.measures["pinned_requests"] == 2
    assert outcome.measures["execution_context"] == EXECUTION_CONTEXT


def test_the_judge_fails_each_broken_part_of_the_criterion(tmp_path: Path) -> None:
    good = _report(tmp_path, RowFetcher())

    def broken(**changes: Any) -> Any:
        return _judged({**good, **changes})

    assert "daemon_zone_counter_not_zero" in broken(daemon_zone_total=1).failures
    assert "daemon_contact_attempted" in broken(daemon_contact_refused=1).failures
    assert "tags_read_logged" in broken(tags_reads_logged=1).failures
    assert "raw_body_stored" in broken(raw_bodies_stored=1).failures
    assert "execution_context_not_stated" in broken(context="host").failures
    assert "pinned_request_count_mismatch" in _judged(good, expected=7).failures
    assert _judged(None).failures == ("pin_evidence_report_missing", "no_real_call_observed")


def test_a_not_published_database_version_is_recorded_and_accepted(tmp_path: Path) -> None:
    """B3 (S-56u): a source that publishes no database version (the OPTIMADE path) records the
    explicit ``not_published`` per-source state, and its rows are not value gaps."""
    report = _report(tmp_path, RowFetcher(version=None))
    body = next(iter(report["requests"].values()))
    assert body["sources"][0]["database_version_state"] == (
        pin_evidence_module.NOT_PUBLISHED_VERSION_STATE
    )
    assert _judged(report).status == "holds"


def test_a_row_that_loses_a_version_under_a_publishing_source_still_fails(tmp_path: Path) -> None:
    """B3 (S-56u): the acceptance is scoped to the recorded state -- a source whose entry
    reports a database version (state ``published``) still fails on rows that carry none."""
    report = _report(tmp_path, RowFetcher())
    for body in report["requests"].values():
        for row in body["evidence"]:
            row["database_version"] = None
    outcome = _judged(report)
    assert "value_without_source_time_or_version" in outcome.failures


def test_an_unplannable_request_records_itself_and_the_batch_survives(tmp_path: Path) -> None:
    """B1 (S-56u): the product planner's refusal is one request's outcome, never the batch's.
    Before the fix the second pinned request's unplannable spec aborted the whole batch -- the
    live run had already fetched 16,582 rows for the first request and then lost them all with
    the report. The same shape through the reference composition: the first request keeps its
    evidence, the second is recorded ``not_plannable`` with the product's own reason code, and
    the judge reports that request's ``no_evidence_`` failure instead of losing the case."""
    fetcher = Unplannable()
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        report = asyncio.run(
            fetch_pin_evidence(
                fetcher, database, _specs(2), run_prefix="r", preset_elements=lambda _spec: ()
            )
        )
    finally:
        database.close()
    bodies = list(report["requests"].values())
    assert bodies[0]["evidence"] and fetcher.calls == ["r0", "unplannable"]
    assert bodies[1] == {
        "status": "not_plannable",
        "reason_code": "no_required_elements",
        "sources": [],
        "evidence": [],
    }
    assert _judged(report).failures == ("no_evidence_g1",)


def test_an_unavailable_source_fails(tmp_path: Path) -> None:
    """F-3 (S-56v): the product's real shape for a failed OPTIMADE source is
    ``database_version=None`` recorded ``not_published`` (``fetch.py`` returns exactly that);
    the fixture pairs that shape with the failure the judge must still report."""
    outcome = _judged(_report(tmp_path, RowFetcher(status="unavailable", version=None)))
    assert "source_unavailable_materials_project" in outcome.failures


# ------------------------------------------------ the version-exemption judge rule (S-56v)


def test_an_entry_whose_label_disagrees_with_its_own_version_still_fails(tmp_path: Path) -> None:
    """F-1 (S-56v): the exemption is derived from the entry's own ``database_version``, never
    from its self-asserted label alone -- the shipped 1527f4c judge honoured the bare label and
    excused a row that lost a version its source published (gaps=0, holds). Now the label and
    the data must agree: an entry carrying a version is a publishing source whatever it says
    about itself."""
    report = _report(tmp_path, RowFetcher())
    body = next(iter(report["requests"].values()))
    body["sources"][0]["database_version_state"] = pin_evidence_module.NOT_PUBLISHED_VERSION_STATE
    for row in body["evidence"]:
        row["database_version"] = None
    outcome = _judged(report)
    assert "value_without_source_time_or_version" in outcome.failures


def test_a_published_entry_anywhere_keeps_its_rows_failing(tmp_path: Path) -> None:
    """F-5/F-1 (S-56v): a provider with a published entry among its ``ok`` entries is never
    exempt, in either order of its entries (the label-only map was last-wins and excused the
    published-first duplicate)."""
    report = _report(tmp_path, RowFetcher())
    body = next(iter(report["requests"].values()))
    published = dict(body["sources"][0])
    labelled = {**published, "database_version": None}
    labelled["database_version_state"] = pin_evidence_module.NOT_PUBLISHED_VERSION_STATE
    for row in body["evidence"]:
        row["database_version"] = None
    for order, entries in (
        ("published-first", [published, labelled]),
        ("labelled-first", [labelled, published]),
    ):
        body["sources"] = entries
        outcome = _judged(report)
        assert "value_without_source_time_or_version" in outcome.failures, order


def test_a_failed_source_never_excuses_its_rows(tmp_path: Path) -> None:
    """F-3/M7 (S-56v): a not-``ok`` entry's ``not_published`` label is not honoured -- the
    exemption is derived only from a ``status ok`` entry (the product's own failed OPTIMADE
    shape is an entry with no version; a report that pairs it with rows must not be excused)."""
    report = _report(tmp_path, RowFetcher(version=None))
    body = next(iter(report["requests"].values()))
    body["sources"][0]["status"] = "unavailable"
    body["sources"][0]["reason_code"] = "unavailable"
    outcome = _judged(report)
    assert "value_without_source_time_or_version" in outcome.failures


def test_a_row_whose_provider_the_map_never_names_fails_closed(tmp_path: Path) -> None:
    """F-3/M14 (S-56v): a row whose provider no source entry names is a gap -- the lookup never
    defaults to the exemption."""
    report = _report(tmp_path, RowFetcher(version=None))
    for body in report["requests"].values():
        body["sources"] = []
    outcome = _judged(report)
    assert "value_without_source_time_or_version" in outcome.failures


# ------------------------------------------ provider availability (the change record § 1, F-6)


def _optional_source(
    provider: str, status: str, reason_code: str | None, *, version: str | None = None
) -> dict[str, Any]:
    """An OPTIMADE-shaped source entry, the shape the product's fetch records."""
    return {
        "provider": provider,
        "status": status,
        "reason_code": reason_code,
        "database_version": version,
        "database_version_state": (
            pin_evidence_module.NOT_PUBLISHED_VERSION_STATE if version is None else "published"
        ),
        "record_count": 0 if status != "ok" else 1,
        "truncated": False,
    }


def test_the_required_provider_is_the_products_own_constant() -> None:
    """Amendment 4 § 1: the required provider is the product's ``MP_PROVIDER``, imported --
    never a case-layer copy a provider rename could desynchronise."""
    assert REQUIRED_PROVIDER == MP_PROVIDER == "materials_project"


def test_the_required_provider_down_still_fails(tmp_path: Path) -> None:
    """(a) ``materials_project`` stays required: an entry of it that is not ok fails
    ``source_unavailable_materials_project`` exactly as before the change record, whatever the
    optional providers do."""
    report = _report(tmp_path, RowFetcher(status="unavailable", version=None))
    for body in report["requests"].values():
        body["sources"].append(_optional_source("cod", "unavailable", "egress_timeout"))
    outcome = _judged(report)
    assert outcome.status == "fails"
    assert "source_unavailable_materials_project" in outcome.failures


def test_an_optional_provider_down_is_recorded_not_failed(tmp_path: Path) -> None:
    """(b) the change record's disclosure shape: an optional provider (cod) not ok in both
    requests fails nothing, and is named in the outcome's ``providers_unavailable`` measure
    with the per-request count -- the disclosure replaces the failure, and nothing is dropped
    (each request keeps its own ``sources`` entry for it)."""
    report = _report(tmp_path, RowFetcher())
    for body in report["requests"].values():
        body["sources"].append(_optional_source("cod", "unavailable", "dependency_auth_failed"))
    outcome = _judged(report)
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["providers_unavailable"] == {"cod": 2}
    assert outcome.measures["providers"] == ["cod", "materials_project"]


def test_two_optional_providers_down_are_counted_per_request(tmp_path: Path) -> None:
    """(d) two optional providers down across the seven pinned requests: the counts are
    per-request-correct (cod in all seven, oqmd in two) and nothing else fails."""
    report = _report(tmp_path, RowFetcher(), count=7)
    for index, body in enumerate(report["requests"].values()):
        body["sources"].append(_optional_source("cod", "unavailable", "egress_timeout"))
        if index >= 5:
            body["sources"].append(_optional_source("oqmd", "unavailable", "egress_timeout"))
    outcome = _judged(report, expected=7)
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["providers_unavailable"] == {"cod": 7, "oqmd": 2}


def test_an_optional_provider_up_with_a_bad_row_still_fails(tmp_path: Path) -> None:
    """(c) judging is unchanged for an optional provider that IS ok: its ``ok`` entry carries
    a version, so a row of its losing that version is a value gap, exactly as before."""
    report = _report(tmp_path, RowFetcher())
    body = next(iter(report["requests"].values()))
    body["sources"].append(_optional_source("cod", "ok", None, version="2026.11.01"))
    body["evidence"].append(
        {
            "provider": "cod",
            "kind": "composition",
            "source_record_id": "cod-1",
            "formula": "Si",
            "value": 2.33,
            "unit": "g/cm3",
            "retrieved_at": TS,
            "source_url": "https://www.crystallography.net/cod/1",
            "database_version": None,
        }
    )
    outcome = _judged(report)
    assert "value_without_source_time_or_version" in outcome.failures


# --------------------------------------------- the one-off budget (the change record § 2, FU-M1-53)


def test_the_s56_budget_is_sized_from_the_measured_cadence() -> None:
    """The engine one-off's budget is sized from the work: one call, one request per pinned
    spec, a per-request allowance at or above the live run's measured mean (121.0 s) and
    maximum (140.7 s), plus the margin. The 600 s default that killed the live run is far
    below the sized budget, and the basis names the measurement -- never
    ``launcher_default``."""
    specs = load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)
    budget = pin_evidence_budget(len(specs))
    assert isinstance(budget, LegBudget)
    assert (budget.calls, budget.requests_per_call) == (1, len(specs))
    assert S56_BUDGET_PER_REQUEST_S >= S56_MEASURED_MAX_PER_REQUEST_S
    assert budget.seconds == len(specs) * S56_BUDGET_PER_REQUEST_S + S56_BUDGET_MARGIN_S
    assert budget.seconds > len(specs) * S56_MEASURED_MEAN_PER_REQUEST_S
    assert budget.seconds > 600.0
    # the run record prints this string: the arithmetic and the measurement, legible on its
    # own -- never ``launcher_default``
    assert budget.basis == "s56.1x7x180.0s+120.0s.from.measured.mean=121.0s"


def test_the_flow_budgets_the_engine_one_off_from_the_pinned_work() -> None:
    """The S-56 flow hands ``pin_evidence_budget(len(specs))`` to the engine ``run_program``
    call (the pre-fix flow had no way to pass a budget at all). The relay leg's ``run_leg``
    call stays budget-free, so every other one-off still runs on the launcher default."""
    fn = _function_def(_flows_source(), "flow_pin_evidence")
    programs = [
        call
        for call in ast.walk(fn)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "run_program"
    ]
    assert len(programs) == 1
    budget_kws = [kw for kw in programs[0].keywords if kw.arg == "budget"]
    assert len(budget_kws) == 1
    value = budget_kws[0].value
    assert isinstance(value, ast.Call) and getattr(value.func, "id", None) == "pin_evidence_budget"
    legs = [
        call
        for call in ast.walk(fn)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "run_leg"
    ]
    assert len(legs) == 1 and all(kw.arg != "budget" for kw in legs[0].keywords)


def test_the_harness_threads_the_budget_into_the_one_off() -> None:
    """The budget reaches ``_one_off`` -- and from there the launcher -- through both engine
    flow functions (``run_engine``, ``run_program``), a parameter they did not expose before
    the change record. A call without one passes ``None``: the compose default is unchanged."""
    budget = pin_evidence_budget(7)
    captured: dict[str, Any] = {}

    class Stub:
        """A harness stub whose ``_one_off`` captures the thread: the two real flow functions
        route the engine one-off through ``run_engine`` into exactly this call (the real
        ``run_engine`` is bound onto the stub, so ``run_program``'s delegation is exercised)."""

        case_id = "S-56"
        run_engine = harness_module.LiveHarness.run_engine

        def _one_off(self, launcher: Any, service: str, command: Any, **kwargs: Any) -> Any:
            captured.update(kwargs, service=service)
            raise RunnerRefused("stop_here")

    with pytest.raises(RunnerRefused):
        harness_module.LiveHarness.run_program(
            Stub(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            "prog_pin_evidence",
            ["--run-id", "p56budgetstub"],
            label="s56-pin-evidence",
            budget=budget,
        )
    assert (captured["service"], captured["budget"]) == ("engine", budget)
    captured.clear()
    with pytest.raises(RunnerRefused):
        harness_module.LiveHarness.run_engine(
            Stub(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            ["true"],
            label="s56",
            budget=budget,
        )
    assert captured["budget"] is budget
    captured.clear()
    with pytest.raises(RunnerRefused):
        harness_module.LiveHarness.run_program(
            Stub(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            "prog_pin_evidence",
            ["--run-id", "p56budgetstub"],
            label="s56-pin-evidence",
        )
    assert captured["budget"] is None


def test_a_run_without_a_budget_still_reports_the_launcher_default() -> None:
    """The launcher's default is unchanged for every other leg and every other one-off: an
    invocation built without a budget records the launcher's own basis (the live run's
    recorded shape)."""
    defaults = {f.name: f.default for f in fields(ComposeInvocation)}
    assert defaults["budget_basis"] == "launcher_default"


# ------------------------------------------------- the plan-fetch census (S-56u, B4)


def test_every_pinned_request_plans_as_a_real_triage_query() -> None:
    """B4 (S-56u): the plan-fetch census, promoted. The proving suite never called the product's
    ``plan_fetch``, so five pinned specs that carry no required element were unplannable (2 of 7
    planned; the live run's batch aborted on the first of them) and the refusal was invisible
    offline. Every pinned request must plan as a real element-anchored triage query -- the
    registry preset's required elements plus the case's own declared anchors
    (``pin_preset_elements``) -- so a pinned spec that cannot be planned fails here, offline,
    before any live fetch spends the budget. Requests are keyed by index only (a recorded
    decision)."""
    from martes.evidence.plan import plan_fetch  # noqa: PLC0415 - the census is about this call
    from proving.cases.prep.pin_evidence import pin_preset_elements  # noqa: PLC0415

    for index, (_key, spec) in enumerate(load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)):
        elements = pin_preset_elements(spec)
        assert elements, f"request {index}: no element anchor"
        plan = plan_fetch(spec, preset_required_elements=elements)
        assert plan.elements, f"request {index}: unplannable by the product's planner"


def test_the_anchor_table_keys_every_class_whose_preset_supplies_no_element() -> None:
    """B2 (S-56u): every pinned class whose registry preset supplies no required element (or
    which has no preset at all) is keyed in ``PIN_ANCHOR_ELEMENTS`` -- the case's own declared
    data -- so a class added without an anchor cannot slip back into a live batch unplanned."""
    from martes.orchestrate.settings import resolve_preset  # noqa: PLC0415
    from martes.registry import package_registry  # noqa: PLC0415
    from proving.cases.prep.pin_evidence import PIN_ANCHOR_ELEMENTS  # noqa: PLC0415

    registry = package_registry()
    for index, (_key, spec) in enumerate(load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)):
        preset_id = resolve_preset(spec, None, registry)
        preset = None if preset_id is None else registry.get_preset(preset_id)
        if preset is None or not preset.required_elements:
            assert spec.material_class in PIN_ANCHOR_ELEMENTS, f"request {index} unanchored"


def test_a_class_whose_preset_carries_elements_is_not_re_anchored() -> None:
    """B2 (S-56u): the anchor adds nothing where the registry preset already names required
    elements, so the first pinned request's plan asks for exactly its preset's element."""
    from martes.evidence.plan import plan_fetch  # noqa: PLC0415
    from proving.cases.prep.pin_evidence import pin_preset_elements  # noqa: PLC0415

    first = load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)[0]
    plan = plan_fetch(first[1], preset_required_elements=pin_preset_elements(first[1]))
    assert plan.elements == ("O",)


# ----------------------------------------------------- the engine program (C-3 Route A, P2)
#
# The fetch now runs in a keyed ``engine`` one-off as ``python -c <source>``. The engine image
# holds no ``proving`` package, so ``ZeroDaemonGuard`` exists there as a byte-identical copy;
# these tests hold the identity, both call sites, and the truthfulness of the constants.


def _program_segments() -> dict[str, str]:
    source = ENGINE_PROGRAM_SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source)
    return {
        node.name: segment
        for node in tree.body
        if isinstance(node, ast.ClassDef | ast.FunctionDef)
        for segment in [ast.get_source_segment(source, node)]
        if segment is not None
    }


def test_the_engine_programs_guard_is_byte_identical_to_the_proving_guard() -> None:
    """P2: one security control, two sites, no drift -- **every** duplicated segment (the
    enumeration itself is proven complete below). The engine program's copies of
    ``ZeroDaemonGuard``, ``_port_of``, ``refuse_daemon_objects``, ``daemon_zone_total``,
    ``_rows``, ``pin_preset_elements`` and ``recorded_version_state`` must be byte-identical to
    the proving module's (docstrings included), so any edit to either copy of any of them fails
    here until both are updated. The last-pairing matters twice: ``recorded_version_state`` is
    the S-56v extraction of the B3 state derivation, whose two copies previously lived under
    different names (``collect_evidence``/``_collect``) where the name census could not pair
    them. A ``daemon_zone_total`` whose counter-set name diverged (the AC-9 re-check's F-2
    escape) is caught here, in the function byte and in the constant equality below."""
    segments = _program_segments()
    for name, obj in (
        ("ZeroDaemonGuard", ZeroDaemonGuard),
        ("_port_of", pin_evidence_module._port_of),
        ("refuse_daemon_objects", refuse_daemon_objects),
        ("daemon_zone_total", daemon_zone_total),
        ("_rows", pin_evidence_module._rows),
        ("pin_preset_elements", pin_evidence_module.pin_preset_elements),
        ("recorded_version_state", pin_evidence_module.recorded_version_state),
    ):
        expected = inspect.getsource(obj).rstrip("\n")
        assert segments[name] == expected, f"the engine program's {name} drifted"


def _source_top_level_names(source: str) -> set[str]:
    """Every top-level name of one module source: definitions (``def`` **and** ``async def``),
    classes and module-level assignments (typed and plain) -- dunder boilerplate excluded. This
    is the complete census the completeness test is stated over."""
    names: set[str] = set()
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return {name for name in names if not name.startswith("__")}


SHARED_DEFINITIONS: Final = frozenset(
    {
        "ZeroDaemonGuard",
        "_port_of",
        "refuse_daemon_objects",
        "daemon_zone_total",
        "_rows",
        "pin_preset_elements",
        "recorded_version_state",
    }
)
"""The shared top-level definitions, byte-compared by the drift test."""
SHARED_CONSTANTS: Final = frozenset(
    {
        "DAEMON_COUNTERS",
        "DAEMON_PORT",
        "EXECUTION_CONTEXT",
        "NOT_PUBLISHED_VERSION_STATE",
        "PIN_ANCHOR_ELEMENTS",
        "PIN_EVIDENCE_SCHEMA",
        "REPORT_NAME",
        "RUN_ID_SHAPE",
        "_EVIDENCE_FIELDS",
        "_NO_HASH",
        "_NO_KEY_ID",
        "_RUN_START_TS",
    }
)
"""The shared top-level constants, value-compared by the constants tests."""


def test_no_other_name_is_shared_between_the_two_copies() -> None:
    """AC-9 F-2 (complete census, was def/class-only): true as written. The two modules share
    exactly ``SHARED_DEFINITIONS | SHARED_CONSTANTS`` -- nineteen names -- every one of them
    covered by either the byte-identity check or a value-equality assertion, so no duplicated
    name can exist outside those checks. ``recorded_version_state`` joined them at S-56v
    because the two copies of the B3 state derivation previously lived under different names
    (``collect_evidence``/``_collect``) and the name census could not pair them. Async
    definitions and module-level assignments are enumerated too (the earlier def/class-only
    census missed both, and three diverging constants survived it)."""
    shared = _source_top_level_names(_proving_source()) & _source_top_level_names(_program_source())
    assert shared == SHARED_DEFINITIONS | SHARED_CONSTANTS


def test_the_duplicated_constants_are_one_value_in_both_copies() -> None:
    """AC-9 F-2: the counter set the two ``daemon_zone_total`` copies read must be one tuple.
    A divergence here would let the engine report 0 daemon contact while the product recorded
    it -- the consult's R-1 failure mode. The full shared-constant set is asserted (the AC-9
    re-check's F-2 tail): the run-start constants and the daemon port are one value in both
    copies too, as are the pinned-fetch anchor table and the not-published version state
    (S-56u) -- the live fetch must record and judge by exactly the case's own values."""
    assert prog_pin_evidence.DAEMON_COUNTERS == pin_evidence_module.DAEMON_COUNTERS
    assert prog_pin_evidence.DAEMON_COUNTERS == (
        "egress_daemon_admitted_count",
        "egress_daemon_responses_count",
    )
    assert prog_pin_evidence._EVIDENCE_FIELDS == pin_evidence_module._EVIDENCE_FIELDS
    assert prog_pin_evidence._RUN_START_TS == pin_evidence_module._RUN_START_TS
    assert prog_pin_evidence._NO_HASH == pin_evidence_module._NO_HASH
    assert prog_pin_evidence._NO_KEY_ID == pin_evidence_module._NO_KEY_ID
    assert prog_pin_evidence.DAEMON_PORT == pin_evidence_module.DAEMON_PORT
    assert prog_pin_evidence.PIN_ANCHOR_ELEMENTS == pin_evidence_module.PIN_ANCHOR_ELEMENTS
    assert prog_pin_evidence.NOT_PUBLISHED_VERSION_STATE == (
        pin_evidence_module.NOT_PUBLISHED_VERSION_STATE
    )


def test_the_engine_programs_refusal_type_mirrors_the_runners() -> None:
    assert str(prog_pin_evidence.RunnerRefused("a_reason")) == str(RunnerRefused("a_reason"))
    assert str(prog_pin_evidence.RunnerRefused("a_reason", "x")) == str(
        RunnerRefused("a_reason", "x")
    )
    refused = prog_pin_evidence.RunnerRefused("daemon_contact_refused")
    assert refused.reason_code == "daemon_contact_refused" and refused.name is None


def _program_source() -> str:
    return ENGINE_PROGRAM_SOURCE.read_text(encoding="utf-8")


def _proving_source() -> str:
    return Path(pin_evidence_module.__file__).read_text(encoding="utf-8")


def _flows_source() -> str:
    return Path(flows_module.__file__).read_text(encoding="utf-8")


def _function_def(source: str, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    tree = ast.parse(source)
    return next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == name
    )


def _resolved_calls(fn: ast.AST) -> list[tuple[str, ast.Call]]:
    """Every call inside ``fn`` with its resolved simple name (a Name id or an Attribute attr)."""
    return [
        (
            getattr(call.func, "id", None) or getattr(call.func, "attr", None) or "",
            call,
        )
        for call in ast.walk(fn)
        if isinstance(call, ast.Call)
    ]


def _zero_daemon_withs(fn: ast.AST) -> list[ast.With]:
    """The ``with`` statements whose context is a ``ZeroDaemonGuard(...)`` call."""
    return [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.With)
        and len(node.items) == 1
        and isinstance(node.items[0].context_expr, ast.Call)
        and getattr(node.items[0].context_expr.func, "id", None) == "ZeroDaemonGuard"
    ]


def _guarded_call_ids(with_node: ast.With) -> set[int]:
    """The ids of every node inside the ``with`` body, so a call can be located structurally."""
    return {id(node) for stmt in with_node.body for node in ast.walk(stmt)}


def test_the_proving_fetch_runs_structurally_inside_the_zero_daemon_guard() -> None:
    """AC-9 F-6 (structural, was a substring match): the proving reference composition holds
    exactly one ``ZeroDaemonGuard`` ``with``, the whole ``collect_evidence`` fetch is called
    inside its body (mutating the source to move the fetch out fails this), and the daemon
    transport is refused at both proving call sites before any fetch."""
    fn = _function_def(_proving_source(), "fetch_pin_evidence")
    withs = _zero_daemon_withs(fn)
    assert len(withs) == 1
    guarded = _guarded_call_ids(withs[0])
    calls = _resolved_calls(fn)
    fetches = [call for name, call in calls if name == "collect_evidence"]
    assert fetches and all(id(call) in guarded for call in fetches)
    assert any(name == "refuse_daemon_objects" for name, _ in calls)
    body = _function_def(_proving_source(), "collect_evidence")
    assert any(name == "refuse_daemon_objects" for name, _ in _resolved_calls(body))


def test_the_engine_fetch_runs_structurally_inside_the_zero_daemon_guard() -> None:
    """AC-9 F-6 (structural, was a substring match): the live fetch path. ``refuse_daemon_
    objects(fetcher)`` must be called at BOTH engine call sites (``_collect`` and
    ``fetch_report``), the ``fetcher.fetch`` await must sit inside ``_collect``, and every
    ``_collect`` call must be inside the ``ZeroDaemonGuard`` ``with`` body of ``fetch_report``.
    Removing the guard call or moving the fetch outside the ``with`` fails here."""
    fetch = _function_def(_program_source(), "fetch_report")
    withs = _zero_daemon_withs(fetch)
    assert len(withs) == 1
    guarded = _guarded_call_ids(withs[0])
    fetch_calls = _resolved_calls(fetch)
    collects = [call for name, call in fetch_calls if name == "_collect"]
    assert collects and all(id(call) in guarded for call in collects)
    assert any(name == "refuse_daemon_objects" for name, _ in fetch_calls)
    collect = _function_def(_program_source(), "_collect")
    collect_calls = _resolved_calls(collect)
    assert any(name == "refuse_daemon_objects" for name, _ in collect_calls)
    assert any(
        name == "fetch"
        and isinstance(call.func, ast.Attribute)
        and getattr(call.func.value, "id", None) == "fetcher"
        for name, call in collect_calls
    )


def test_the_engine_programs_constants_match_the_proving_module() -> None:
    assert prog_pin_evidence.EXECUTION_CONTEXT == EXECUTION_CONTEXT
    assert prog_pin_evidence.PIN_EVIDENCE_SCHEMA == PIN_EVIDENCE_SCHEMA
    assert prog_pin_evidence.REPORT_NAME == REPORT_NAME
    assert prog_pin_evidence.RUN_ID_SHAPE.pattern == pin_evidence_module.RUN_ID_SHAPE.pattern
    assert prog_pin_evidence.PROVING_S56_ROOT == Path("/var/lib/martes") / "proving-s56"
    assert SINK_REPORT_ROOT == Path("/sinks/data") / "proving-s56"


def test_the_engine_programs_guard_refuses_and_restores_the_same_way() -> None:
    original = socket.socket.connect
    with prog_pin_evidence.ZeroDaemonGuard() as guard:
        client = socket.socket()
        try:
            with pytest.raises(prog_pin_evidence.RunnerRefused) as caught:
                client.connect(("127.0.0.1", DAEMON_PORT))
            assert caught.value.reason_code == "daemon_contact_refused"
        finally:
            client.close()
    assert guard.refused == 1
    assert socket.socket.connect is original


def test_the_engine_program_counts_the_daemon_zone_the_same_way() -> None:
    before = counters_snapshot()
    counter("egress_daemon_admitted_count").add(1, path="/api/tags", model_tag="none")
    counter("egress_denied_count").add(zone="daemon", reason_code="x")
    after = counters_snapshot()
    assert daemon_zone_total(before, after) == 2
    assert prog_pin_evidence.daemon_zone_total(before, after) == daemon_zone_total(before, after)


def test_the_engine_collect_executes_and_records_the_product_shape_per_request(
    tmp_path: Path,
) -> None:
    """F-2/F-4 (S-56v): the engine program's ``_collect`` -- the code that runs live in the
    keyed container -- had **no behavioural coverage** (a runtime tracer recorded zero entries
    across the shipped suite). Executed against a stub fetcher, it pins the three things the
    live run turns on: the recorded ``database_version_state`` is derived from the product's own
    fact (``published`` when the source status carries a version -- inverting the derivation
    fails here); the B1 catch is pinned on its **exact class** (a planner refusal is recorded
    per request -- widening the catch to ``ValueError`` or ``EvidenceError`` fails here, which
    is the live-run regression returning); and any other evidence error still propagates."""
    database = Database.open(prepare_data_directory(tmp_path / "data"))

    failing = CasRefused("not_bytes")

    class Raising(RowFetcher):
        """Raises a planner-unrelated evidence error from its fetch."""

        async def fetch(self, spec: QuerySpec, **kwargs: Any) -> FetchOutcome:
            raise failing

    try:
        ok = asyncio.run(
            prog_pin_evidence._collect(
                RowFetcher(), database, _specs(2), run_prefix="r", preset_elements=lambda _s: ()
            )
        )
        bodies = list(ok.values())
        entry = bodies[0]["sources"][0]
        assert entry["database_version"] == "2026.09.28"
        assert entry["database_version_state"] == "published"
        assert bodies[0]["evidence"][0]["database_version"] == "2026.09.28"
        assert "status" not in bodies[0]
        # the B1 catch on its exact class, in the engine copy (M13b's shape)
        refused = asyncio.run(
            prog_pin_evidence._collect(
                Unplannable(), database, _specs(2), run_prefix="s", preset_elements=lambda _s: ()
            )
        )
        bodies = list(refused.values())
        assert bodies[1] == {
            "status": "not_plannable",
            "reason_code": "no_required_elements",
            "sources": [],
            "evidence": [],
        }
        # any other evidence error is never recorded as a planning failure (M15/M3's shape)
        with pytest.raises(CasRefused):
            asyncio.run(
                prog_pin_evidence._collect(
                    Raising(), database, _specs(2), run_prefix="t", preset_elements=lambda _s: ()
                )
            )
    finally:
        database.close()


# ----------------------------------------------------------------- the stdin specs


def test_the_engine_input_round_trips_the_pinned_specs() -> None:
    specs = load_pinned_specs(MARTES_ROOT / REQUESTS_FILE)
    back = prog_pin_evidence.read_specs(io.BytesIO(spec_payload(specs)))
    assert [key for key, _ in back] == [key for key, _ in specs]
    assert [spec for _, spec in back] == [spec for _, spec in specs]


@pytest.mark.parametrize(
    "document",
    [
        b'{"requests": [{"request_key": "k", "query_spec": {}, "member_id": "m"}]}',
        b'{"requests": [{"request_key": "k", "text_sha256": "a", "query_spec": {}}]}',
        b'{"requests": [{"query_spec": {}}]}',
        b'{"requests": [{"request_key": ""}]}',
        b'{"requests": {}}',
        b'{"other": []}',
        b"not json",
    ],
    ids=[
        "member_id_key",
        "text_hash_key",
        "missing_request_key",
        "empty_request_key",
        "requests_not_a_list",
        "wrong_document",
        "not_json",
    ],
)
def test_the_engine_input_refuses_any_member_material_or_other_shape(document: bytes) -> None:
    with pytest.raises(prog_pin_evidence.InputMalformed):
        prog_pin_evidence.read_specs(io.BytesIO(document))


# ----------------------------------------------------------------- the key scrub


def test_scrub_replaces_every_string_field_holding_the_key_and_counts() -> None:
    report: Any = {
        "a": "has secret inside",
        "b": ["clean", "secret and secret"],
        "c": {"d": "ok", "e": "with secret"},
        "n": 3,
    }
    clean, count = prog_pin_evidence.scrub(report, "secret")
    assert clean == {
        "a": "withheld",
        "b": ["clean", "withheld"],
        "c": {"d": "ok", "e": "withheld"},
        "n": 3,
    }
    assert count == 4


def test_the_report_write_scrubs_the_key_and_never_writes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(prog_pin_evidence, "PROVING_S56_ROOT", tmp_path / "var-lib-martes")
    scope = "p15writescrutiny"
    prog_pin_evidence.prepare_scope(scope)
    path, withheld, nbytes = prog_pin_evidence._write_report(
        {"a": "has secret inside"}, "secret", run_scope=scope
    )
    assert withheld == 1 and nbytes > 0
    written = path.read_text(encoding="utf-8")
    assert "secret" not in written and '"a": "withheld"' in written
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    first = path.stat().st_mtime_ns
    # a report whose dict KEY would hold the key is refused before anything is written
    with pytest.raises(RuntimeError, match="report_holds_key"):
        prog_pin_evidence._write_report({"secret": {"x": 1}}, "secret", run_scope=scope)
    assert path.stat().st_mtime_ns == first and path.read_text(encoding="utf-8") == written
    # and a rewrite over the same prepared scope leaves the scope exactly as prepared
    prog_pin_evidence._write_report({"a": "clean"}, "secret", run_scope=scope)
    assert oct(path.parent.stat().st_mode & 0o777) == "0o700"


# -------------------------------------------------- the report scope (AC-9 recheck F-1/F-1b)


def test_the_report_scope_is_prepared_parent_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-9 F-1: the product's ``prepare_data_directory`` creates only the final path component
    and refuses ``data_dir_parent_missing`` when the parent is absent -- the defect the pre-fix
    program hit on a fresh volume, whose single ``prepare_data_directory(PROVING_S56_ROOT /
    run_scope)`` call refused before any fetch. The program's scope preparation therefore
    prepares the parent scope first, so both levels are the product's own 0700, owner == euid."""
    # the mechanism, on the product's own function: a two-level path with a missing parent
    # is refused, never created
    with pytest.raises(DataDirectoryUnsafe) as missing:
        prepare_data_directory(tmp_path / "parent-absent" / "scope")
    assert missing.value.reason_code == "data_dir_parent_missing"
    assert not (tmp_path / "parent-absent").exists()
    # the fix: S-56's own subtree prepared parent-first (the volume root exists; the leaf is
    # ``PROVING_S56_ROOT`` itself)
    (tmp_path / "var-lib-martes").mkdir()  # the volume, which the live program finds existing
    monkeypatch.setattr(
        prog_pin_evidence, "PROVING_S56_ROOT", tmp_path / "var-lib-martes" / "proving-s56"
    )
    work = prog_pin_evidence.prepare_scope("p56scope01")
    parent = work.root.parent
    assert parent.name == "proving-s56"
    assert oct(parent.stat().st_mode & 0o777) == "0o700"
    assert oct(work.root.stat().st_mode & 0o777) == "0o700"
    assert work.root.stat().st_uid == os.geteuid()
    # idempotent on a re-run over the same scope (accept, not refuse)
    assert prog_pin_evidence.prepare_scope("p56scope01").root == work.root


def test_the_report_write_never_creates_its_scope_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-9 F-1b: the report write must never make the directory itself -- the pre-fix program's
    late ``mkdir(parents=True)`` created the scope at the umask default 0755, which
    ``prepare_data_directory`` then refuses on the next run (and which is world-readable until
    then). With the scope prepared by ``prepare_scope``, the write to an absent scope fails
    closed instead of creating anything."""
    root = tmp_path / "var-lib-martes" / "proving-s56"
    monkeypatch.setattr(prog_pin_evidence, "PROVING_S56_ROOT", root)
    root.mkdir(mode=0o700, parents=True)  # ``PROVING_S56_ROOT`` itself, as prepare_scope leaves it
    created = root / "p56absent"
    # the container's umask is 0o022 (the defect's shape: a created scope at 0755); model it
    old_umask = os.umask(0o022)
    try:
        try:
            prog_pin_evidence._write_report({"a": "clean"}, "secret", run_scope="p56absent")
        except OSError:
            pass  # fail closed without creating anything
        finally:
            if created.exists():
                assert oct(created.stat().st_mode & 0o777) == "0o700", (
                    "the report write created the scope directory itself "
                    f"(mode {oct(created.stat().st_mode & 0o777)}); it must never do that"
                )
        assert not created.exists()
    finally:
        os.umask(old_umask)


def test_the_run_scope_is_the_only_accepted_argument_shape() -> None:
    assert prog_pin_evidence._run_scope(["--run-id", "p15scope01"]) == "p15scope01"
    for argv in (
        ["--run-id", "../traversal"],
        ["--run-id", "UPPER"],
        ["--run-id", "x/" + "y"],
        ["--run-id", "a" * 70],
        ["--run-id"],
        ["run-everything"],
        [],
    ):
        with pytest.raises(SystemExit):
            prog_pin_evidence._run_scope(argv)


# ----------------------------------------------------------------- the relay leg


class RelayContext:
    """The relay body's needs: arguments and its own run id."""

    def __init__(self, own_id: str, **args: str) -> None:
        self._run_id = own_id
        self.args: dict[str, str] = args

    @property
    def run_id(self) -> str:
        return self._run_id

    def arg(self, name: str, default: str | None = None) -> str:
        value = self.args.get(name, default)
        if value is None:
            raise KeyError(name)
        return value


@pytest.fixture
def sink_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "sinks-data"
    monkeypatch.setattr(pin_evidence_module, "SINK_REPORT_ROOT", root)
    return root


def test_the_relay_returns_the_engine_report_verbatim(sink_root: Path) -> None:
    report = {"schema": PIN_EVIDENCE_SCHEMA, "context": EXECUTION_CONTEXT, "requests": {}}
    path = sink_root / "p15relay01" / REPORT_NAME
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(report), encoding="utf-8")
    assert relay_body(RelayContext("p15relay01", run_id="p15relay01")) is not None
    assert relay_body(RelayContext("p15relay01", run_id="p15relay01")) == report


def test_the_relay_refuses_a_foreign_report_or_scope(sink_root: Path) -> None:
    for ctx, expected in (
        (RelayContext("p15relay01", run_id="p15relay02"), "relay_run_id_mismatch"),
        (RelayContext("../traversal", run_id="../traversal"), "relay_run_id_invalid"),
        (RelayContext("p15relay01", run_id="p15relay01"), "relay_report_unreadable"),
    ):
        with pytest.raises(RunnerRefused) as caught:
            relay_body(ctx)
        assert caught.value.reason_code == expected
    junk = sink_root / "p15relay02" / REPORT_NAME
    junk.parent.mkdir(parents=True)
    junk.write_text('{"schema": "martes.other/1"}', encoding="utf-8")
    with pytest.raises(RunnerRefused) as caught:
        relay_body(RelayContext("p15relay02", run_id="p15relay02"))
    assert caught.value.reason_code == "relay_report_invalid"


def test_the_relay_report_path_is_scoped_to_the_run_id() -> None:
    """The root is fixed; the only variable part is the validated run id, so the path can never
    traverse (the relay and the engine program validate the same shape)."""
    assert "/sinks/data" in str(SINK_REPORT_ROOT) and SINK_REPORT_ROOT.name == "proving-s56"
    scope = "p15scoped01"
    assert pin_evidence_module.SINK_REPORT_ROOT / scope / REPORT_NAME == (
        Path("/sinks/data") / "proving-s56" / "p15scoped01" / "report.json"
    )

"""The M2 research stage.

The helper child is driven over pydantic-ai's ``TestModel`` seam — the real Agent composition,
the real tools and the real brief acceptance run; only the model's replies are scripted.
The search, scholarly and acquisition collaborators have the shipped shapes, scripted.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
from egress_tls import (
    ADDRESS,
    Answer,
    StubServer,
    make_certificate,
    overlay,
    route_wire,
    rule,
)
from pydantic_ai.models.test import TestModel

from martes.acquire import (
    AcquirePolicyRefused,
    AcquireResolutionError,
    AcquisitionEngine,
    DoiVerification,
)
from martes.agents.helpers.errors import HelperRefused
from martes.agents.helpers.runtime import HelperRunState
from martes.agents.helpers.scholarly import ScholarlyRecord, ScholarlyWorksPage
from martes.agents.helpers.tools import tool_definition
from martes.audit import AuditRowInvalid
from martes.config import Credentials
from martes.contracts import Brief, HelperQuery, ResearchPlan
from martes.contracts.research_plan import AngleTask, PlannedProperty
from martes.contracts.result_v2 import AcquisitionRow, MasterResultV2
from martes.egress import (
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressRefused,
    load_package_policy,
)
from martes.egress.robots import RobotsDecision
from martes.egress.services import OPENALEX_COST_USD_HEADER, OpenAlexClient, SearchResults
from martes.evidence import EvidenceSnapshot, FetchOutcome
from martes.evidence.cas import ContentStore
from martes.evidence.fetch import SourceStatus
from martes.fixtures.loader import package_fixture_manifest, package_text
from martes.llm.binding import _shipped_definitions
from martes.llm.errors import PassContentRefused
from martes.llm.prompts import package_prompt_registry
from martes.orchestrate.research import (
    MeteredSearch,
    ResearchServices,
    _angle_document,
    open_research_services,
    run_research,
)
from martes.orchestrate.spend import SEARCH_REQUEST_PRICE, SpendMeter, package_price_table
from martes.state import (
    prepare_data_directory,
    read_brief_outcomes_for_run,
    read_briefs_for_run,
    read_run,
)
from martes.tools import HELPER_TOOL_NAMES

PROPERTY = "energy_above_hull"
DOI = "10.1234/abc.def"
SHA = "a" * 64


class StubFetcher:
    """The database fetch: one ok source and no evidence rows (the research arm's denominator
    does not depend on database rows)."""

    async def fetch(
        self,
        spec: Any,
        *,
        run_id: str,
        database: Any,
        preset_required_elements: Any = (),
        clock: float | None = None,
    ) -> FetchOutcome:
        return FetchOutcome(
            run_id=run_id,
            sources=(
                SourceStatus(
                    provider="materials_project",
                    required=True,
                    status="ok",
                    reason_code=None,
                    database_version="2026.09.28",
                    record_count=0,
                    truncated=False,
                ),
            ),
            evidence_count=0,
        )


class RecordingFetcher(StubFetcher):
    """The database fetch, recording the preset's required elements it was handed."""

    def __init__(self) -> None:
        self.preset_required_elements: list[Any] = []

    async def fetch(
        self,
        spec: Any,
        *,
        run_id: str,
        database: Any,
        preset_required_elements: Any = (),
        clock: float | None = None,
    ) -> FetchOutcome:
        self.preset_required_elements.append(preset_required_elements)
        return await super().fetch(
            spec,
            run_id=run_id,
            database=database,
            preset_required_elements=preset_required_elements,
            clock=clock,
        )


class FakeBraves:
    def __init__(self, *, error: BaseException | None = None) -> None:
        self.error = error
        self.calls = 0

    async def search(self, query: Any, *, count: int, offset: int = 0) -> SearchResults:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return SearchResults(query_id="q-1", results=())


class FakeScholarly:
    def __init__(self, records: tuple[ScholarlyRecord, ...] = ()) -> None:
        self.records = records
        self.calls = 0

    async def search(self, query: Any, *, rows: int = 5) -> ScholarlyWorksPage:
        self.calls += 1
        return ScholarlyWorksPage(query_id="b" * 32, records=self.records)


class FakeAcquisition:
    def __init__(
        self,
        *,
        state: str = "abstract_only",
        error: BaseException | None = None,
        openalex_usd: float = 0.0,
    ) -> None:
        self.state = state
        self.error = error
        self.openalex_usd = openalex_usd
        self.calls: list[str] = []

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        self.calls.append(doi)
        if self.error is not None:
            raise self.error
        return AcquisitionRow(
            doi=doi,
            state=self.state,  # type: ignore[arg-type]
            doi_verified_by=["crossref"],
            oa_status=None,
        )

    async def verify_and_resolve(self, doi: str) -> DoiVerification:
        # Mirror the fake's acquisition: a scripted fault raises; otherwise crossref verified
        # the DOI and no open-access record exists (its rows carry ``oa_status=None``).
        if self.error is not None:
            raise self.error
        return DoiVerification(doi=doi, verified_by="crossref")


class ChildTestModel(TestModel):
    """One helper child's model: the scripted tool calls and the typed brief it returns."""

    def __init__(
        self,
        *,
        prompt: Any,
        binding: Any,
        brief: Brief,
        call_tools: list[str],
        error: BaseException | None = None,
    ) -> None:
        super().__init__(call_tools=list(call_tools), custom_output_args=brief)
        self._prompt = prompt
        self._binding = binding
        self._error = error

    def gen_tool_args(self, tool_def: Any) -> Any:
        # The one element symbol the run's QuerySpec carries: always a vocabulary member.
        return {"terms": ["O"]}

    async def request(self, *args: Any, **kwargs: Any) -> Any:
        if self._error is not None:
            raise self._error
        return await super().request(*args, **kwargs)

    @property
    def model(self) -> Any:
        return self

    @property
    def prompt(self) -> Any:
        return self._prompt

    @property
    def binding(self) -> Any:
        return self._binding

    @property
    def output_mode(self) -> str:
        return "tool"


def _plan(property_id: str = PROPERTY) -> ResearchPlan:
    templates = _templates()
    return ResearchPlan(
        properties=[
            PlannedProperty(
                property=property_id,
                angle_tasks=[
                    AngleTask(angle=template.angle, focus=template.focus, task=template.task)
                    for template in templates
                ],
            )
        ]
    )


def _templates() -> tuple[Any, ...]:
    from martes.agents.helpers.templates import registered_templates

    return registered_templates()


def _briefs(*, doi: str | None = None) -> dict[str, Brief]:
    return {
        template.angle: Brief(
            angle=template.angle,
            summary_text="No fetched page had usable content.",
            nominated_dois=[] if doi is None else [doi],
        )
        for template in _templates()
    }


def _child_factory(
    *,
    briefs: dict[str, Brief],
    call_tools: list[str] | None = None,
    error: BaseException | None = None,
) -> Any:
    def factory(daemon: Any, template: Any) -> ChildTestModel:
        return ChildTestModel(
            prompt=package_prompt_registry().get(template.prompt_id),
            binding=daemon.registry.binding("helpers"),
            brief=briefs[template.angle],
            call_tools=call_tools or [],
            error=error,
        )

    return factory


def _services(
    world: Any,
    *,
    braves: FakeBraves | None = None,
    scholarly: FakeScholarly | None = None,
    acquisition: FakeAcquisition | AcquisitionEngine | None = None,
    child_model: Any = None,
    fetcher: Any = None,
) -> ResearchServices:
    triage = world.services()
    return ResearchServices(
        database=world.database,
        audit=world.audit,
        key=world.key,
        fetcher=fetcher or StubFetcher(),
        open_daemon=world.open_daemon,
        braves=braves or FakeBraves(),
        scholarly=scholarly or FakeScholarly(),
        acquire=acquisition or FakeAcquisition(),
        policy=load_package_policy(),
        robots=RobotsDecision(max_wait_seconds=1.0),
        child_model=child_model or _child_factory(briefs=_briefs()),
        observe_listeners=world.observe,
        policy_data=triage.policy_data,
    )


def _configure_plan(world: Any, plan: ResearchPlan | None = None) -> None:
    world.daemon.writeup = lambda _document: plan if plan is not None else _plan()


def test_a_search_fault_ends_the_arm_with_exit_zero_and_the_gap(world: Any) -> None:
    _configure_plan(world)
    braves = FakeBraves(error=DependencyRateLimited("search"))
    services = _services(
        world,
        braves=braves,
        child_model=_child_factory(briefs=_briefs(), call_tools=["web_search"]),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert braves.calls > 0, "the child never dispatched a search"
    # A fault is a coverage gap, not a failure: exit 0, status partial, coverage incomplete.
    assert outcome.exit_code == 0
    assert outcome.status == "complete" and outcome.search_fault is True
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    assert result.coverage.status == "incomplete"
    # No DOI was nominated, so the kind is recorded with count zero — no DOI is invented.
    assert [(gap.kind, gap.count) for gap in result.coverage.gaps] == [
        ("search_provider_unavailable", 0)
    ]
    assert result.coverage.pending_dois == []
    assert read_run(world.database, "res1").status == "complete"


def test_a_dispatched_auth_failure_still_bills_exactly_one_request() -> None:
    braves = FakeBraves(error=DependencyAuthFailed("search"))
    meter = SpendMeter(1.0, package_price_table())
    search = MeteredSearch(braves=braves, meter=meter)
    query = HelperQuery.model_validate({"terms": ["LiFePO4", "bandgap"]})

    with pytest.raises(DependencyAuthFailed):
        asyncio.run(search.search(query, count=1))

    assert braves.calls == 1
    assert meter.used == pytest.approx(SEARCH_REQUEST_PRICE)


def test_the_search_spend_is_the_search_component_not_the_meter_total() -> None:
    """S-99c F6: ``MeteredSearch.spent`` is the search component; the meter keeps the total.

    Before the fix ``spent`` held ``meter.add_request()``'s return value — the run total — so a
    run that also billed tokens reported its whole spend as search (live: ``0.014727`` where the
    truth is ``0.005`` search / ``0.009727`` cloud; ``live/S-99c_d2.md`` §6 F6).
    """
    meter = SpendMeter(1.0, package_price_table())
    assert meter.add("helpers", 1000, 1000) == pytest.approx(0.002)
    search = MeteredSearch(braves=FakeBraves(), meter=meter)

    asyncio.run(search.search(HelperQuery.model_validate({"terms": ["O"]}), count=1))

    assert search.spent == pytest.approx(SEARCH_REQUEST_PRICE)
    assert meter.used == pytest.approx(0.007)


OPENALEX_HOST = "api.openalex.org"
OPENALEX_KEY = "CANARY-s5-openalex-key-0123456789abcdef"
OPENALEX_BODY = json.dumps({"open_access": {"oa_status": "gold"}}).encode()


class _NeverCalledClient:
    """The engine's other service clients: these seed-only tests nominate no DOI."""

    async def work(self, doi: str) -> None:
        return None

    async def agency(self, doi: str) -> None:
        return None

    async def pdf_links(self, ids: Any) -> tuple[str, ...]:
        return ()

    async def aclose(self) -> None: ...


async def _allow_robots(_fetch: Any, _url: Any) -> None:
    return None


def _openalex_engine(world: Any, openalex: OpenAlexClient, *, policy: Any) -> AcquisitionEngine:
    """The real engine over the real OpenAlex client and never-called stub clients."""
    return AcquisitionEngine(
        policy=policy,
        audit=world.audit,
        robots=_allow_robots,
        crossref=_NeverCalledClient(),
        openalex=openalex,
        unpaywall=_NeverCalledClient(),
        arxiv=_NeverCalledClient(),
        cas=ContentStore(prepare_data_directory(world.tmp / "data")),
        database=world.database,
    )


def test_a_nonzero_openalex_cost_reaches_spend_used(
    world: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """S5 (v2 amendment §3.3): the non-zero header flows client -> engine -> research -> report.

    The real ``OpenAlexClient`` reads one stub response's ``x-ratelimit-cost-usd``; the real
    ``AcquisitionEngine`` exposes the accumulator; ``run_research`` reads it into
    ``build_spend_used``. No DOI is nominated, so the engine is only read — never asked to
    acquire.
    """
    _configure_plan(world)
    certificate = make_certificate(tmp_path, [OPENALEX_HOST])
    policy = overlay(load_package_policy(), [rule(OPENALEX_HOST)], service="openalex")
    client = OpenAlexClient(policy=policy, audit=world.audit, api_key=OPENALEX_KEY)
    engine = _openalex_engine(world, client, policy=policy)

    async def seed() -> None:
        actions = [
            Answer(
                200,
                OPENALEX_BODY,
                headers=((OPENALEX_COST_USD_HEADER, "0.0042"),),
            )
        ]
        async with StubServer(actions, certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            try:
                await client.work(DOI)
            finally:
                await client.aclose()

    asyncio.run(seed())
    assert engine.openalex_usd == pytest.approx(0.0042)

    services = _services(world, acquisition=engine)
    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    spend = outcome.result.coverage.spend_used
    assert spend.openalex_usd == pytest.approx(0.0042)
    # The total is the sum of the four units (the three components and their sum).
    assert spend.total_usd == pytest.approx(
        spend.cloud_helpers_usd + spend.search_requests_usd + spend.openalex_usd
    )


def test_an_absent_openalex_cost_header_leaves_the_total_unchanged(
    world: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """S5 (v2 amendment §3.2): a later response without the header does not reset the meter, and
    the preserved value still reaches the run's report."""
    _configure_plan(world)
    certificate = make_certificate(tmp_path, [OPENALEX_HOST])
    policy = overlay(load_package_policy(), [rule(OPENALEX_HOST)], service="openalex")
    client = OpenAlexClient(policy=policy, audit=world.audit, api_key=OPENALEX_KEY)
    engine = _openalex_engine(world, client, policy=policy)

    async def seed() -> None:
        actions = [
            Answer(200, OPENALEX_BODY, headers=((OPENALEX_COST_USD_HEADER, "0.0042"),)),
            Answer(200, OPENALEX_BODY),  # the header is absent: the accumulator must not move
        ]
        async with StubServer(actions, certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            try:
                await client.work(DOI)
                await client.work(DOI)
            finally:
                await client.aclose()

    asyncio.run(seed())
    assert engine.openalex_usd == pytest.approx(0.0042)

    services = _services(world, acquisition=engine)
    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )
    assert outcome.result.coverage.spend_used.openalex_usd == pytest.approx(0.0042)


def test_the_coverage_spend_splits_the_search_component_from_the_cloud(
    world: Any,
) -> None:
    """S-99c F6 at run level: the result's ``spend_used`` reports the search component, and
    the cloud component is the total minus it — never zero for a run that did bill tokens."""
    _configure_plan(world)
    briefs = _briefs()
    first_angle = _templates()[0].angle

    def factory(daemon: Any, template: Any) -> ChildTestModel:
        # One of the three children dispatches one search; the others call no tool.
        return ChildTestModel(
            prompt=package_prompt_registry().get(template.prompt_id),
            binding=daemon.registry.binding("helpers"),
            brief=briefs[template.angle],
            call_tools=["web_search"] if template.angle == first_angle else [],
        )

    services = _services(world, child_model=factory)

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    spend = outcome.result.coverage.spend_used
    # One dispatched search: exactly one request unit, and the children's own tokens.
    assert spend.search_requests_usd == pytest.approx(SEARCH_REQUEST_PRICE)
    assert spend.cloud_helpers_usd > 0
    assert spend.total_usd == pytest.approx(spend.cloud_helpers_usd + spend.search_requests_usd)


def test_a_refused_pass_closes_the_run_row_failed_four(world: Any) -> None:
    """S-99c F4: a child's ``PassContentRefused`` ends the run row ``failed``/4.

    The refusal is an internal class on the top-level path (exit 70), a code the run row's own
    CHECK cannot hold (``state/runs.py``: ``exit_code BETWEEN 0 AND 8``); before the fix
    ``finish_failed`` logged ``run_left_running`` and the row stayed ``running`` forever
    (``live/S-99c_d2.md`` §6 F4).
    """
    _configure_plan(world)
    services = _services(
        world,
        child_model=_child_factory(
            briefs=_briefs(), error=PassContentRefused("pass_content_tool_return")
        ),
    )

    with pytest.raises(PassContentRefused):
        asyncio.run(run_research("request", config=world.config, services=services, run_id="res1"))

    row = read_run(world.database, "res1")
    assert row is not None
    assert (row.status, row.exit_code) == ("failed", 4)
    assert row.finished_at is not None


def test_an_invalid_audit_row_closes_the_run_row_failed_four(world: Any) -> None:
    """S-99c r2 F7 (F4-recurrence): a child's ``AuditRowInvalid`` ends the run row ``failed``/4.

    The class was absent from ``failure.py:_BY_CLASS``, so the run path classified it internal/70
    — outside the run row's CHECK — and ``finish_failed`` left the row ``running``
    (``live/S-99c_r2.md`` §4). This and the ``PassContentRefused`` test are two classes through
    one path; both must hold.
    """
    _configure_plan(world)
    services = _services(
        world,
        child_model=_child_factory(
            briefs=_briefs(), error=AuditRowInvalid("field_invalid", "query_id")
        ),
    )

    with pytest.raises(AuditRowInvalid):
        asyncio.run(run_research("request", config=world.config, services=services, run_id="res1"))

    row = read_run(world.database, "res1")
    assert row is not None
    assert (row.status, row.exit_code) == ("failed", 4)
    assert row.finished_at is not None


def test_an_auth_failure_is_not_a_coverage_gap_and_finishes_the_run_three(world: Any) -> None:
    _configure_plan(world)
    braves = FakeBraves(error=DependencyAuthFailed("search"))
    services = _services(
        world,
        braves=braves,
        child_model=_child_factory(briefs=_briefs(), call_tools=["web_search"]),
    )

    outcome: Any = None
    with pytest.raises(DependencyAuthFailed) as caught:
        outcome = asyncio.run(
            run_research("request", config=world.config, services=services, run_id="res1")
        )

    # The discriminator is the class plus the absence of a result, never the exit code alone:
    # ``DependencyUnavailable`` also maps to exit 3 (failure.py) and a search fault returns
    # exit 0, so neither an exit code nor a gap-kind equality tells them apart.
    assert type(caught.value) is DependencyAuthFailed
    assert caught.value.service == "search"
    assert outcome is None, "a failed run returns no martes.result/2 document"

    row = read_run(world.database, "res1")
    assert row is not None and row.status == "failed" and row.exit_code == 3


@pytest.mark.parametrize("search_key", [None, "   "], ids=["absent", "blank"])
def test_open_research_services_refuses_an_absent_or_blank_search_key(
    world: Any, search_key: str | None
) -> None:
    values = {"MARTES_CONTACT_ADDRESS": "scientist@example.org"}
    if search_key is not None:
        values["MARTES_SEARCH_KEY"] = search_key
    config = replace(world.config, credentials=Credentials(values))

    async def enter() -> None:
        async with open_research_services(config):
            pass

    # The key check runs before any store, lock or audit key is opened; ``Credentials.get``
    # returns ``None`` for a blank value, so the blank row takes the absent branch too.
    with pytest.raises(DependencyAuthFailed) as caught:
        asyncio.run(enter())

    assert caught.value.reason_code == "credential_absent"
    assert caught.value.service == "search"


def test_three_children_write_three_brief_rows_and_complete_with_no_nomination(world: Any) -> None:
    _configure_plan(world)
    services = _services(world)

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0 and outcome.status == "complete"
    assert len(read_briefs_for_run(world.database, "res1")) == 3
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    assert result.coverage.status == "complete"
    assert result.coverage.pending_dois == [] and result.coverage.gaps == []


def test_one_nominated_doi_gets_exactly_one_disposition(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    acquisition = FakeAcquisition(state="abstract_only")
    # Every child calls the scholarly tool and nominates the same DOI: the set dedupes.
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=acquisition,
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0
    assert acquisition.calls == [DOI]
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    assert [(entry.doi, entry.state) for entry in result.coverage.pending_dois] == [
        (DOI, "abstract_only")
    ]
    assert result.coverage.gaps == []


def test_a_policy_refused_doi_is_a_gap_disposition_and_the_run_exits_zero(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    acquisition = FakeAcquisition(error=AcquirePolicyRefused(DOI, ("robots_disallowed",)))
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=acquisition,
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    assert [(entry.doi, entry.state) for entry in result.coverage.pending_dois] == [
        (DOI, "gap(acquire_refused_by_policy)")
    ]
    assert [(gap.kind, gap.count) for gap in result.coverage.gaps] == [
        ("acquire_refused_by_policy", 1)
    ]


def test_an_acquisition_resolution_fault_is_the_run_failure_three(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    acquisition = FakeAcquisition(error=AcquireResolutionError("resolver_status_missing"))
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=acquisition,
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    with pytest.raises(Exception) as caught:
        asyncio.run(run_research("request", config=world.config, services=services, run_id="res1"))

    assert type(caught.value).__name__ == "DependencyUnavailable"
    row = read_run(world.database, "res1")
    assert row is not None and row.status == "failed" and row.exit_code == 3


def test_a_run_with_no_eligible_property_skips_the_arm(world: Any) -> None:
    world.daemon.spec = world.daemon.spec.model_copy(  # type: ignore[union-attr]
        update={"hard_filters": [], "preferences": [], "fuzzy_defaults": []}
    )
    _configure_plan(world)
    services = _services(world)

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0 and outcome.nominated == ()
    assert [call for call in world.daemon.events if call.endswith("research_plan")] == []


def test_the_result_is_martes_result_two(world: Any) -> None:
    _configure_plan(world)
    outcome = asyncio.run(
        run_research("request", config=world.config, services=_services(world), run_id="res1")
    )

    assert outcome.result.contract_id == "martes.result/2"
    assert outcome.result.mode == "triage"
    # The research run ranks nothing, so the result carries no candidates.
    assert outcome.result.candidates == []
    # The one master hash covers the file text.
    assert outcome.master_hash and outcome.result_json.startswith("{")


def test_the_fetch_receives_the_presets_required_elements(world: Any) -> None:
    """S-99x F1: the research fetch is handed the preset's required elements, as triage does.

    The `oxide_dielectric` material class's default preset carries ``required_elements: ["O"]``;
    without it a query whose required set lives in the preset is refused before the research arm.
    """
    _configure_plan(world)
    fetcher = RecordingFetcher()
    services = _services(world, fetcher=fetcher)

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert fetcher.preset_required_elements == [("O",)]
    # The product path now reaches the research plan stage (it stopped at the fetch before F1).
    assert [call for call in world.daemon.events if call.endswith("research_plan")] == [
        "chat:martes.prompt.research_plan"
    ]
    assert outcome.exit_code == 0


def test_the_fetch_receives_no_required_elements_when_no_preset_is_in_force(world: Any) -> None:
    """The other row of S-99x F1: a material class with no default preset hands over ``()``."""
    world.daemon.spec = world.daemon.spec.model_copy(update={"material_class": "battery_cathode"})
    _configure_plan(world)
    fetcher = RecordingFetcher()
    services = _services(world, fetcher=fetcher)

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert fetcher.preset_required_elements == [()]
    assert outcome.exit_code == 0


def test_the_childs_pass_carries_the_shipped_definition_and_return_shape_fixtures(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S-99x F2, extended by S-99y F3 (delta note 1): the child's pass carries each helper
    tool's shipped definition **and** its shipped return shape, and each is admitted by the
    binding's own predicate -- the definitions canonicalize into the shipped definition set, and
    the shapes are exactly the canonical shape-fixture texts.

    Captured at the ``_run_child`` seam: the pass the product hands the child's Agent.
    """
    _configure_plan(world)
    captured: list[Any] = []

    async def fake_run_child(
        spec: Any, state: Any, child: Any, document: str, gate_pass: Any
    ) -> tuple[Brief, tuple[int, int]]:
        captured.append(gate_pass)
        return (
            Brief(
                angle=spec.template.angle,
                summary_text="No fetched page had usable content.",
                nominated_dois=[],
            ),
            (1, 1),
        )

    monkeypatch.setattr("martes.orchestrate.research._run_child", fake_run_child)
    services = _services(world)

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    # One pass per minted child (three templates, one property); every one carries all six.
    assert len(captured) == 3
    expected = {
        f"contracts.research.{family}.{name}"
        for name in HELPER_TOOL_NAMES
        for family in ("tool_definition", "tool_return")
    }
    manifest = package_fixture_manifest()
    shipped_definitions = frozenset(tool_definition(name) for name in HELPER_TOOL_NAMES)
    shape_texts: set[str] = set()
    for name in HELPER_TOOL_NAMES:
        shape = package_text(manifest.load(f"contracts.research.tool_return.{name}"))
        assert shape is not None, "every shape fixture is package-verified text"
        shape_texts.add(shape)
    shipped_shapes = frozenset(shape_texts)
    for gate_pass in captured:
        carried = {fixture.fixture_id for fixture in gate_pass.fixtures}
        assert carried == expected
        texts: set[str] = set()
        for fixture in gate_pass.fixtures:
            text = package_text(fixture)
            assert text is not None, "every carried fixture is package-verified text"
            texts.add(text)
        # Split by the binding's own predicate, never weakened: the definitions are exactly
        # the shipped definitions (``_shipped_definitions`` is the binding's decision
        # predicate), and what remains is exactly the three canonical shape-fixture texts.
        definitions = _shipped_definitions(texts)
        assert definitions == shipped_definitions
        assert frozenset(texts) - definitions == shipped_shapes
    assert outcome.exit_code == 0


# --- The research repair (R1): a durable outcome per child attempt, and metered usage --------


class MeteringChildModel(ChildTestModel):
    """A child seam that sums its own usage, as the production ``LedgeredModel`` does.

    ``settle_usage`` is idempotent — the first call returns the configured total, later calls
    return ``None`` — so a test can prove both that an unmetered child is billed and that a
    child billed once is not billed again.
    """

    def __init__(self, *, paid: tuple[int, int], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._paid = paid
        self.settle_calls = 0
        self._settled = False

    def settle_usage(self) -> tuple[int, int] | None:
        self.settle_calls += 1
        if self._settled:
            return None
        self._settled = True
        return self._paid


def _metering_factory(
    *,
    briefs: dict[str, Brief],
    paid: dict[str, tuple[int, int]] | None = None,
    errors: dict[str, BaseException] | None = None,
    created: list[MeteringChildModel] | None = None,
) -> Any:
    """A child factory whose models sum their usage and can fail per angle."""

    paid_by_angle = paid or {}
    errors_by_angle = errors or {}

    def factory(daemon: Any, template: Any) -> MeteringChildModel:
        model = MeteringChildModel(
            prompt=package_prompt_registry().get(template.prompt_id),
            binding=daemon.registry.binding("helpers"),
            brief=briefs[template.angle],
            call_tools=[],
            error=errors_by_angle.get(template.angle),
            paid=paid_by_angle.get(template.angle, (0, 0)),
        )
        if created is not None:
            created.append(model)
        return model

    return factory


def _angle_state(world: Any) -> HelperRunState:
    """A helper run state over the world's audit writer and empty in-run collections."""
    return HelperRunState(
        run_id="res1",
        policy=load_package_policy(),
        audit=world.audit,
        robots=RobotsDecision(max_wait_seconds=1.0),
        braves=cast(Any, FakeBraves()),
        scholarly=cast(Any, FakeScholarly()),
        shared_terms=frozenset(),
        formulas=frozenset(),
        element_symbols=frozenset(),
        search_count=5,
    )


def _cloud_price(world: Any, input_tokens: int, output_tokens: int) -> float:
    """What the run's meter bills for one call's tokens, at the configured tag."""
    meter = SpendMeter(1.0, package_price_table())
    tag = world.daemon.registry.binding("helpers").tag or ""
    return meter.add(tag, input_tokens, output_tokens)


def _fixed_cloud_price(world: Any) -> float:
    """The interpret and research-plan calls the fake daemon bills before any child runs."""
    return _cloud_price(world, *world.daemon.interpret_tokens) + _cloud_price(
        world, *world.daemon.writeup_tokens
    )


@pytest.mark.parametrize(
    ("error", "reason_code"),
    [
        (DependencyUnavailable("web", "page_fetch_unusable"), "dependency_unavailable"),
        (EgressRefused("robots_crawl_delay_too_long", zone="web"), "robots_crawl_delay_too_long"),
        (HelperRefused("query_empty"), "query_empty"),
    ],
    ids=["web-unusable", "egress-refused", "helper-refused"],
)
def test_every_swallowed_child_exit_leaves_one_durable_outcome_row(
    world: Any, error: BaseException, reason_code: str
) -> None:
    """The defect: five of six children died before ``record_child`` and left no reason.

    Every child attempt now writes one durable outcome row carrying the same closed
    ``reason_code``/``error_type`` the ``brief`` stage line names. The swallowed classes are
    unchanged — each still ends the child and lets the run continue.
    """
    _configure_plan(world)
    services = _services(world, child_model=_child_factory(briefs=_briefs(), error=error))

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0, "a dropped child is a normal, exit-0 outcome"
    rows = read_brief_outcomes_for_run(world.database, "res1")
    assert len(rows) == 3, "one row per child attempt, not one per surviving brief"
    for row in rows:
        assert (row.outcome, row.reason_code, row.error_type) == (
            "dropped",
            reason_code,
            type(error).__name__,
        )
    assert read_briefs_for_run(world.database, "res1") == []


def test_a_search_fault_records_its_child_and_truncates_the_arm(world: Any) -> None:
    """A search fault ends the helper arm; the attempted child still leaves its reason."""
    _configure_plan(world)
    services = _services(
        world,
        child_model=_child_factory(briefs=_briefs(), error=DependencyRateLimited("search")),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0 and outcome.search_fault is True
    rows = read_brief_outcomes_for_run(world.database, "res1")
    assert [(row.outcome, row.reason_code) for row in rows] == [
        ("dropped", "dependency_rate_limited")
    ]
    coverage = MasterResultV2.from_untrusted(outcome.result.model_dump()).coverage
    assert coverage.status == "incomplete"


def test_a_clean_child_exit_is_recorded_ok(world: Any) -> None:
    _configure_plan(world)
    outcome = asyncio.run(
        run_research("request", config=world.config, services=_services(world), run_id="res1")
    )

    assert outcome.exit_code == 0
    rows = read_brief_outcomes_for_run(world.database, "res1")
    assert len(rows) == 3
    assert all((row.outcome, row.reason_code, row.error_type) == ("ok", "ok", None) for row in rows)


def test_a_child_that_raises_before_metering_bills_its_summed_usage_once(world: Any) -> None:
    """FU-M2-23: a child that raises inside ``_run_child`` is paid but used to go unmetered.

    The child's own summed usage (``LedgeredModel.settle_usage``) is settled at the boundary,
    so the tokens of a child that never reached ``record_child`` still reach the meter.
    """
    _configure_plan(world)
    failing = _templates()[0].angle
    created: list[MeteringChildModel] = []
    services = _services(
        world,
        child_model=_metering_factory(
            briefs=_briefs(),
            paid={failing: (1000, 500)},
            errors={failing: DependencyUnavailable("web", "page_fetch_unusable")},
            created=created,
        ),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0
    assert outcome.result.coverage.spend_used.cloud_helpers_usd == pytest.approx(
        _fixed_cloud_price(world) + _cloud_price(world, 1000, 500)
    )
    # The failing child settled exactly once (in the boundary's ``finally``).
    assert created[0].settle_calls == 1
    assert len(read_brief_outcomes_for_run(world.database, "res1")) == 3


def test_a_child_that_raises_after_metering_is_not_double_billed(world: Any) -> None:
    """A child billed before ``accept_brief`` raises is not billed again by the ``finally``.

    The brief carries an unsourced DOI, so ``accept_brief`` raises ``MintingRefused`` *after*
    ``_run_child`` returned and the child was billed — exactly the double-billing case
    FU-M2-23 records for a naive ``finally``.
    """
    _configure_plan(world)
    failing = _templates()[0].angle
    briefs = _briefs()
    briefs[failing] = Brief(
        angle=failing,
        summary_text="No fetched page had usable content.",
        nominated_dois=[DOI],
    )
    created: list[MeteringChildModel] = []
    services = _services(
        world,
        child_model=_metering_factory(briefs=briefs, paid={failing: (1000, 500)}, created=created),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0 and outcome.nominated == ()
    # Billed from the normal path, settled again to ``None`` by the boundary: one bill only.
    assert created[0].settle_calls == 2
    assert outcome.result.coverage.spend_used.cloud_helpers_usd == pytest.approx(
        _fixed_cloud_price(world) + _cloud_price(world, 1000, 500)
    )
    dropped = [
        row for row in read_brief_outcomes_for_run(world.database, "res1") if row.outcome != "ok"
    ]
    assert [(row.outcome, row.reason_code, row.error_type) for row in dropped] == [
        ("dropped", "brief_doi_unsourced", "MintingRefused")
    ]
    # The refusal discarded the whole brief; the two accepted children wrote their rows.
    assert len(read_briefs_for_run(world.database, "res1")) == 2


def test_the_angle_document_renders_the_runs_collected_pages_and_scholarly_records(
    world: Any,
) -> None:
    """The handed-in state is rendered, not hard-coded empty (the empty document was the defect).

    ``pointers`` stays ``[]``: run state holds a flat pointer list, not the document's object
    shape, and the child's own ``web_search`` return is the live pointer list.
    """
    state = _angle_state(world)
    state.pages.append(("page-1", "The measured band gap is 3.2 eV."))
    state.scholarly_records.append(ScholarlyRecord(doi=DOI, title="A paper"))

    document = json.loads(
        _angle_document(
            property_id=PROPERTY,
            unit="eV",
            template=_templates()[0],
            state=state,
            snapshot=EvidenceSnapshot(snapshot_id="b" * 64, registry_version="v", records=()),
        )
    )

    assert document["pages"] == [{"page_id": "page-1", "text": "The measured band gap is 3.2 eV."}]
    assert document["scholarly"] == [{"doi": DOI, "title": "A paper"}]
    assert document["pointers"] == []


def test_the_angle_document_is_empty_when_the_run_has_collected_nothing(world: Any) -> None:
    document = json.loads(
        _angle_document(
            property_id=PROPERTY,
            unit="eV",
            template=_templates()[0],
            state=_angle_state(world),
            snapshot=EvidenceSnapshot(snapshot_id="b" * 64, registry_version="v", records=()),
        )
    )
    assert document["pages"] == [] and document["scholarly"] == [] and document["pointers"] == []

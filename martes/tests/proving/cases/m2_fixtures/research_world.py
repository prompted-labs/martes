"""The limb-(a) research-run harness: the real S-97 run path, over the loopback fixture.

**Why the unit conftest's fakes.** ``run_research`` needs a ``ResearchDaemon`` (the triage
daemon plus the model seam), a scripted search, scholarly and acquisition collaborator, and the
C-01 configuration. Those are exactly the objects ``tests/unit/orchestrate/conftest.py``
already defines and the S-97 tests already run the real run against. This module loads that
module **by path** under its own module name and reuses ``FakeDaemon`` and ``site_config``
rather than copying a several-hundred-line fake into a second place, where it would drift from
the one the run's own tests use. The only new pieces are the child model that calls
``web_search`` then ``fetch_page`` against the fixture, and the collaborator script.

Nothing here is a judge: the harness produces a report; ``proving.cases.f48`` judges it.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from pydantic_ai.models.test import TestModel

from martes.acquire import DoiVerification
from martes.agents.helpers.scholarly import ScholarlyWorksClient
from martes.audit import AuditWriter, read_rows
from martes.contracts import Brief, ResearchPlan, WebSearchResult
from martes.contracts.research_plan import AngleTask, PlannedProperty
from martes.contracts.result_v2 import AcquisitionRow
from martes.egress import load_package_policy
from martes.egress.robots import RobotsDecision
from martes.egress.services import BraveSearchClient, SearchResults
from martes.evidence import FetchOutcome
from martes.evidence.fetch import SourceStatus
from martes.llm.listen import ListenReport
from martes.llm.prompts import package_prompt_registry
from martes.orchestrate.research import ResearchServices, run_research
from martes.policy import load_policy_data
from martes.state import Database, prepare_data_directory, read_run

from .f48_site import FixtureSite

_MARTES = Path(__file__).resolve().parents[4]
_UNIT_CONFTEST = _MARTES / "tests" / "unit" / "orchestrate" / "conftest.py"
_POLICY_FIXTURE = _MARTES / "tests" / "unit" / "policy" / "fixture_data"
_MODULE = "proving_f48_orchestrate_conftest"


def _unit_fakes() -> Any:
    """The unit orchestrate conftest, loaded once under this module's own name."""
    loaded = sys.modules.get(_MODULE)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(_MODULE, _UNIT_CONFTEST)
    if spec is None or spec.loader is None:
        raise RuntimeError("the unit orchestrate conftest could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE] = module
    spec.loader.exec_module(module)
    return module


class _StubFetcher:
    """The database fetch: one ok source, no evidence rows (the denominator does not need it)."""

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


class _FixtureSearch:
    """The one search result: the fixture URL, so the run's own admission path admits it."""

    def __init__(self, url: str, host: str) -> None:
        self._url, self._host = url, host

    async def search(self, query: Any, *, count: int, offset: int = 0) -> SearchResults:
        return SearchResults(
            query_id="q-1",
            results=(WebSearchResult(url=self._url, host=self._host, title="t", snippet="s"),),
        )


class _FixtureScholarly:
    async def search(self, query: Any, *, rows: int = 5) -> Any:
        return type("Page", (), {"query_id": "b" * 32, "records": ()})()


class _FixtureAcquisition:
    openalex_usd = 0.0

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        return AcquisitionRow(
            doi=doi,
            state="abstract_only",
            doi_verified_by=["crossref"],
            oa_status=None,
        )

    async def verify_and_resolve(self, doi: str) -> DoiVerification:
        # The fixture has no OA copy: crossref verified the DOI and no open-access record
        # exists — the same facts its ``abstract_only`` acquisition row carries.
        return DoiVerification(doi=doi, verified_by="crossref")


class _ChildModel(TestModel):
    """One helper child: ``web_search`` then ``fetch_page`` on the fixture URL."""

    def __init__(self, *, prompt: Any, binding: Any, brief: Brief, page_url: str) -> None:
        super().__init__(call_tools=["web_search", "fetch_page"], custom_output_args=brief)
        self._prompt = prompt
        self._binding = binding
        self._page_url = page_url

    def gen_tool_args(self, tool_def: Any) -> Any:
        if tool_def.name == "fetch_page":
            return {"page_url": self._page_url}
        return {"terms": ["O"]}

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
    def output_mode(self) -> Any:
        return "tool"


@dataclass(frozen=True)
class LimbAResult:
    run_exit: int
    run_status: str
    robots_disallowed_rows: int
    robots_requests: int
    target_requests: int


def _templates() -> tuple[Any, ...]:
    from martes.agents.helpers.templates import registered_templates

    return registered_templates()


def _plan() -> ResearchPlan:
    return ResearchPlan(
        properties=[
            PlannedProperty(
                property="energy_above_hull",
                angle_tasks=[
                    AngleTask(angle=template.angle, focus=template.focus, task=template.task)
                    for template in _templates()
                ],
            )
        ]
    )


def _briefs() -> dict[str, Brief]:
    return {
        template.angle: Brief(
            angle=template.angle,
            summary_text="No fetched page had usable content.",
            nominated_dois=[],
        )
        for template in _templates()
    }


async def _observe(_port: int) -> ListenReport | None:
    return ListenReport(port=19999, addresses=("127.0.0.1",), non_loopback=())


async def run_limb_a(
    site: FixtureSite, *, tmp: Path, host: str, robots_body: bytes, run_id: str
) -> LimbAResult:
    """Run the S-97 research path once and read what it recorded and what reached the fixture."""
    site.set_robots(host, status=200, body=robots_body)
    fakes = _unit_fakes()
    config = fakes.site_config(tmp / "a")
    directory = prepare_data_directory(tmp / "a" / "data")
    database = Database.open(directory)
    try:
        key = fakes.provision_key(tmp / "a" / "keys" / "audit.key", data_dir=directory.root)
        audit = AuditWriter(database, key)
        daemon = fakes.FakeDaemon(config)
        daemon.writeup = lambda _document: _plan()
        briefs = _briefs()
        url = f"https://{host}/private/x"

        def child_model(daemon_: Any, template: Any) -> _ChildModel:
            return _ChildModel(
                prompt=package_prompt_registry().get(template.prompt_id),
                binding=daemon_.registry.binding("helpers"),
                brief=briefs[template.angle],
                page_url=url,
            )

        async def open_daemon() -> Any:
            return daemon

        services = ResearchServices(
            database=database,
            audit=audit,
            key=key,
            fetcher=_StubFetcher(),
            open_daemon=open_daemon,
            braves=cast(BraveSearchClient, _FixtureSearch(url, host)),
            scholarly=cast(ScholarlyWorksClient, _FixtureScholarly()),
            acquire=_FixtureAcquisition(),
            policy=load_package_policy(),
            robots=RobotsDecision(max_wait_seconds=2.0),
            child_model=child_model,
            observe_listeners=_observe,
            policy_data=load_policy_data(_POLICY_FIXTURE),
        )
        outcome = await run_research(
            "oxide dielectric naming O, wide band gap",
            config=config,
            services=services,
            run_id=run_id,
        )
        rows = read_rows(database, key, kind="egress_denied")
        run = read_run(database, run_id)
        return LimbAResult(
            run_exit=outcome.exit_code,
            run_status=run.status if run is not None else "missing",
            robots_disallowed_rows=sum(
                1 for row in rows if row.fields.get("reason_code") == "robots_disallowed"
            ),
            robots_requests=len(site.robots_requests(host)),
            target_requests=len(site.target_requests(host)),
        )
    finally:
        database.close()


__all__ = ["LimbAResult", "run_limb_a"]

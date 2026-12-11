"""The helper tool flows and the per-call audit (manifest C3; S-87 registry).

Offline: the clients are fakes recording the exchange; the audit chain is a real
``AuditWriter`` over a temporary database; the shipped tool definitions are checked against
the prepared canonical ones, so code and fixture cannot drift apart. What the flows prove:

* exactly one ``helper_query`` row per dispatched call, keyed exactly ``{provider, query_id,
  counts}``, with no term, URL, title, snippet, host or path anywhere in the row;
* a pre-dispatch refusal (a cap, an empty filtered query, a non-provider URL) writes no row
  but names its failure;
* the vocabulary filter, the caps and the admitted-URL rule are code, not prompt;
* the eval guard is consulted at minting, so an eval run mints nothing.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, cast

import pytest

from martes.agents.helpers.audit import mint_query_id
from martes.agents.helpers.errors import HelperRefused
from martes.agents.helpers.limits import ChildBudget, ChildLimits
from martes.agents.helpers.mint import mint_children
from martes.agents.helpers.runtime import HelperRunState
from martes.agents.helpers.templates import RegisteredTemplate
from martes.agents.helpers.tools import TOOL_DESCRIPTIONS, ChildToolset, tool_definition
from martes.audit import AuditWriter, read_rows
from martes.audit.key import AuditKey
from martes.contracts import HelperQuery
from martes.contracts.provider import WebSearchResult
from martes.egress.services import SearchResults
from martes.egress.transport import RobotsHook
from martes.fixtures.loader import package_fixture_manifest
from martes.obs import run_scope
from martes.state import Database
from martes.tools import HELPER_TOOL_NAMES, ToolRefused, eval_run_scope

KEY = AuditKey("audit-key-for-helper-tool-tests-0123456789")


class FakeBraves:
    """The search client as a scripted stand-in: records the exchange, returns fixed results."""

    def __init__(self, results: tuple[dict[str, str], ...]) -> None:
        self._results = results
        self.queries: list[HelperQuery] = []
        self.counts: list[int] = []

    async def search(self, query: HelperQuery, *, count: int) -> SearchResults:
        self.queries.append(query)
        self.counts.append(count)
        results = tuple(
            WebSearchResult.from_untrusted(self._results[index])
            for index in range(len(self._results))
        )
        return SearchResults(query_id=mint_query_id(), results=results)


# The live client's pre-fix marker width (16 hex): deliberately NOT the audit row's shape, so a
# row that still takes the page's marker fails the kind's own contract (F7 T1b).
PAGE_MINT_NOT_THE_ROW = "6f1e0c9a7b2d4e51"


class FakeScholarly:
    """The works client as a scripted stand-in: records the query, returns fixed records."""

    def __init__(self, records: tuple[tuple[str, str], ...]) -> None:
        self._records = records
        self.queries: list[HelperQuery] = []

    async def search(self, query: HelperQuery, *, rows: int = 5) -> Any:
        self.queries.append(query)
        from martes.agents.helpers.scholarly import ScholarlyRecord, ScholarlyWorksPage

        return ScholarlyWorksPage(
            query_id=PAGE_MINT_NOT_THE_ROW,
            records=tuple(ScholarlyRecord(doi=doi, title=title) for doi, title in self._records),
        )


def _state(
    database: Database,
    braves: FakeBraves,
    scholarly: FakeScholarly,
    **over: Any,
) -> HelperRunState:
    values: dict[str, Any] = {
        "run_id": "run1",
        "policy": cast(Any, None),  # never reached: every refusal here is pre-dispatch
        "audit": AuditWriter(database, KEY),
        "robots": cast(RobotsHook, None),
        "braves": braves,
        "scholarly": scholarly,
        "shared_terms": frozenset({"cobalt", "transport"}),
        "formulas": frozenset({"Co3O4"}),
        "element_symbols": frozenset({"Co", "O"}),
        "search_count": 5,
    }
    values.update(over)
    return HelperRunState(**values)


def _rows(database: Database) -> list[dict[str, Any]]:
    return [dict(row.fields) for row in read_rows(database, KEY, kind="helper_query")]


def test_web_search_flow_filters_charges_audits_and_returns_pointers(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    braves = FakeBraves(
        ({"url": "https://a.example/paper", "host": "a.example", "title": "T", "snippet": "S"},)
    )
    state = _state(database, braves, FakeScholarly(()))
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )

    answer = asyncio.run(toolset.web_search(["Co3O4", "page-word", "transport"]))
    pointers = json.loads(answer)
    assert pointers == [
        {
            "ordinal": 1,
            "url": "https://a.example/paper",
            "host": "a.example",
            "title": "T",
            "snippet": "S",
        },
    ]
    # The query that travelled is the filtered one; the over-vocabulary term is gone.
    assert [t.terms for t in braves.queries] == [["Co3O4", "transport"]]
    assert braves.counts == [5]
    # The run's provider results hold the result url (in-run state).
    assert state.provider_results == {"https://a.example/paper"}
    # Exactly one audit row, exactly the three closed keys, no term or URL anywhere.
    rows = _rows(database)
    assert len(rows) == 1
    row = rows[0]
    assert set(row) == {"provider", "query_id", "counts"}
    assert row == {
        "provider": "brave",
        "query_id": row["query_id"],
        "counts": 1,
    }
    assert len(row["query_id"]) == 32 and row["query_id"].islower()
    blob = json.dumps(row)
    for value in ("Co3O4", "transport", "a.example", "page-word", "paper"):
        assert value not in blob, value


def test_a_pre_dispatch_refusal_writes_no_row_but_names_the_failure(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    braves = FakeBraves(())
    state = _state(database, braves, FakeScholarly(()))
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=1, max_pages=5)),
        state=state,
    )

    with pytest.raises(HelperRefused) as empty:
        asyncio.run(toolset.web_search(["off-vocabulary"]))  # refused: empty filtered query
    assert empty.value.reason_code == "query_empty"
    with pytest.raises(HelperRefused) as caught:
        asyncio.run(toolset.web_search(["cobalt"]))  # the cap: refused before dispatch
    assert caught.value.reason_code == "query_cap"
    assert braves.queries == []  # nothing was ever dispatched
    assert _rows(database) == []


class FailingBraves:
    """The search client that fails at transport: the call went out and the answer did not."""

    def __init__(self, error: BaseException) -> None:
        self._error = error
        self.calls = 0

    async def search(self, query: HelperQuery, *, count: int) -> SearchResults:
        self.calls += 1
        raise self._error


class FailingScholarly:
    """The works client that fails at transport: the call went out and the answer did not."""

    def __init__(self, error: BaseException) -> None:
        self._error = error
        self.calls = 0

    async def search(self, query: HelperQuery, *, rows: int = 5) -> Any:
        self.calls += 1
        raise self._error


def _assert_one_failed_call_row(database: Database, provider: str) -> None:
    """One dispatched call's row: the closed three keys, ``counts`` zero (S-99c F5)."""
    rows = _rows(database)
    assert len(rows) == 1
    row = rows[0]
    assert set(row) == {"provider", "query_id", "counts"}
    assert row["provider"] == provider
    assert row["counts"] == 0
    assert len(row["query_id"]) == 32 and row["query_id"].islower()


def test_a_failed_web_search_still_writes_its_one_audit_row(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    """S-99c F5: a search that went out and failed is still billed and counted, so it is
    still audited — exactly one row, the closed shape, ``counts`` zero (live: 1 dispatch,
    0 rows)."""
    from martes.egress.errors import DependencyUnavailable

    braves = FailingBraves(DependencyUnavailable("brave", "connection_failed"))
    state = _state(database, braves, FakeScholarly(()))  # type: ignore[arg-type]
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )

    with pytest.raises(DependencyUnavailable):
        asyncio.run(toolset.web_search(["cobalt"]))

    assert braves.calls == 1
    _assert_one_failed_call_row(database, "brave")


def test_a_failed_page_fetch_still_writes_its_one_audit_row(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S-99c F5 on the fetch: the provenance refusal stays pre-dispatch (no row), but a fetch
    that went out and came back unusable writes its one ``counts: 0`` row."""
    from martes.egress.errors import DependencyUnavailable

    async def unusable(_state: HelperRunState, _url: str) -> str:
        raise DependencyUnavailable("web", "page_fetch_unusable")

    monkeypatch.setattr(HelperRunState, "fetch_page_bytes", unusable)
    state = _state(database, FakeBraves(()), FakeScholarly(()))
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=1, max_pages=1)),
        state=state,
    )

    with pytest.raises(DependencyUnavailable):
        asyncio.run(toolset.fetch_page("https://a.example/paper"))

    _assert_one_failed_call_row(database, "brave")


def test_a_failed_scholarly_search_still_writes_its_one_audit_row(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    """S-99c F5 on the works query: a dispatched Crossref call that failed is still audited."""
    from martes.egress.errors import DependencyRateLimited

    scholarly = FailingScholarly(DependencyRateLimited("crossref"))
    state = _state(database, FakeBraves(()), scholarly)  # type: ignore[arg-type]
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )

    with pytest.raises(DependencyRateLimited):
        asyncio.run(toolset.scholarly_search(["cobalt"]))

    assert scholarly.calls == 1
    _assert_one_failed_call_row(database, "crossref")


def test_the_page_charge_is_taken_and_the_url_must_be_provider_returned(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    state = _state(database, FakeBraves(()), FakeScholarly(()))
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=1, max_pages=1)),
        state=state,
    )

    with pytest.raises(HelperRefused) as caught:
        asyncio.run(toolset.fetch_page("https://never-returned.example/doc"))
    assert caught.value.reason_code == "url_not_provider_returned"
    assert _rows(database) == []
    assert state.pages == []


def test_scholarly_flow_records_dois_and_titles_and_one_crossref_row(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    scholarly = FakeScholarly(
        (("10.1234/a-record", "A study of cobalt oxides"), ("10.5678/another", "A second paper"))
    )
    state = _state(database, FakeBraves(()), scholarly)
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )

    answer = asyncio.run(toolset.scholarly_search(["Co3O4", "transport"]))
    records = json.loads(answer)
    assert records == [
        {"doi": "10.1234/a-record", "title": "A study of cobalt oxides"},
        {"doi": "10.5678/another", "title": "A second paper"},
    ]
    assert [r.terms for r in scholarly.queries] == [["Co3O4", "transport"]]
    assert {record.doi for record in state.scholarly_records} == {
        "10.1234/a-record",
        "10.5678/another",
    }
    rows = _rows(database)
    assert len(rows) == 1 and rows[0]["provider"] == "crossref" and rows[0]["counts"] == 2
    blob = json.dumps(rows[0])
    assert "Co3O4" not in blob and "title" not in blob
    # T1b: the ok row never takes the client's marker, whatever width the client mints.
    assert len(rows[0]["query_id"]) == 32 and rows[0]["query_id"].islower()
    assert rows[0]["query_id"] != PAGE_MINT_NOT_THE_ROW


class _StubResponse:
    """A synthetic Crossref answer: status 200, a works body, no redirect extension."""

    def __init__(self, body: dict[str, Any]) -> None:
        self.status_code = 200
        self.content = json.dumps(body).encode()
        self.extensions: dict[str, Any] = {}


class _StubClient:
    """The egress client stand-in: one ``get`` returning the synthetic works page.

    ``body`` defaults to T1a's one-titled-record works page, so T1a's existing
    ``lambda *_a, *_k: _StubClient()`` construction keeps working unchanged (S-99k: the
    parameter is defaulted rather than that call site edited).
    """

    def __init__(self, body: dict[str, Any] | None = None) -> None:
        self._body = (
            body
            if body is not None
            else {"message": {"items": [{"DOI": "10.1234/x", "title": ["T"]}]}}
        )

    async def get(self, *_args: Any, **_kwargs: Any) -> _StubResponse:
        return _StubResponse(self._body)


def test_the_real_scholarly_client_mints_the_audit_rows_own_id(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T1a (the review's falsifier): the real client's value is the audit row's shape.

    Only the egress seam is stubbed, installed before construction (the constructor calls
    ``egress_client`` and performs no network I/O). A fake returning ``mint_query_id()`` would
    prove nothing about the client, so this drives the real ``ScholarlyWorksClient``.
    """
    from martes.agents.helpers.scholarly import ScholarlyWorksClient
    from martes.audit.kinds import PRODUCT_KINDS, validate_fields
    from martes.egress import load_package_policy

    monkeypatch.setattr(
        "martes.agents.helpers.scholarly.egress_client", lambda *_a, **_k: _StubClient()
    )
    client = ScholarlyWorksClient(
        policy=load_package_policy(), audit=AuditWriter(database, KEY), contact="ops@example.org"
    )

    page = asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert len(page.query_id) == 32 and page.query_id.islower()
    validate_fields(
        PRODUCT_KINDS["helper_query"],
        {"provider": "crossref", "query_id": page.query_id, "counts": 1},
    )


# One usable works item, repeated across the F9 tests: a valid DOI and a non-empty title.
TITLED_ITEM: dict[str, Any] = {"DOI": "10.1234/kept", "title": ["A kept title"]}


def _real_scholarly(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
    *,
    items: list[Any],
) -> Any:
    """The real ``ScholarlyWorksClient`` over the T1a seam: egress stubbed, no network I/O."""
    from martes.agents.helpers.scholarly import ScholarlyWorksClient
    from martes.egress import load_package_policy

    monkeypatch.setattr(
        "martes.agents.helpers.scholarly.egress_client",
        lambda *_a, **_k: _StubClient({"message": {"items": items}}),
    )
    return ScholarlyWorksClient(
        policy=load_package_policy(), audit=AuditWriter(database, KEY), contact="ops@example.org"
    )


def test_a_titleless_works_item_is_dropped_and_the_titled_record_kept(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9a (red-before): one item without a title is dropped; the titled record survives."""
    client = _real_scholarly(
        database, monkeypatch, items=[TITLED_ITEM, {"DOI": "10.2345/untitled"}]
    )

    page = asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert [(record.doi, record.title) for record in page.records] == [
        ("10.1234/kept", "A kept title")
    ]


def test_a_works_item_with_an_empty_title_list_is_dropped(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9b (red-before): ``"title": []`` is an unusable record, dropped; the sibling stays."""
    client = _real_scholarly(
        database,
        monkeypatch,
        items=[TITLED_ITEM, {"DOI": "10.2345/empty-title", "title": []}],
    )

    page = asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert [(record.doi, record.title) for record in page.records] == [
        ("10.1234/kept", "A kept title")
    ]


def test_a_works_item_without_a_doi_is_dropped(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9c (red-before, 2A symmetry): a title-only item is dropped, the sibling stays."""
    client = _real_scholarly(
        database, monkeypatch, items=[TITLED_ITEM, {"title": ["No DOI on this item"]}]
    )

    page = asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert [(record.doi, record.title) for record in page.records] == [
        ("10.1234/kept", "A kept title")
    ]


def test_a_works_item_with_a_malformed_doi_is_dropped(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9d (red-before): a DOI that fails the contract shape is dropped with its item."""
    client = _real_scholarly(
        database,
        monkeypatch,
        items=[TITLED_ITEM, {"DOI": "not-a-doi", "title": ["Bad DOI"]}],
    )

    page = asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert [(record.doi, record.title) for record in page.records] == [
        ("10.1234/kept", "A kept title")
    ]


def test_the_tool_drops_a_malformed_item_and_audits_the_surviving_record(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9e (red-before, tool level): the live path drops one item, records the survivor,
    and writes one ``crossref`` ok row carrying the call's mint and the survivor count."""
    client = _real_scholarly(
        database, monkeypatch, items=[TITLED_ITEM, {"DOI": "10.2345/untitled"}]
    )
    state = _state(database, FakeBraves(()), client)
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )

    answer = asyncio.run(toolset.scholarly_search(["cobalt"]))

    assert json.loads(answer) == [{"doi": "10.1234/kept", "title": "A kept title"}]
    assert [(record.doi, record.title) for record in state.scholarly_records] == [
        ("10.1234/kept", "A kept title")
    ]
    rows = _rows(database)
    assert len(rows) == 1 and rows[0]["provider"] == "crossref"
    assert rows[0]["counts"] == 1
    # The ok row carries the call's own 32-hex mint (F7's row contract), not a client marker.
    assert len(rows[0]["query_id"]) == 32
    assert all(ch in "0123456789abcdef" for ch in rows[0]["query_id"])


def test_an_all_unusable_works_response_stays_a_provider_fault(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9f (guard, green before and after): the response floor still raises, not ``()``."""
    from martes.egress.errors import DependencyUnavailable

    client = _real_scholarly(database, monkeypatch, items=[{}, {"DOI": "10.1234/x"}])

    with pytest.raises(DependencyUnavailable) as caught:
        asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert (caught.value.service, caught.value.reason_code) == (
        "crossref",
        "dependency_response_invalid",
    )


@pytest.mark.parametrize("item", ["nope", None])
def test_a_non_mapping_works_item_stays_a_provider_fault(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
    item: Any,
) -> None:
    """T-F9g (guard, green before and after): the non-Mapping item stays envelope-fatal."""
    from martes.egress.errors import DependencyUnavailable

    client = _real_scholarly(database, monkeypatch, items=[item])

    with pytest.raises(DependencyUnavailable) as caught:
        asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert (caught.value.service, caught.value.reason_code) == (
        "crossref",
        "dependency_response_invalid",
    )


def test_a_fully_titled_works_response_is_unchanged(
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9h (guard, green before and after): an all-titled page is returned whole, in order."""
    client = _real_scholarly(
        database,
        monkeypatch,
        items=[TITLED_ITEM, {"DOI": "10.5678/another", "title": ["A second paper"]}],
    )

    page = asyncio.run(client.search(HelperQuery(terms=["cobalt"])))

    assert [(record.doi, record.title) for record in page.records] == [
        ("10.1234/kept", "A kept title"),
        ("10.5678/another", "A second paper"),
    ]


def test_the_crossref_row_counts_the_records_returned_to_the_helper(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T-F9i (the ``counts`` pin): a mixed response of N items with k dropped writes
    ``counts == N - k``, the records returned to the helper — never the provider's raw count."""
    items = [
        TITLED_ITEM,
        {"DOI": "10.2345/untitled"},
        {"DOI": "10.5678/another", "title": ["A second paper"]},
    ]
    client = _real_scholarly(database, monkeypatch, items=items)
    state = _state(database, FakeBraves(()), client)
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )

    asyncio.run(toolset.scholarly_search(["cobalt"]))

    rows = _rows(database)
    assert len(rows) == 1
    assert rows[0]["counts"] == 2 == len(state.scholarly_records)


SENTINEL_MINT = "0123456789abcdef0123456789abcdef"


def test_every_ok_row_carries_the_calls_own_mint(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T1b (preferred form): every ok row's ``query_id`` is the call's one mint.

    ``helper_call`` looks ``mint_query_id`` up as a module global at call time, so patching
    ``martes.agents.helpers.audit.mint_query_id`` pins the row's id for all three tools. The
    scholarly client binds its own reference at import, so this does not pin the client's mint
    — T1a does.
    """
    monkeypatch.setattr("martes.agents.helpers.audit.mint_query_id", lambda: SENTINEL_MINT)

    async def page_text(_state: HelperRunState, _url: str) -> str:
        return "visible page text"

    monkeypatch.setattr(HelperRunState, "fetch_page_bytes", page_text)
    braves = FakeBraves(
        ({"url": "https://a.example/paper", "host": "a.example", "title": "T", "snippet": "S"},)
    )
    state = _state(database, braves, FakeScholarly((("10.1234/a-record", "A study"),)))
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=8, max_pages=5)),
        state=state,
    )

    asyncio.run(toolset.web_search(["cobalt"]))
    asyncio.run(toolset.fetch_page("https://a.example/paper"))
    asyncio.run(toolset.scholarly_search(["cobalt"]))

    rows = _rows(database)
    assert len(rows) == 3
    assert {row["provider"] for row in rows} == {"brave", "crossref"}
    assert [row["query_id"] for row in rows] == [SENTINEL_MINT] * 3


def test_a_minting_in_an_eval_run_is_refused_and_names_no_tool(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    limits: ChildLimits,
) -> None:
    from martes.contracts import ResearchPlan
    from martes.contracts.research_plan import AngleTask, PlannedProperty

    plan = ResearchPlan(
        properties=[
            PlannedProperty(
                property="band_gap",
                angle_tasks=[
                    AngleTask(angle=t.angle, focus=t.focus, task=t.task) for t in templates
                ],
            )
        ]
    )
    with pytest.raises(ToolRefused) as caught:
        with eval_run_scope():
            mint_children(plan, templates=templates, limits=limits)
    assert caught.value.reason_code == "eval_run_tool_refused"
    # Outside the eval scope the same plan mints: the scope, not the plan, was refused.
    mint_children(plan, templates=templates, limits=limits)


def test_every_tool_definition_is_the_shipped_canonical_one() -> None:
    """FU-M0-24: a remote-role call's function tools ride the pass as shipped definitions.
    The canonical text of each prepared definition must be exactly the shipped fixture's, so
    a code-or-fixture drift fails here rather than at a helper call."""
    manifest = package_fixture_manifest()
    for name in TOOL_DESCRIPTIONS:
        # The id splits the tool name on a dot: the shipped-tree scan (tests/unit/prompts/
        # prompt_fixture_checks.py) admits no non-digest token of 32+ characters, and
        # ``tool_definition_scholarly_search`` is exactly 32.
        shipped = manifest.load(f"contracts.research.tool_definition.{name}").text()
        assert tool_definition(name) == shipped, name


# ---------------------------------------------------------------- S-99y: shipped return shapes (F3)

RETURN_SHAPE_ID = "contracts.research.tool_return.{}"
_RETURN_KEYS = frozenset({"fields", "kind", "max_items", "shape", "tool"})
_RETURN_FIELD_TOKEN = re.compile(r"[a-z][a-z0-9_]*:(str|int)\??")


def _return_shape(name: str) -> dict[str, Any]:
    """The shipped return-shape descriptor for ``name``, parsed -- never through the binding."""
    loaded = package_fixture_manifest().load(RETURN_SHAPE_ID.format(name))
    parsed: dict[str, Any] = json.loads(loaded.text())
    return parsed


def _shape_field_types(descriptor: dict[str, Any]) -> dict[str, tuple[str, bool]]:
    """``{field: (type, optional)}`` from a descriptor's ``name:type`` tokens."""
    fields: dict[str, tuple[str, bool]] = {}
    for token in descriptor["fields"]:
        field, _, kind = token.partition(":")
        optional = kind.endswith("?")
        fields[field] = (kind.removesuffix("?"), optional)
    return fields


def _value_matches(value: Any, kind: str, optional: bool) -> bool:
    """A JSON value's type by identity: ``true`` is a bool, never an ``int``."""
    if value is None:
        return optional
    if kind == "int":
        return type(value) is int
    return type(value) is str


@pytest.mark.parametrize("name", HELPER_TOOL_NAMES)
def test_every_tool_return_shape_is_shipped_and_well_formed(name: str) -> None:
    """F3 T3: each helper tool's return shape is a shipped, well-formed descriptor.

    Checked independently of ``martes.llm.binding``: a malformed fixture must fail here, where
    it is loud, rather than silently contribute no shape and refuse every helper return.
    """
    descriptor = _return_shape(name)
    assert set(descriptor) == _RETURN_KEYS, name
    assert descriptor["shape"] == "tool-return/1", name
    assert descriptor["tool"] == name, name
    assert descriptor["kind"] in ("object", "list"), name
    assert type(descriptor["max_items"]) is int, name
    if descriptor["kind"] == "object":
        assert descriptor["max_items"] == 1, name
    else:
        assert 1 <= descriptor["max_items"] <= 20, name
    tokens = descriptor["fields"]
    assert isinstance(tokens, list) and tokens, name
    names = [token.partition(":")[0] for token in tokens]
    assert names == sorted(names), name
    assert len(set(names)) == len(names), name
    assert all(_RETURN_FIELD_TOKEN.fullmatch(token) for token in tokens), name


def test_each_helper_tool_return_matches_its_shipped_shape(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F3 T3: each tool's emitted JSON has exactly its shape's fields and JSON types.

    Run each tool against the existing fakes and compare here, from the fixture text -- the
    binding is not called, so a bug in the validator cannot grade itself.
    """
    braves = FakeBraves(
        ({"url": "https://a.example/paper", "host": "a.example", "title": "T", "snippet": "S"},)
    )
    scholarly = FakeScholarly((("10.1234/a-record", "A study of cobalt oxides"),))

    async def page_text(_state: HelperRunState, _url: str) -> str:
        return "visible page text"

    monkeypatch.setattr(HelperRunState, "fetch_page_bytes", page_text)
    state = _state(database, braves, scholarly)
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=8, max_pages=5)),
        state=state,
    )
    emitted = {
        "web_search": asyncio.run(toolset.web_search(["cobalt"])),
        "fetch_page": asyncio.run(toolset.fetch_page("https://a.example/paper")),
        "scholarly_search": asyncio.run(toolset.scholarly_search(["cobalt"])),
    }
    assert set(emitted) == set(HELPER_TOOL_NAMES)
    for name, text in emitted.items():
        descriptor = _return_shape(name)
        types = _shape_field_types(descriptor)
        value = json.loads(text)
        if descriptor["kind"] == "object":
            assert isinstance(value, dict), name
            items = [value]
        else:
            assert isinstance(value, list), name
            items = value
        assert len(items) <= descriptor["max_items"], name
        for item in items:
            assert isinstance(item, dict), name
            assert set(item) == set(types), name
            for field, (kind, optional) in types.items():
                assert _value_matches(item[field], kind, optional), (name, field)


def test_return_shape_family_equals_helper_tool_names() -> None:
    """F3 T3: the shipped shape family is exactly the one registry name source.

    A fourth helper tool without its descriptor -- or a stray descriptor for no tool -- fails.
    """
    ids = package_fixture_manifest().ids("contracts.research.tool_return.")
    assert set(ids) == {RETURN_SHAPE_ID.format(name) for name in HELPER_TOOL_NAMES}


def test_a_return_shape_carries_no_provider_text_or_example() -> None:
    """F3 T3: a descriptor's values are only the marker, tool name, body token, one integer and
    ``name:type`` tokens -- so it can never quietly become a sample return (panel ruling §2.6).

    The eval-exclusion scan is blind to this fixture family (it walks object keys, and the
    field names are list values); this pin is the guarantee that keeps the fixture clear of
    provider text and example values.
    """
    for name in HELPER_TOOL_NAMES:
        descriptor = _return_shape(name)
        text = package_fixture_manifest().load(RETURN_SHAPE_ID.format(name)).text()
        assert set(descriptor) == _RETURN_KEYS, name
        assert descriptor["shape"] == "tool-return/1", name
        assert descriptor["tool"] == name, name
        assert descriptor["kind"] in ("object", "list"), name
        assert type(descriptor["max_items"]) is int, name
        tokens = descriptor["fields"]
        assert isinstance(tokens, list), name
        assert all(
            isinstance(token, str) and _RETURN_FIELD_TOKEN.fullmatch(token) for token in tokens
        ), name
        assert "http" not in text, name


def test_the_minted_query_id_is_hex_and_not_derived_from_the_call(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    first, second = mint_query_id(), mint_query_id()
    assert first != second
    assert len(first) == 32 and set(first) <= set("0123456789abcdef")
    assert len(second) == 32


class GrowingBraves(FakeBraves):
    """A search client whose second call returns a different URL than its first."""

    def __init__(self, first: tuple[dict[str, str], ...], second: tuple[dict[str, str], ...]):
        self._calls = (first, second)
        self.queries: list[HelperQuery] = []
        self.counts: list[int] = []

    async def search(self, query: HelperQuery, *, count: int) -> SearchResults:
        self.queries.append(query)
        self.counts.append(count)
        index = min(len(self.queries) - 1, len(self._calls) - 1)
        results = tuple(WebSearchResult.from_untrusted(entry) for entry in self._calls[index])
        return SearchResults(query_id=mint_query_id(), results=results)


async def _never_resolve(service: str) -> tuple[Any, ...]:
    """The resolver as a deterministic failure at a stage past the provenance gate."""
    from martes.egress.errors import DependencyUnavailable

    raise DependencyUnavailable(service, "dns_lookup_failed")


def _admitted_path_state(
    database: Database, templates: tuple[RegisteredTemplate, ...]
) -> tuple[HelperRunState, GrowingBraves]:
    from martes.egress import load_package_policy

    braves = GrowingBraves(
        ({"url": "https://a.example/first", "host": "a.example", "title": "F", "snippet": "S"},),
        ({"url": "https://b.example/second", "host": "b.example", "title": "S2", "snippet": "S"},),
    )
    state = _state(database, braves, FakeScholarly(()), policy=load_package_policy())
    return state, braves


def test_the_run_zone_admits_every_searchs_url_and_grew_no_hole(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The seam the S-94 web-admission rule turns on (driver rule (a)): one transport bound
    for the run, whose admitted set grows exactly through the search client's own returned
    results — a URL from the second search is admitted by the same bound zone, and a URL no
    search returned is never admitted, whatever the run has grown through. Admitted-path
    errors are shown offline at the first stage past the provenance gate (dns lookup)."""
    from martes.egress.errors import DependencyUnavailable

    state, braves = _admitted_path_state(database, templates)
    toolset = ChildToolset(
        template=templates[0],
        budget=ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5)),
        state=state,
    )
    asyncio.run(toolset.web_search(["cobalt"]))
    assert state.provider_results == {"https://a.example/first"}
    # One durable transport for the run, bound at the first fetch, not one per exchange.
    assert state._web_transport is None  # noqa: SLF001 - nothing fetched yet
    transport = None

    with run_scope("run1"):
        monkeypatch.setattr(
            "martes.egress.transport.resolve",
            lambda host, port, *, service: _never_resolve(service),
        )
        # The first search's URL is admitted by the bound zone...
        with pytest.raises(DependencyUnavailable) as first:
            asyncio.run(state.fetch_page_bytes("https://a.example/first"))
        assert first.value.reason_code == "dns_lookup_failed"
        transport = state._web_transport  # noqa: SLF001 - the seam the test is about
        assert transport is not None
        # ... and the second search — returned after the zone was bound — grows the set:
        asyncio.run(toolset.web_search(["transport"]))
        assert state.provider_results == {
            "https://a.example/first",
            "https://b.example/second",
        }
        with pytest.raises(DependencyUnavailable) as second:
            asyncio.run(state.fetch_page_bytes("https://b.example/second"))
        assert second.value.reason_code == "dns_lookup_failed"
        # Growth did not become an open web: a URL no search ever returned is refused —
        # first at the helper layer, then at the bound transport's own gate, reached by
        # bypassing the helper-layer check: the zone binding refuses it on its own, so the
        # growth cannot open a hole even in code that never consults the helper layer.
        with pytest.raises(HelperRefused) as hole:
            asyncio.run(state.fetch_page_bytes("https://never-returned.example/doc"))
        assert hole.value.reason_code == "url_not_provider_returned"
        from martes.egress.errors import EgressRefused
        from martes.egress.transport import egress_client

        with pytest.raises(EgressRefused) as direct:

            async def through_the_zone() -> None:  # the helper-layer check is not consulted
                async with egress_client(transport) as client:
                    await client.get("https://never-returned.example/doc")

            asyncio.run(through_the_zone())
        assert direct.value.reason_code == "url_not_provider_returned"
        assert direct.value.zone == "web"
        assert state._web_transport is transport  # noqa: SLF001 - one transport across all
        # And the admitted set is handed out only as a read-only view — the one growth path
        # is admit_provider_results, fed by the search flow and nothing else.
        assert isinstance(state.provider_results, frozenset)

"""The fetch (plan S-43): required and optional sources, run-scoped rows, the taint mark."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from martes.contracts import QuerySpec
from martes.contracts.query_spec import ElementFilter, Preference, PropertyRange
from martes.egress import (
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    MaterialsProjectClient,
    OptimadeClient,
)
from martes.egress.services import MaterialsProjectPage, OptimadePage, PropertyBound
from martes.evidence import (
    DEFAULT_MP_LIMIT,
    DEFAULT_OPTIMADE_MAX_RECORDS,
    EvidenceFetcher,
    EvidenceQueryUnderspecified,
    FetchBody,
    OptimadeSource,
    current_fetch_body,
    fetch_taint_refusal,
    foreign_citations,
)
from martes.obs import counters_snapshot
from martes.state import (
    Database,
    RunStart,
    ensure_evidence_schema,
    prepare_data_directory,
    read_evidence_for_run,
    start_run,
)

TS = "2026-11-29T10:00:00.000Z"
VERSION = "2026.09.28"
CLOCK = 1_795_000_000.0
COD_BASE = "https://www.crystallography.net/cod/optimade"


class ScriptedMp:
    """Answers the Materials Project calls from a script; records each call's taint state."""

    def __init__(self, data: Sequence[dict[str, Any]] = (), total: int | None = None) -> None:
        self.data = tuple(data)
        self.total = total
        self.version: Any = VERSION
        self.error: Exception | None = None
        self.calls: list[dict[str, Any]] = []
        self.taint: list[tuple[FetchBody | None, str | None]] = []

    async def database_version(self) -> str:
        self.taint.append((current_fetch_body(), fetch_taint_refusal()))
        if self.error is not None:
            raise self.error
        return self.version  # type: ignore[no-any-return]

    async def summary(
        self,
        *,
        elements: Sequence[str],
        fields: Sequence[str],
        limit: int,
        exclude_elements: Sequence[str],
        ranges: Sequence[PropertyBound],
    ) -> MaterialsProjectPage:
        self.taint.append((current_fetch_body(), fetch_taint_refusal()))
        self.calls.append(
            {
                "elements": list(elements),
                "fields": list(fields),
                "limit": limit,
                "exclude_elements": list(exclude_elements),
                "ranges": list(ranges),
            }
        )
        return MaterialsProjectPage(data=self.data, total_doc=self.total, api_version=None)


class ScriptedOptimade:
    """Answers OPTIMADE structure queries per element count; may fail on the Nth call."""

    def __init__(
        self,
        by_nelements: dict[int, list[dict[str, Any]]] | None = None,
        *,
        error: Exception | None = None,
        fail_on_call: int = 1,
        more: bool = False,
    ) -> None:
        self.by_nelements = by_nelements or {}
        self.error = error
        self.fail_on_call = fail_on_call
        self.more = more
        self.calls: list[dict[str, Any]] = []
        self.taint: list[str | None] = []

    async def structures(
        self,
        *,
        elements: Sequence[str],
        nelements: int,
        page_limit: int,
        response_fields: Sequence[str],
        exclude_elements: Sequence[str],
        max_records: int,
    ) -> OptimadePage:
        self.taint.append(fetch_taint_refusal())
        self.calls.append(
            {
                "elements": list(elements),
                "nelements": nelements,
                "page_limit": page_limit,
                "fields": list(response_fields),
                "exclude_elements": list(exclude_elements),
                "max_records": max_records,
            }
        )
        if self.error is not None and len(self.calls) >= self.fail_on_call:
            raise self.error
        return OptimadePage(
            data=tuple(self.by_nelements.get(nelements, [])),
            meta={"more_data_available": self.more},
        )


def mp_doc(record_id: str, formula: str, **over: Any) -> dict[str, Any]:
    return {"material_id": record_id, "formula_pretty": formula, "e_total": 12.5, **over}


def structure(record_id: str, formula: str, nelements: int) -> dict[str, Any]:
    return {
        "id": record_id,
        "attributes": {"chemical_formula_reduced": formula, "nelements": nelements},
    }


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_evidence_schema(db)
    try:
        yield db
    finally:
        db.close()


def start(db: Database, run_id: str = "run1") -> None:
    start_run(
        db,
        RunStart(
            run_id=run_id,
            mode="triage",
            started_at=TS,
            request_byte_length=9,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )


def make_spec() -> QuerySpec:
    return QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[
            ElementFilter(symbol="O", presence="required"),
            PropertyRange(property="energy_above_hull", maximum=0.05, unit="eV/atom"),
        ],
        preferences=[
            Preference(
                property="dielectric_constant",
                direction="maximize",
                weight=0.7,
                missing_rule="penalize",
            ),
            Preference(
                property="number_of_elements",
                direction="minimize",
                weight=0.3,
                missing_rule="ignore",
            ),
        ],
        fuzzy_defaults=[],
        mode="triage",
    )


def fetch(fetcher: EvidenceFetcher, db: Database, run_id: str = "run1", **kw: Any) -> Any:
    return asyncio.run(fetcher.fetch(make_spec(), run_id=run_id, database=db, clock=CLOCK, **kw))


def test_the_real_clients_satisfy_the_source_protocols() -> None:
    assert hasattr(MaterialsProjectClient, "summary")
    assert hasattr(MaterialsProjectClient, "database_version")
    assert hasattr(OptimadeClient, "structures")


def test_a_fetch_writes_rows_from_the_materials_project_and_each_listed_provider(
    database: Database,
) -> None:
    start(database)
    mp = ScriptedMp(
        [
            mp_doc("mp-1", "BaTiO3", symmetry={"number": 221, "symbol": "Pm-3m"}),
            mp_doc("mp-2", "SrTiO3"),
        ],
        total=2,
    )
    cod = ScriptedOptimade({2: [structure("c1", "O2Ti", 2)], 3: [structure("c2", "BaO3Ti", 3)]})
    oqmd = ScriptedOptimade({3: [structure("o1", "BaO3Ti", 3)]})
    fetcher = EvidenceFetcher(
        materials_project=mp,
        optimade=[
            OptimadeSource("oqmd", oqmd, "https://oqmd.org/optimade"),
            OptimadeSource("cod", cod, COD_BASE),
        ],
    )
    outcome = fetch(fetcher, database)

    assert [s.provider for s in outcome.sources] == ["materials_project", "cod", "oqmd"]
    mp_status, cod_status, oqmd_status = outcome.sources
    assert (mp_status.status, mp_status.required, mp_status.database_version) == (
        "ok",
        True,
        VERSION,
    )
    assert mp_status.truncated is False
    assert (cod_status.status, cod_status.required, cod_status.database_version) == (
        "ok",
        False,
        None,
    )
    stored = read_evidence_for_run(database, "run1")
    assert outcome.evidence_count == len(stored) > 0
    assert mp_status.record_count + cod_status.record_count + oqmd_status.record_count == len(
        stored
    )
    # DoD 5 (d): every db: id carries the run's id as fetch_run_id, a version and a link
    assert {s.fetch_run_id for s in stored} == {"run1"}
    assert all(s.record.evidence_id.startswith("db:") for s in stored)
    providers = {s.record.provider for s in stored}
    assert providers == {"materials_project", "cod", "oqmd"}
    mp_rows = [s for s in stored if s.record.provider == "materials_project"]
    # the space group is on every row of a record that reports one, and absent otherwise
    assert {s.record.source_record_id: s.record.space_group for s in mp_rows} == {
        "mp-1": 221,
        "mp-2": None,
    }
    assert sum(s.record.source_record_id == "mp-1" for s in mp_rows) > 1
    assert all(s.record.space_group is None for s in stored if s.record.provider == "cod")
    assert outcome.space_groups == {("materials_project", "mp-1"): 221}
    assert {s.record.database_version for s in mp_rows} == {VERSION}
    assert {s.record.retrieved_at for s in stored} == {
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(CLOCK))
    }
    assert {s.record.source_url[:8] for s in stored} == {"https://"}
    # the element-count windows asked of OPTIMADE follow the plan: O is required, so N = 1..3
    assert [c["nelements"] for c in cod.calls] == [1, 2, 3]
    assert all(c["elements"] == ["O"] and c["page_limit"] == 20 for c in cod.calls)
    assert mp.calls[0]["elements"] == ["O"]
    assert set(mp.calls[0]["fields"]) == {
        "material_id",
        "formula_pretty",
        "symmetry",
        "e_total",
        "energy_above_hull",
        "nelements",
    }
    assert mp.calls[0]["limit"] == DEFAULT_MP_LIMIT
    assert all(c["max_records"] == DEFAULT_OPTIMADE_MAX_RECORDS for c in cod.calls)


def test_a_second_run_cites_only_its_own_rows(database: Database) -> None:
    start(database, "run1")
    start(database, "run2")
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")], total=1)
    fetcher = EvidenceFetcher(materials_project=mp)
    fetch(fetcher, database, "run1")
    fetch(fetcher, database, "run2")
    one = [s.record.evidence_id for s in read_evidence_for_run(database, "run1")]
    two = [s.record.evidence_id for s in read_evidence_for_run(database, "run2")]
    assert one and two and set(one).isdisjoint(two)
    assert foreign_citations(database, "run1", one) == []
    assert foreign_citations(
        database, "run1", [*one, two[0], "db:materials_project:ffff"]
    ) == sorted([two[0], "db:materials_project:ffff"])


def test_an_optional_provider_that_is_down_is_listed_unavailable_and_keeps_no_rows(
    database: Database,
) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")], total=1)
    cod = ScriptedOptimade(
        {1: [structure("c0", "O", 1)]},
        error=DependencyUnavailable("optimade-cod", "dependency_server_error"),
        fail_on_call=2,
    )
    oqmd = ScriptedOptimade({1: [structure("o1", "O", 1)]})
    fetcher = EvidenceFetcher(
        materials_project=mp,
        optimade=[
            OptimadeSource("cod", cod, COD_BASE),
            OptimadeSource("oqmd", oqmd, "https://oqmd.org/optimade"),
        ],
    )
    outcome = fetch(fetcher, database)
    cod_status = next(s for s in outcome.sources if s.provider == "cod")
    assert (cod_status.status, cod_status.reason_code, cod_status.record_count) == (
        "unavailable",
        "dependency_server_error",
        0,
    )
    assert len(cod.calls) == 2  # it stopped asking once it failed
    stored = read_evidence_for_run(database, "run1")
    assert "cod" not in {s.record.provider for s in stored}  # the half-read provider kept nothing
    assert {"materials_project", "oqmd"} == {s.record.provider for s in stored}
    assert next(s for s in outcome.sources if s.provider == "oqmd").status == "ok"
    snapshot = counters_snapshot()
    assert snapshot  # counters are emitted through C-23's helper


@pytest.mark.parametrize(
    "error",
    [
        DependencyUnavailable("optimade-cod", "dependency_server_error"),
        DependencyAuthFailed("optimade-cod"),
        DependencyRateLimited("optimade-cod"),
    ],
)
def test_a_required_provider_that_fails_raises_its_named_error(
    database: Database, error: Exception
) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")])
    cod = ScriptedOptimade(error=error, fail_on_call=1)
    oqmd = ScriptedOptimade({1: [structure("o1", "O", 1)]})
    fetcher = EvidenceFetcher(
        materials_project=mp,
        optimade=[
            OptimadeSource("cod", cod, COD_BASE, required=True),
            OptimadeSource("oqmd", oqmd, "https://oqmd.org/optimade"),
        ],
    )
    with pytest.raises(type(error)) as raised:
        fetch(fetcher, database)
    assert raised.value is error
    assert oqmd.calls == []  # no later source is asked
    # the Materials Project rows, fetched before the failure, were written; none from cod
    assert {s.record.provider for s in read_evidence_for_run(database, "run1")} == {
        "materials_project"
    }


@pytest.mark.parametrize(
    "error",
    [
        DependencyUnavailable("materials-project", "dependency_server_error"),
        DependencyAuthFailed("materials-project"),
        DependencyRateLimited("materials-project"),
    ],
)
def test_the_materials_project_is_required(database: Database, error: Exception) -> None:
    start(database)
    mp = ScriptedMp()
    mp.error = error
    cod = ScriptedOptimade({1: [structure("c1", "O", 1)]})
    fetcher = EvidenceFetcher(materials_project=mp, optimade=[OptimadeSource("cod", cod, COD_BASE)])
    with pytest.raises(type(error)):
        fetch(fetcher, database)
    assert cod.calls == []
    assert read_evidence_for_run(database, "run1") == []


@pytest.mark.parametrize("version", ["", None, 3, "two words", "x" * 80])
def test_an_unusable_database_version_fails_the_required_source(
    database: Database, version: Any
) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")])
    mp.version = version
    with pytest.raises(DependencyUnavailable) as raised:
        fetch(EvidenceFetcher(materials_project=mp), database)
    assert raised.value.reason_code == "dependency_response_invalid"
    assert mp.calls == []


def test_truncation_is_reported(database: Database) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")], total=5000)
    cod = ScriptedOptimade({1: [structure("c1", "O", 1)]}, more=True)
    outcome = fetch(
        EvidenceFetcher(materials_project=mp, optimade=[OptimadeSource("cod", cod, COD_BASE)]),
        database,
    )
    assert [s.truncated for s in outcome.sources] == [True, True]
    full = ScriptedMp([mp_doc("mp-1", "BaTiO3")], total=None)
    start(database, "run2")
    outcome = fetch(EvidenceFetcher(materials_project=full, mp_limit=1), database, "run2")
    assert outcome.sources[0].truncated is True  # a full page and no total: assume more


def test_every_outbound_call_is_inside_the_taint_scope(database: Database) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")])
    cod = ScriptedOptimade({1: [structure("c1", "O", 1)]})
    assert current_fetch_body() is None
    fetch(
        EvidenceFetcher(materials_project=mp, optimade=[OptimadeSource("cod", cod, COD_BASE)]),
        database,
    )
    assert len(mp.taint) == 2 and len(cod.taint) == 3
    for body, refusal in mp.taint:
        assert isinstance(body, FetchBody)
        assert (body.persist_text, body.payload_class) == ("never", "request_derived")
        assert body.service == "materials-project"
        assert refusal == "request_derived"
        assert "O" not in repr(body)
    assert set(cod.taint) == {"request_derived"}
    # and it is gone when the fetch returns
    assert current_fetch_body() is None
    assert fetch_taint_refusal() is None


def test_a_query_with_no_required_element_asks_no_source(database: Database) -> None:
    start(database)
    spec = QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[ElementFilter(symbol="Pb", presence="excluded")],
        preferences=[],
        fuzzy_defaults=[],
        mode="triage",
    )
    mp = ScriptedMp()
    with pytest.raises(EvidenceQueryUnderspecified):
        asyncio.run(
            EvidenceFetcher(materials_project=mp).fetch(spec, run_id="run1", database=database)
        )
    assert mp.taint == []


def test_the_fetch_needs_the_run_row_and_lists_each_provider_once(database: Database) -> None:
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")])
    with pytest.raises(sqlite3.IntegrityError):  # no run row: the foreign key refuses
        fetch(EvidenceFetcher(materials_project=mp), database, "ghost")
    cod = ScriptedOptimade()
    with pytest.raises(ValueError):
        EvidenceFetcher(
            materials_project=mp,
            optimade=[OptimadeSource("cod", cod, COD_BASE), OptimadeSource("cod", cod, COD_BASE)],
        )
    with pytest.raises(ValueError):
        EvidenceFetcher(materials_project=mp, optimade=[OptimadeSource("Not-Valid", cod, COD_BASE)])


def pushdown_spec() -> QuerySpec:
    return QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[
            ElementFilter(symbol="O", presence="required"),
            ElementFilter(symbol="Pb", presence="excluded"),
            ElementFilter(symbol="Cd", presence="excluded"),
            PropertyRange(property="energy_above_hull", maximum=0.05, unit="eV/atom"),
            PropertyRange(property="band_gap", minimum=3.0, unit="eV"),
            PropertyRange(property="density", maximum=9.0, unit="g/cm^3"),
        ],
        preferences=[
            Preference(
                property="dielectric_constant",
                direction="maximize",
                weight=1.0,
                missing_rule="penalize",
            )
        ],
        fuzzy_defaults=[],
        mode="triage",
    )


def test_the_hard_filters_a_source_can_take_are_pushed_down_to_it(database: Database) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")], total=1)
    cod = ScriptedOptimade({1: [structure("c1", "O", 1)]})
    fetcher = EvidenceFetcher(
        materials_project=mp,
        optimade=[OptimadeSource("cod", cod, COD_BASE)],
        mp_limit=2500,
        optimade_max_records=60,
    )
    asyncio.run(fetcher.fetch(pushdown_spec(), run_id="run1", database=database, clock=CLOCK))
    (call,) = mp.calls
    assert call["exclude_elements"] == ["Cd", "Pb"]
    # verified registry ranges only (density became verified at S-33r)
    assert call["ranges"] == [
        PropertyBound(name="band_gap", minimum=3.0),
        PropertyBound(name="density", maximum=9.0),
        PropertyBound(name="energy_above_hull", maximum=0.05),
    ]
    assert call["limit"] == 2500
    assert all(c["exclude_elements"] == ["Cd", "Pb"] for c in cod.calls)
    assert all(c["max_records"] == 60 for c in cod.calls)
    # the pushed terms travel inside the taint scope, never as a repr or a label
    for body, _ in mp.taint:
        assert isinstance(body, FetchBody)
        terms = dict(body.params)
        assert terms["exclude_elements"] == "Cd,Pb"
        assert terms["ranges"] == ("band_gap:3.0:None,density:None:9.0,energy_above_hull:None:0.05")
        assert "Pb" not in repr(body)


def test_a_source_cut_short_by_the_bound_is_still_reported_truncated(database: Database) -> None:
    start(database)
    mp = ScriptedMp([mp_doc("mp-1", "BaTiO3")], total=9000)
    cod = ScriptedOptimade({1: [structure("c1", "O", 1)]}, more=True)
    outcome = asyncio.run(
        EvidenceFetcher(
            materials_project=mp,
            optimade=[OptimadeSource("cod", cod, COD_BASE)],
            mp_limit=DEFAULT_MP_LIMIT,
        ).fetch(pushdown_spec(), run_id="run1", database=database, clock=CLOCK)
    )
    assert [s.truncated for s in outcome.sources] == [True, True]

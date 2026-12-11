"""The production wiring of ``martes ask`` (``open_ask_services``).

The services are built from a loaded configuration over temporary directories: the SQLite
database, the audit key, the embedded graph store, and a Qdrant client that is in memory (the one
construction site, ``chain.open_paper_stores``, is told to build ``QdrantClient(":memory:")``).
Only what faces the network is a double: the model daemon and the structure-database fetcher.
Nothing here opens port 11434, 6333 or a credential.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import socket
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from qdrant_client import QdrantClient, models
from test_ask import (
    ALL_PAPERS,
    MARKDOWN,
    POLICY_FIXTURE,
    PaperSpec,
    QueryRecorder,
    RecordingDaemon,
    StubFetcher,
    claim_answer,
    claim_id,
    committed_publication,
    expand_claims,
    expand_graph,
    extracted,
    identity,
    paper_spec,
    point_for,
    pub_id,
    publication_graph_iri,
    staged_publication,
    stated,
    unit_vector,
    write_publication,
)

from martes import cli
from martes.audit import AuditWriter
from martes.cli import ask as ask_cli
from martes.cli.exit_codes import exit_code_for
from martes.config import ConfigSources, LoadedConfig
from martes.graph.store import GraphStore
from martes.llm import DaemonClient
from martes.orchestrate import chain, compose
from martes.orchestrate.ask import AskServices, PaperStores
from martes.orchestrate.compose import ProductionFetcher, open_ask_services
from martes.orchestrate.spend import SpendMeter
from martes.policy import load_policy_data
from martes.state import Database, EngineBusy, StoreUnavailable, acquire_engine_lock
from martes.state.datadir import prepare_data_directory
from martes.state.retraction_schema import ensure_retraction_schema
from martes.vector.errors import CollectionConfigMismatch
from martes.vector.store import (
    CLAIMS_COLLECTION,
    CROPS_COLLECTION,
    VECTOR_DIMENSION,
    PendingPoint,
    VectorStore,
)

RESEARCH_OFF = "[research]\nenabled = false\n"


def _research_off(world: Any) -> LoadedConfig:
    config: LoadedConfig = world.configured(extra=RESEARCH_OFF)
    return config


@pytest.fixture
def memory_qdrant(monkeypatch: pytest.MonkeyPatch) -> QdrantClient:
    """The construction site builds an in-memory client instead of dialling ``127.0.0.1:6333``."""
    client = QdrantClient(":memory:")
    monkeypatch.setattr(chain, "QdrantClient", lambda **_: client)
    return client


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class _StartSpy:
    """Stands in for ``DaemonClient.start``: counts calls and hands out the scripted daemon."""

    def __init__(self, daemon: Any) -> None:
        self.calls = 0
        self.daemon = daemon

    async def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        return self.daemon


class _EmbeddingDaemon(RecordingDaemon):
    """The scripted daemon with the embedding boundary the production client has."""

    def __init__(self, *args: Any, embedder: QueryRecorder, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._embedder = embedder

    async def embed(self, parts: Sequence[Any]) -> Any:
        return await self._embedder.embed(parts)


# --------------------------------------------------------------------- what is composed


def test_the_production_services_are_the_real_collaborators(
    world: Any, memory_qdrant: QdrantClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = _StartSpy(object())
    monkeypatch.setattr(compose.DaemonClient, "start", spy)
    config = _research_off(world)

    async def scenario() -> None:
        async with open_ask_services(config) as services:
            assert isinstance(services.database, Database)
            assert isinstance(services.audit, AuditWriter)
            assert isinstance(services.meter, SpendMeter)
            assert isinstance(services.fetcher, ProductionFetcher)
            assert services.paper is not None
            assert isinstance(services.paper, PaperStores)
            assert isinstance(services.paper.graph, GraphStore)
            assert isinstance(services.paper.vectors, VectorStore)
            # The daemon is not opened by opening the services (the bind check comes first).
            assert spy.calls == 0
            assert await services.open_daemon() is spy.daemon
            assert spy.calls == 1

    asyncio.run(scenario())


def test_the_paper_stores_are_opened_by_the_one_function_the_ingest_chain_uses(
    world: Any, memory_qdrant: QdrantClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Path] = []
    real = chain.open_paper_stores

    def recording(directory: Any) -> Any:
        seen.append(directory.root)
        return real(directory)

    monkeypatch.setattr(compose, "open_paper_stores", recording)

    async def scenario() -> None:
        async with open_ask_services(_research_off(world)):
            pass

    asyncio.run(scenario())

    assert seen == [world.tmp / "data"]


def test_the_preflight_creates_only_the_absent_collections_and_writes_no_point(
    world: Any, memory_qdrant: QdrantClient
) -> None:
    # The claims collection exists, correctly shaped, with one point; the crops collection is
    # absent.
    memory_qdrant.create_collection(
        CLAIMS_COLLECTION,
        vectors_config=models.VectorParams(size=VECTOR_DIMENSION, distance=models.Distance.COSINE),
    )
    memory_qdrant.upsert(
        CLAIMS_COLLECTION,
        points=[models.PointStruct(id=1, vector=[0.1] * VECTOR_DIMENSION)],
    )
    assert not memory_qdrant.collection_exists(CROPS_COLLECTION)

    async def scenario() -> None:
        async with open_ask_services(_research_off(world)):
            assert memory_qdrant.collection_exists(CROPS_COLLECTION)
            assert memory_qdrant.count(CROPS_COLLECTION).count == 0
            assert memory_qdrant.count(CLAIMS_COLLECTION).count == 1

    asyncio.run(scenario())


def test_the_engine_lock_is_held_while_the_services_are_open_and_released_after(
    world: Any, memory_qdrant: QdrantClient
) -> None:
    directory = prepare_data_directory(world.tmp / "data")

    async def scenario() -> None:
        async with open_ask_services(_research_off(world)):
            with pytest.raises(EngineBusy):
                acquire_engine_lock(directory, wait_seconds=0)
        acquire_engine_lock(directory, wait_seconds=0).release()

    asyncio.run(scenario())


def test_the_embedding_boundary_is_the_runs_daemon(world: Any, memory_qdrant: QdrantClient) -> None:
    # A production client built without opening a connection: only its type is read here.
    client = object.__new__(DaemonClient)
    scripted = _EmbeddingDaemon(world.daemon, interpret=None, embedder=QueryRecorder())

    async def scenario() -> None:
        async with open_ask_services(_research_off(world)) as services:
            assert services.paper is not None
            assert services.paper.embedder_for(client) is client  # type: ignore[arg-type]
            # Anything that is not the production client is refused rather than assumed to embed.
            with pytest.raises(TypeError):
                services.paper.embedder_for(scripted)  # type: ignore[arg-type]

    asyncio.run(scenario())


# ------------------------------------------------------ unreachable stores are typed errors


def test_an_unreachable_vector_store_is_the_typed_store_error_before_any_call(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(chain, "QDRANT_PORT", _free_port())  # nothing listens there
    spy = _StartSpy(object())
    monkeypatch.setattr(compose.DaemonClient, "start", spy)
    directory = prepare_data_directory(world.tmp / "data")

    with pytest.raises(StoreUnavailable) as raised:
        ask_cli.run(["what is the band gap of BaTiO3?"], _research_off(world))

    assert raised.value.store == "qdrant"
    assert exit_code_for(raised.value) == 3
    # No paid call was possible: no daemon, no run row, no report; and the lock was released.
    assert spy.calls == 0
    assert world.database.query("SELECT name FROM sqlite_master WHERE name = 'runs'") == []
    assert not (world.tmp / "data" / "reports").exists()
    acquire_engine_lock(directory, wait_seconds=0).release()


def test_an_unreachable_vector_store_ends_the_command_with_exit_three_and_no_traceback(
    world: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(chain, "QDRANT_PORT", _free_port())
    _research_off(world)  # writes the site file the command reads

    code = cli.run(
        ["--site", str(world.tmp / "site" / "site.toml"), "ask", "what is the band gap?"],
        _sources(world),
    )

    out = capsys.readouterr()
    assert code == 3
    records = [json.loads(line) for line in out.out.splitlines() if line]
    (failure,) = [r["fields"] for r in records if r["command"] == "ask"]
    assert failure["status"] == "failed" and failure["reason_code"] == "store_unavailable"
    assert failure["exit_code"] == 3
    assert "Traceback" not in out.out + out.err


def test_an_unusable_graph_store_is_the_typed_store_error(
    world: Any, memory_qdrant: QdrantClient
) -> None:
    # A file where the store's directory belongs: the store cannot be opened.
    (world.tmp / "data" / "graph").write_text("not a store", encoding="utf-8")

    with pytest.raises(StoreUnavailable) as raised:
        ask_cli.run(["what is the band gap of BaTiO3?"], _research_off(world))

    assert raised.value.store == "graph"
    assert exit_code_for(raised.value) == 3


def test_a_vector_collection_of_another_shape_is_refused_before_any_call(
    world: Any, memory_qdrant: QdrantClient
) -> None:
    memory_qdrant.create_collection(
        CLAIMS_COLLECTION, vectors_config=models.VectorParams(size=4, distance=models.Distance.DOT)
    )

    with pytest.raises(CollectionConfigMismatch) as raised:
        ask_cli.run(["what is the band gap of BaTiO3?"], _research_off(world))

    assert raised.value.reason_code == "collection_config_mismatch"
    assert exit_code_for(raised.value) == 6


# ---------------------------------------------------- a run over the real stores, end to end


def _publish(stores: PaperStores, database: Database, papers: Sequence[PaperSpec]) -> None:
    """The papers into the services' own graph and vector stores, each with a committed row."""
    ensure_retraction_schema(database)
    pending: list[PendingPoint] = []
    for spec in papers:
        row = staged_publication(spec)
        quads = [
            *expand_graph(
                row,
                values=[extracted(spec, item) for item in spec.values],
                crops=[],
                entities=[identity(n, key) for n, key in spec.entities.items()],
                markdown_sha256=MARKDOWN,
                ontology_version="1.2",
            ).quads,
            *expand_claims(
                row,
                claims=[stated(spec, item) for item in spec.claims],
                markdown_sha256=MARKDOWN,
                ontology_version="1.2",
            ).quads,
        ]
        stores.graph.publish_quads(publication_graph_iri(pub_id(spec.n)), quads)
        pending.extend(
            PendingPoint(point_for(spec, item), unit_vector(item.angle)) for item in spec.claims
        )
        write_publication(database, committed_publication(spec))
    stores.vectors.upsert(pending)


def _sources(world: Any) -> ConfigSources:
    return ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{world.listeners.port}"},
    )


def test_a_run_over_the_real_stores_cites_a_published_claim_and_writes_three_files(
    world: Any,
    memory_qdrant: QdrantClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    embedder = QueryRecorder()
    daemon = _EmbeddingDaemon(
        world.daemon,
        interpret=paper_spec(),
        answers=(claim_answer(claim_id(1)),),
        embedder=embedder,
    )
    fetcher = StubFetcher(())
    real_open = ask_cli.open_ask_services

    @asynccontextmanager
    async def with_doubles(config: LoadedConfig) -> AsyncIterator[AskServices]:
        async with real_open(config) as services:
            assert services.paper is not None
            _publish(services.paper, services.database, ALL_PAPERS[:2])

            async def open_daemon() -> Any:
                return daemon

            # The scripted daemon stands in for the production client, so it is also the
            # embedding boundary (the production binding is pinned by its own test above).
            paper = dataclasses.replace(services.paper, embedder_for=lambda scripted: scripted)

            yield dataclasses.replace(
                services,
                paper=paper,
                fetcher=fetcher,
                open_daemon=open_daemon,
                observe_listeners=world.observe,
                policy_data=load_policy_data(POLICY_FIXTURE),
            )

    monkeypatch.setattr(ask_cli, "open_ask_services", with_doubles)
    config = _research_off(world)
    argv = ["what is the band gap of Ga4Nb2Se7?"]

    code = ask_cli.run(argv, config)

    records = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]
    (summary,) = [r["fields"] for r in records if r["fields"].get("record") == "summary"]
    assert code == 0 and summary["answer_status"] == "validated"
    result = json.loads(Path(summary["result_path"]).read_text(encoding="utf-8"))
    cited = [i for s in result["answer"]["sentences"] for i in s["evidence_ids"]]
    assert claim_id(1) in cited
    # The paper stores were read: the embedding boundary was used, and no store was reported
    # unavailable.
    assert embedder.texts
    sources_down = [g for g in result["coverage"]["gaps"] if g["kind"] == "source_unavailable"]
    assert not [g for g in sources_down if g["source"] in {"graph", "claims"}]
    assert result["versions"]["templates"]
    folder = Path(summary["result_path"]).parent
    assert {p.name for p in folder.iterdir()} == {"result.json", "report.txt", "report.audit.txt"}
    assert claim_id(1) in (folder / "report.audit.txt").read_text(encoding="utf-8")

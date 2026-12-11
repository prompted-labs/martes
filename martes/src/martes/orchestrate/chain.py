"""The one product chain entry: an admitted inbox row through the paid pipeline.

``martes ingest`` acquires or admits a paper and, before this module, stopped there: the pipeline
had no product caller, so only the evidence harness ever ran it. This module is the composition
that turns an admitted ``inbox_job`` into one ``run_pipeline(path=None)`` call, with the metered
daemon, the graph and vector stores, the policy gate and the vision transcriber built once from
the loaded configuration.

**Spend is the default** (recorded user decision, 2026-12-11: "Spend by default"). The chain runs
the paid stages with no flag and no prompt, and it prints the enforced per-run cap and the meter's
recorded spend **before** the first paid call. The cap stays at the meter: this module neither
removes nor bypasses it, and an absent cap is a finite package default, never unlimited.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING

from qdrant_client import QdrantClient

from martes.contracts import RequestDerived
from martes.contracts.inbox_job import InboxJob
from martes.evidence.cas import ContentStore
from martes.graph.iri import publication_id_for_document, publication_id_for_doi
from martes.graph.store import GraphStore
from martes.llm import DaemonClient, DocumentPass, GatePass
from martes.llm.transcriber import IngestionTranscriber
from martes.obs import run_scope
from martes.orchestrate.ingest import (
    PipelineOutcome,
    PipelineServices,
    _admission_spool_roots,
    delete_publication_points,
    open_ingest_services,
    run_pipeline,
)
from martes.orchestrate.run_support import finish_failed
from martes.orchestrate.settings import TriageSettings
from martes.orchestrate.spend import SpendMeter
from martes.policy.data import load_policy_data
from martes.policy.gate import PolicyGate
from martes.state import (
    RunStart,
    ensure_runs,
    read_inbox_job,
    read_run,
    start_run,
)
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.store import VectorStore

if TYPE_CHECKING:
    from martes.audit import AuditKey, AuditWriter
    from martes.config import LoadedConfig
    from martes.state import DataDirectory

__all__ = ["open_paper_stores", "run_ingest_chain"]

#: The vector store's daemon. The product has no configuration key for it yet; the evidence
#: harnesses use the same host and port, and a configurable seam is a later decision.
QDRANT_HOST = "127.0.0.1"
QDRANT_PORT = 6333

#: The DOI row's gate request; the historical runners use the same instruction.
OPERATOR_INSTRUCTION = "Ingest the acquired open-access paper into the paper graph."


def open_paper_stores(directory: DataDirectory) -> tuple[GraphStore, QdrantClient, VectorStore]:
    """The embedded graph store of ``directory`` and the vector store over the local Qdrant.

    The one place the product builds either store, for the ingest chain and for ``ask``. Nothing
    is contacted here: the Qdrant client connects on first use (``VectorStore.preflight`` is the
    first call). The Qdrant client is returned beside its store because the ingest chain's point
    deleter uses it directly.
    """
    graph = GraphStore(directory)
    qdrant = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT)
    return graph, qdrant, VectorStore(qdrant, OxigraphNodeIndex(graph))


@dataclass(frozen=True)
class _Chain:
    services: PipelineServices
    meter: SpendMeter
    client: DaemonClient
    audit: AuditWriter
    key: AuditKey


@asynccontextmanager
async def _open_chain(config: LoadedConfig) -> AsyncIterator[_Chain]:
    """Open the ingest services, the metered daemon, the graph/vector stores and the deleter."""
    from martes.cli.compose import effective_egress_policy
    from martes.state import prepare_data_directory

    async with open_ingest_services(config) as ingest:
        settings = TriageSettings.from_config(config, None)
        meter = SpendMeter(settings.spend_cap, settings.prices)
        policy = effective_egress_policy(config)
        daemon = await DaemonClient.start(
            config,
            policy=policy,
            audit=ingest.audit,
            database=ingest.database,
            meter=meter,
        )
        try:
            directory = prepare_data_directory(config.data_dir)
            graph, qdrant, vectors = open_paper_stores(directory)
            services = PipelineServices(
                database=ingest.database,
                store=ContentStore(directory),
                graph_store=graph,
                vectors=vectors,
                embedder=daemon,
                chat=daemon,
                meter=meter,
                delete_points=lambda publication_id: delete_publication_points(
                    qdrant, publication_id
                ),
                audit=ingest.audit,
            )
            yield _Chain(
                services=services,
                meter=meter,
                client=daemon,
                audit=ingest.audit,
                key=ingest.key,
            )
        finally:
            await daemon.aclose()


def _utc_millis() -> str:
    """The ``RunStart.started_at`` shape: UTC with milliseconds, exactly as the contract pins."""
    now = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now % 1 * 1000):03d}Z"


def _publication_id(job: InboxJob) -> str:
    """The publication id the product derives for this row kind (never hand-rolled)."""
    if job.document_origin is None:
        assert job.doi is not None  # noqa: S101 - the contract's XOR guarantees a DOI row's DOI
        return publication_id_for_doi(job.doi)
    return publication_id_for_document(job.document_origin.document_id)


async def _mint_pass(gate: PolicyGate, job: InboxJob) -> GatePass | DocumentPass:
    """The pass the row's kind admits: the gate's for a DOI row, the issuer's for a document."""
    if job.document_origin is None:
        return await gate.gate(RequestDerived(OPERATOR_INSTRUCTION))
    return gate.document_issuer.admitting(job)


def _announce_spend(meter: SpendMeter, cap: float) -> None:
    """Print the enforced cap and the recorded spend before the first paid call (spend default)."""
    print(
        f"martes ingest: spend cap ${cap:.2f} per run; recorded spend so far ${meter.used:.6f}",
        flush=True,
    )


async def run_ingest_chain(
    config: LoadedConfig,
    *,
    inbox_job_id: str,
    run_id: str | None = None,
) -> PipelineOutcome:
    """Run one admitted inbox row through the paid pipeline (the one product chain entry).

    ``inbox_job_id`` names a row that ``acquire`` or the ``--pdf`` admission lane already wrote.
    The run row is started here and closed by ``run_pipeline``; a failure before the pipeline
    (a pass refusal) reaches the guarded close, so the row never stays ``running``.
    """
    chosen = run_id if run_id is not None else secrets.token_hex(8)
    settings = TriageSettings.from_config(config, None)
    async with _open_chain(config) as chain:
        database = chain.services.database
        ensure_runs(database)
        job = read_inbox_job(database, inbox_job_id)
        if job is None:
            raise ValueError("inbox_job_absent")
        admit_root, out_root = _admission_spool_roots(config)
        publication_id = _publication_id(job)
        raw = inbox_job_id.encode("utf-8")
        with run_scope(chosen):
            start_run(
                database,
                RunStart(
                    run_id=chosen,
                    mode="ingest",
                    started_at=_utc_millis(),
                    request_byte_length=len(raw),
                    request_keyed_hash=chain.key.keyed_hash(raw),
                    key_id=chain.key.key_id,
                ),
            )
            # The gate's issuers bind to the run in progress at construction, so the gate and
            # the transcriber that mints through its render issuer are built inside the scope.
            gate = PolicyGate(
                client=chain.client,
                audit=chain.audit,
                key=chain.key,
                run_id=chosen,
                data=load_policy_data(),
            )
            transcriber = IngestionTranscriber(
                minter=gate.render_issuer, client=chain.client, publication_id=publication_id
            )
            try:
                _announce_spend(chain.meter, settings.spend_cap)
                gate_pass = await _mint_pass(gate, job)
                return await run_pipeline(
                    services=chain.services,
                    inbox_job=job,
                    run_id=chosen,
                    gate_pass=gate_pass,
                    publication_id=publication_id,
                    figures=(),
                    renders=(),
                    transcriber=transcriber,
                    admit_root=admit_root,
                    out_root=out_root,
                    profile=config.profile,
                )
            except BaseException as exc:
                row = read_run(database, chosen)
                if row is not None and row.status == "running":
                    finish_failed(database, chosen, exc)
                raise

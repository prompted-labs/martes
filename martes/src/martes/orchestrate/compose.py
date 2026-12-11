"""The production wiring of a triage run (design C-19; the ``martes triage`` command).

``open_triage_services`` builds the collaborators ``run_triage`` takes, from the loaded
configuration: the data directory and its engine lock, the store, the audit key and writer, the
egress policy and a fetcher over the Materials Project and every OPTIMADE provider the egress
policy lists. The daemon client is opened **lazily** (``TriageServices.open_daemon``), after the
bind check and nothing sooner; the Materials Project and OPTIMADE clients are opened by the first
fetch and closed when it ends, so a run the gate refuses holds no connection and needs no source
credential. ``triage_from_config`` is the one call the CLI makes.

``open_ask_services`` builds the same collaborators for ``martes ask`` (the lock, the store, the
key, the egress policy, the fetcher, the daemon opened lazily after the bind check) and adds the
run's spend meter and the paper stores: the graph store and the vector store, opened by
``chain.open_paper_stores``, the function the ingest chain opens them with. It checks the vector
store before any paid call, so unreachable stores end the run with ``StoreUnavailable``.

The OPTIMADE providers' public structures bases are the table ``OPTIMADE_BASES`` (a test pins it
equal to ``martes doctor``'s, which probes the same three). A provider the policy lists with no
base here is a configuration error (exit 6), never a silent skip: a listed source that is not
read would make the coverage report a lie.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
from pathlib import Path
from types import MappingProxyType
from typing import Final

from martes.audit import AuditWriter, provision_key
from martes.config import ConfigInvalid, LoadedConfig
from martes.contracts.query_spec import QuerySpec
from martes.egress import (
    DependencyAuthFailed,
    EgressPolicy,
    MaterialsProjectClient,
    OptimadeClient,
)
from martes.egress.services import MP_SERVICE_ID
from martes.evidence import EvidenceFetcher, FetchOutcome, OptimadeSource
from martes.fusion.claims_read import QueryEmbedder
from martes.llm import DaemonClient
from martes.orchestrate.ask import AskServices, PaperStores
from martes.orchestrate.chain import open_paper_stores
from martes.orchestrate.m4_ports import AskDaemon
from martes.orchestrate.settings import TriageOptions, TriageSettings
from martes.orchestrate.spend import SpendMeter
from martes.orchestrate.triage import (
    TriageDaemon,
    TriageOutcome,
    TriageServices,
    run_triage,
)
from martes.state import Database, acquire_engine_lock, prepare_data_directory

__all__ = [
    "MP_KEY_VARIABLE",
    "OPTIMADE_BASES",
    "OPTIMADE_PREFIX",
    "ProductionFetcher",
    "open_ask_services",
    "open_triage_services",
    "triage_from_config",
]

MP_KEY_VARIABLE: Final = "MARTES_MP_KEY"
OPTIMADE_PREFIX: Final = "optimade-"
CREDENTIAL_ABSENT: Final = "credential_absent"
# The public structures base of each OPTIMADE provider the package egress policy lists.
OPTIMADE_BASES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "alexandria": "https://alexandria.icams.rub.de/pbe",
        "cod": "https://www.crystallography.net/cod/optimade",
        "oqmd": "https://oqmd.org/optimade",
    }
)


def optimade_providers(policy: EgressPolicy) -> tuple[str, ...]:
    """Every OPTIMADE provider the egress policy lists, by provider id, sorted."""
    return tuple(
        sorted(
            service.removeprefix(OPTIMADE_PREFIX)
            for service in policy.service.services
            if service.startswith(OPTIMADE_PREFIX)
        )
    )


class ProductionFetcher:
    """The evidence fetch over the live sources, with its clients opened and closed per fetch."""

    def __init__(self, config: LoadedConfig, policy: EgressPolicy, audit: AuditWriter) -> None:
        self._config = config
        self._policy = policy
        self._audit = audit

    async def fetch(
        self,
        spec: QuerySpec,
        *,
        run_id: str,
        database: Database,
        preset_required_elements: Sequence[str] = (),
        clock: float | None = None,
    ) -> FetchOutcome:
        key = self._config.credentials.get(MP_KEY_VARIABLE)
        if key is None:
            raise DependencyAuthFailed(MP_SERVICE_ID, CREDENTIAL_ABSENT)
        providers = optimade_providers(self._policy)
        for provider in providers:
            if provider not in OPTIMADE_BASES:
                raise ConfigInvalid(
                    "egress.policy.service", layer="package", reason_code="provider_base_unknown"
                )
        async with AsyncExitStack() as stack:
            mp = MaterialsProjectClient(policy=self._policy, audit=self._audit, api_key=key.strip())
            stack.push_async_callback(mp.aclose)
            sources: list[OptimadeSource] = []
            for provider in providers:
                client = OptimadeClient(
                    provider_id=provider,
                    base_url=OPTIMADE_BASES[provider],
                    policy=self._policy,
                    audit=self._audit,
                )
                stack.push_async_callback(client.aclose)
                sources.append(
                    OptimadeSource(
                        provider_id=provider, client=client, base_url=OPTIMADE_BASES[provider]
                    )
                )
            fetcher = EvidenceFetcher(materials_project=mp, optimade=sources)
            return await fetcher.fetch(
                spec,
                run_id=run_id,
                database=database,
                preset_required_elements=preset_required_elements,
                clock=time.time() if clock is None else clock,
            )


@asynccontextmanager
async def open_triage_services(
    config: LoadedConfig, *, queue_wait_seconds: float | None = None
) -> AsyncIterator[TriageServices]:
    """The production ``TriageServices``; the store, lock and key are released on exit.

    ``queue_wait_seconds`` is how long to wait for the engine lock (``None``: without bound, the
    CLI's rule that a second invocation waits its turn; ``0`` raises ``EngineBusy`` at once).
    """
    # Imported here: ``martes.cli`` imports this package for the ``triage`` command, so a
    # module-level import would make the two packages import each other.
    from martes.cli.compose import effective_egress_policy

    policy = effective_egress_policy(config)
    with ExitStack() as stack:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory, wait_seconds=queue_wait_seconds))
        database = Database.open(directory)
        stack.callback(database.close)
        key = provision_key(Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir)
        audit = AuditWriter(database, key)

        async def open_daemon() -> TriageDaemon:
            return await DaemonClient.start(config, policy=policy, audit=audit, database=database)

        yield TriageServices(
            database=database,
            audit=audit,
            key=key,
            fetcher=ProductionFetcher(config, policy, audit),
            open_daemon=open_daemon,
        )


def _embedder_for(daemon: AskDaemon) -> QueryEmbedder:
    """The embedding boundary of the run's daemon: the production daemon client embeds."""
    if not isinstance(daemon, DaemonClient):
        raise TypeError("the ask daemon is not the production daemon client")
    return daemon


@asynccontextmanager
async def open_ask_services(
    config: LoadedConfig, *, queue_wait_seconds: float | None = None
) -> AsyncIterator[AskServices]:
    """The production ``AskServices``; the stores, lock and key are released on exit.

    The data directory's engine lock (``queue_wait_seconds`` as for ``open_triage_services``),
    the database, the audit key and writer, the egress policy, the fetcher and the spend meter
    (the package meter over the site price table, as every other run is capped) are built as for
    a triage run. The paper stores are the graph store and the vector store, opened by the one
    function the ingest chain opens them with. The vector store's preflight runs here, before
    any paid call: with the stores unreachable the run ends with ``StoreUnavailable`` (exit 3)
    and nothing was spent. The preflight creates the claims collection and the crops collection,
    empty, when either is absent from the vector store (a data directory nothing was ever
    ingested into), as an ingest run does, and refuses one that is not 768-dimensional cosine
    (exit 6). It writes no point and changes no collection that exists.

    The daemon client is opened lazily (``AskServices.open_daemon``), after the bind check and
    nothing sooner, and it is the embedding boundary the paper reads use.
    """
    from martes.cli.compose import effective_egress_policy

    policy = effective_egress_policy(config)
    settings = TriageSettings.from_config(config, None)
    with ExitStack() as stack:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory, wait_seconds=queue_wait_seconds))
        database = Database.open(directory)
        stack.callback(database.close)
        key = provision_key(Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir)
        audit = AuditWriter(database, key)
        graph, qdrant, vectors = open_paper_stores(directory)
        stack.callback(qdrant.close)
        vectors.preflight()

        async def open_daemon() -> AskDaemon:
            return await DaemonClient.start(config, policy=policy, audit=audit, database=database)

        yield AskServices(
            database=database,
            audit=audit,
            key=key,
            meter=SpendMeter(settings.spend_cap, settings.prices),
            fetcher=ProductionFetcher(config, policy, audit),
            open_daemon=open_daemon,
            paper=PaperStores(graph=graph, vectors=vectors, embedder_for=_embedder_for),
        )


async def triage_from_config(
    request: str,
    config: LoadedConfig,
    options: TriageOptions | None = None,
    *,
    queue_wait_seconds: float | None = None,
) -> TriageOutcome:
    """Open the production services and run one triage (the call ``martes triage`` makes)."""
    async with open_triage_services(config, queue_wait_seconds=queue_wait_seconds) as services:
        return await run_triage(request, config=config, services=services, options=options)

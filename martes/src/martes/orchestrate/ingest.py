"""The C-09 ``ingest --doi`` lane (design C-09, C-25; D1, D2).

``run_ingest`` is one ``martes ingest --doi`` run: one run row at mode ``ingest``, the DOI
verified → resolved → fetched → written to CAS → given one inbox job by the acquisition
engine, and the run's ``martes.result/2`` document assembled here (mode ``ingest``, one
acquisition row, the DOI's one coverage disposition). There is no remote-role call, so no
``GatePass`` is constructed and no ``DoiInput`` contract exists (OQ-4, deferred to M3).

* **The terminal states (D1, D2).** The engine returns the row: ``inbox_job_created``,
  ``nomination_rejected`` (the DOI is in neither verifier) or ``abstract_only`` (no OA copy).
  The two refusals the engine raises are this lane's to map: ``AcquireRefused`` — either every
  resolver-returned location refused (``AcquirePolicyRefused``) or no returned location a PDF
  (``AcquireContentRefused``) — is ``gap(acquire_refused_by_policy)``, **exit 6**, with
  no ``abstract_only`` record, no inbox row and no CAS object; ``AcquireResolutionError`` is a
  resolution fault, **exit 3**. ``abstract_only`` and the policy gap are different states and
  are never conflated.
* **The policy-refused result.** The refusal carries the DOI and closed reason codes only — it
  cannot name verifiers — so the run's acquisition-row list is empty and the DOI's one
  disposition is the gap. The result file is written (the rows the run can write), and the
  command exits 6.
* **Wait semantics (A3).** A run that can only reach the inbox waits: no clock, no partial
  answer. The spend cap is the only default stop, and it is checked before the acquisition
  call; no unit of this lane is billed.
* **The DOI shape is checked at the boundary.** ``martes.cli.ingest`` refuses every argv byte
  string that is not a DOI-shaped token (``^10\\.\\d{4,9}/\\S+$`` after normalisation) with
  exit 6 before any request; this module re-checks the value it is handed, so no caller can
  route a non-DOI string into an egress path.

**The stage machine and the parse stage (design §B.6.2, §B.2).** The module also
carries the twelve-stage machine — stages in the ``martes.stage/2`` fixed order, the publication
id bound as the ``job_id``, a terminal state out, a stop at the first ``failed`` row — and the
engine side of the parser spool: ``request.json`` in, ``status.json`` polled at the pinned
interval and deadline, the sidecar/markdown/crops ingested into CAS, and both job directories
deleted on every terminal path. The wire pass (S28) registers the remaining stages, records the
rows and commits the publication row; this step builds the machine and the parse loop.
"""

from __future__ import annotations

import asyncio
import calendar
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import ExitStack, asynccontextmanager
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Final, Literal, Protocol

import pydantic
from qdrant_client import QdrantClient, models

from martes.acquire import (
    AcquireRefused,
    AcquireResolutionError,
    AcquisitionEngine,
    DoiVerification,
    format_utc,
    sanitised_location,
)
from martes.agents.ingestion import IngestionChat
from martes.audit import AuditKey, AuditWriter
from martes.claims.stage import ClaimOutcome, ClaimsStage
from martes.config import ConfigError, ConfigInvalid, LoadedConfig
from martes.contracts import ContractInvalid
from martes.contracts._canonical import canonical_digest
from martes.contracts.claim_set import Claim
from martes.contracts.crop import Crop
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.inbox_job import CONTRACT_ID as INBOX_CONTRACT_ID
from martes.contracts.inbox_job import (
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    InboxJob,
    InboxOaLocation,
    document_id_for_sha256,
)
from martes.contracts.ingest_result import (
    IngestResult,
    IngestSignals,
    IngestVocabulary,
    StageSpend,
)
from martes.contracts.paper_vocabulary import PaperVocabulary
from martes.contracts.parse import Parse
from martes.contracts.parse_job import ParseJob
from martes.contracts.provider import OA_OPEN_STATUSES, License
from martes.contracts.publish import Publication
from martes.contracts.result import SourceRef, Versions
from martes.contracts.result_v2 import (
    AcquisitionRow,
    Coverage,
    DocumentDisposition,
    MasterResultV2,
    Resolver,
)
from martes.contracts.stage import STAGE_ORDER, StageName, StageState
from martes.contracts.stage import Stage as StageRow
from martes.contracts.vector_point import VectorPoint, contract_embedding_digest
from martes.contracts.visuals import parse_visuals
from martes.egress import (
    DependencyAuthFailed,
    DependencyError,
    DependencyUnavailable,
    EgressPolicy,
    load_package_rate_budgets,
    pass_scope,
)
from martes.egress.robots import RobotsDecision
from martes.egress.services import (
    ArxivClient,
    CrossrefClient,
    OpenAlexClient,
    UnpaywallClient,
    arxiv_machine_budget,
)
from martes.evidence.cas import ContentStore
from martes.evidence.errors import CasCorrupt
from martes.evidence.signature import PDF_SIGNATURE, is_pdf_bytes
from martes.extraction.predicates import asserted_items
from martes.extraction.profile import M3Profile
from martes.extraction.stage import ExtractionOutcome, ExtractionStage
from martes.graph.expand import expand_claims, expand_graph
from martes.graph.iri import (
    claim_iri,
    publication_id_for_document,
    publication_id_for_doi,
)
from martes.graph.ontology import ONTOLOGY_VERSION
from martes.graph.publish import PublishStage, SweepResult, abandon_publication, sweep
from martes.graph.stage import (
    ClaimsGraphOutcome,
    ClaimsGraphStage,
    GraphOutcome,
    GraphStage,
)
from martes.graph.store import GraphStore
from martes.llm import (
    DocumentPass,
    DocumentPassRefused,
    EmbeddingResult,
    GatePass,
    ValidationFailed,
)
from martes.llm.gate import admitted_pass_for_row
from martes.markdown.crops import RenderedFigure
from martes.markdown.stage import MarkdownPipeline, MarkdownStage, TranscribeStage
from martes.markdown.transcription import PageRender, Transcriber, pages_needing_transcription
from martes.markdown.visuals import load_visuals
from martes.obs import get_logger, run_scope
from martes.obs.context import job_scope, stage_context
from martes.obs.records import format_ts
from martes.ontology.stage import OntologyOutcome, OntologyStage
from martes.orchestrate.failure import exit_for_reason, status_for_exit
from martes.orchestrate.run_support import POLICY_REFUSED_GAP, finish_failed, package_version
from martes.orchestrate.settings import TriageSettings
from martes.orchestrate.spend import SpendEntry, SpendMeter
from martes.orchestrate.stage import Stage
from martes.parse import protocol as spool
from martes.parse.launch import parser_launch
from martes.parse.worker import (
    _ABSTRACT_HEADING,
    _SECTION_HEADING,
    DEFAULT_CAPS,
    SPLITTER_VERSION,
)
from martes.registry import package_registry, registry_tree_sha256
from martes.render.assemble import (
    build_coverage,
    build_master_result_v2,
    build_spend_used,
    master_result_hash,
    master_result_json,
)
from martes.state import (
    Database,
    RunStart,
    StageSpendRow,
    StoreUnavailable,
    clear_stages_for_publication,
    ensure_crop_schema,
    ensure_entity_merge_schema,
    ensure_evidence_schema,
    ensure_inbox_schema,
    ensure_publication_schema,
    ensure_review_schema,
    ensure_runs,
    ensure_stage_schema,
    ensure_stage_spend_schema,
    ensure_term_occurrence_schema,
    finish_run,
    insert_inbox_job,
    make_review_row,
    read_crops_for_publication,
    read_inbox_job,
    read_publication,
    read_vocabulary_stats,
    start_run,
    write_entity_identity,
    write_publication,
    write_review,
    write_stage,
    write_stage_spend,
)
from martes.state.runs import RunStatus
from martes.vector.errors import (
    CollectionConfigMismatch,
    PointCountMismatch,
    PointGraphMismatch,
    VectorStoreNotReady,
)
from martes.vector.identity import EMBEDDING_DIMENSION
from martes.vector.store import COLLECTIONS, PendingPoint, VectorStore

__all__ = [
    "ADMISSION_REASON_CODES",
    "DOI_PATTERN",
    "OA_OPEN_STATUSES",
    "PDF_SIGNATURE",
    "ROBOTS_MAX_WAIT_SECONDS",
    "Acquisition",
    "AdmissionOutcome",
    "AdmissionRefused",
    "AdmissionStage",
    "DoiAdmission",
    "DocumentServices",
    "Embedder",
    "IngestOutcome",
    "IngestServices",
    "ParseArtifact",
    "ParseStage",
    "PipelineOutcome",
    "PipelineServices",
    "StageMachine",
    "StageRun",
    "admit_document",
    "admit_document_from_config",
    "admit_from_config",
    "admit_local_pdf",
    "build_acquisition",
    "contact_address",
    "delete_publication_points",
    "doi_admission",
    "ingest_from_config",
    "normalise_doi",
    "open_document_services",
    "open_ingest_services",
    "run_ingest",
    "run_pipeline",
    "sweep_publications",
]

DOI_PATTERN: Final = re.compile(r"^10\.\d{4,9}/\S+$")
# The robots decision's budget-wait ceiling for one ingest or research run; the machine
# budget's state file lives under the run's 0700 data directory.
ROBOTS_MAX_WAIT_SECONDS: Final = 30.0
_ARGUMENTS_KEY: Final = "cli.arguments"
_log = get_logger("martes.orchestrate")


def normalise_doi(value: object) -> str | None:
    """The value as a DOI, or ``None``: the boundary DOI shape, after trimming and case folding.

    A DOI is case-insensitive (the DOI handbook), so the normalised form is lower-cased; the
    shape is the contract's own ``^10\\.\\d{4,9}/\\S+$``. Nothing else is stripped: a value
    that needs a prefix removed to match is not DOI-shaped as given, and is refused.
    """
    if type(value) is not str:
        return None
    candidate = value.strip().lower()
    return candidate if DOI_PATTERN.fullmatch(candidate) else None


class Acquisition(Protocol):
    """What a research or ingest run needs of C-09 (``AcquisitionEngine`` satisfies it)."""

    @property
    def openalex_usd(self) -> float:
        """The OpenAlex USD the engine's client accumulated, for ``spend_used.openalex_usd``."""
        ...

    async def acquire(
        self, doi: str, *, run_id: str, clock: float | None = None
    ) -> AcquisitionRow: ...

    async def verify_and_resolve(self, doi: str) -> DoiVerification:
        """Verify and resolve ``doi`` without fetching any content."""
        ...


def _credential(config: LoadedConfig, name: str) -> str:
    value = config.credentials.get(name)
    if value is None:
        raise DependencyAuthFailed(_service_of(name), "credential_absent")
    return value.strip()


def _service_of(variable: str) -> str:
    return {"MARTES_SEARCH_KEY": "search", "MARTES_OPENALEX_KEY": "openalex"}.get(
        variable, "acquire"
    )


def contact_address(config: LoadedConfig) -> str:
    value = config.credentials.get("MARTES_CONTACT_ADDRESS")
    if value is None:
        raise ConfigInvalid(
            "MARTES_CONTACT_ADDRESS", layer="environment", reason_code="credential_absent"
        )
    return value.strip()


def build_acquisition(
    *,
    config: LoadedConfig,
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    directory: Any,
) -> tuple[RobotsDecision, Acquisition, list[Any]]:
    """The C-09 collaborators one run uses: the robots decision, the engine and its clients.

    One ``MachineRateBudget`` serves both the robots decision and the arXiv client, so the
    machine-scoped pacing is one budget over one state file under the run's 0700 data
    directory — never two in-process budgets over the same file. The caller closes the returned
    clients at run end.
    """
    from martes.evidence.cas import ContentStore

    contact = contact_address(config)
    openalex_key = _credential(config, "MARTES_OPENALEX_KEY")
    state_path = str(directory.root / "rate_budgets_state.json")
    machine_budget = arxiv_machine_budget(load_package_rate_budgets(), state_path=state_path)
    robots = RobotsDecision(machine_budget=machine_budget, max_wait_seconds=ROBOTS_MAX_WAIT_SECONDS)
    crossref = CrossrefClient(policy=policy, audit=audit, contact=contact)
    openalex = OpenAlexClient(policy=policy, audit=audit, api_key=openalex_key)
    unpaywall = UnpaywallClient(policy=policy, audit=audit, email=contact)
    arxiv = ArxivClient(policy=policy, audit=audit, budget=machine_budget)
    engine = AcquisitionEngine(
        policy=policy,
        audit=audit,
        robots=robots,
        crossref=crossref,
        openalex=openalex,
        unpaywall=unpaywall,
        arxiv=arxiv,
        cas=ContentStore(directory),
        database=database,
    )
    return robots, engine, [crossref, openalex, unpaywall, arxiv]


@dataclass(frozen=True)
class IngestServices:
    """The collaborators of one ingest run: the store, its audit writer and the acquisition
    engine (``AcquisitionEngine`` satisfies the ``Acquisition`` protocol)."""

    database: Database
    audit: AuditWriter
    key: AuditKey
    acquire: Acquisition


@dataclass(frozen=True)
class IngestOutcome:
    """A finished ingest run: the ``martes.result/2`` document and its file text.

    ``exit_code`` is 0 for a run whose requested DOI reached a terminal state, and 6 for a
    policy refusal (the gap recorded, the result written). A dependency or resolution fault
    leaves as an exception after the run row is finished, exit 3.
    """

    run_id: str
    exit_code: int
    status: RunStatus
    result: MasterResultV2
    master_hash: str
    result_json: str
    doi: str
    state: str


def _versions() -> Versions:
    """The versions of an ingest run: the package and the registry; no prompt or model."""
    registry = package_registry()
    return Versions(
        package=package_version(),
        registry=registry_tree_sha256(),
        registry_version=registry.registry_version,
        ontology="absent",
        prompts=[],
        daemon_version=None,
        models=[],
    )


def _sources() -> list[SourceRef]:
    """The services an ingest run reads: the two verifiers every acquisition asks."""
    return [SourceRef(provider="crossref"), SourceRef(provider="openalex")]


def _refused_result(run_id: str, doi: str) -> MasterResultV2:
    """The policy-refused document: one gap disposition, no acquisition row, no invented facts."""
    coverage = build_coverage(
        dispositions=[(doi, POLICY_REFUSED_GAP)],
        status="complete",
        spend_used=build_spend_used(cloud_helpers_usd=0.0, search_requests_usd=0.0),
    )
    return build_master_result_v2(
        run_id=run_id,
        mode="ingest",
        sources=_sources(),
        versions=_versions(),
        coverage=coverage,
        candidates=None,
        acquisition_rows=[],
    )


async def run_ingest(
    doi: str,
    *,
    config: LoadedConfig,
    services: IngestServices,
    run_id: str | None = None,
) -> IngestOutcome:
    """Acquire one DOI for ``martes ingest --doi`` and return the run's outcome.

    A non-DOI value is refused with ``ConfigInvalid`` (exit 6) before the run row exists and
    before any request — the boundary check repeated where the value enters the engine.
    """
    normalised = normalise_doi(doi)
    if normalised is None:
        raise ConfigInvalid(_ARGUMENTS_KEY, layer="per_query", reason_code="argument_not_doi")
    settings = TriageSettings.from_config(config, None)
    meter = SpendMeter(settings.spend_cap, settings.prices)
    chosen_id = run_id if run_id is not None else secrets.token_hex(8)
    database = services.database
    ensure_runs(database)
    ensure_evidence_schema(database)
    ensure_inbox_schema(database)
    with run_scope(chosen_id):
        raw = normalised.encode("utf-8", "surrogatepass")
        start_run(
            database,
            RunStart(
                run_id=chosen_id,
                mode="ingest",
                started_at=format_ts(time.time()),
                request_byte_length=len(raw),
                request_keyed_hash=services.key.keyed_hash(raw),
                key_id=services.key.key_id,
            ),
        )
        try:
            meter.check()
            try:
                row = await services.acquire.acquire(normalised, run_id=chosen_id)
            except AcquireResolutionError as error:
                # The seam's mapping: a resolution fault is a
                # dependency fault, exit 3. The translation keeps the CLI's exit-code table and
                # the orchestrate failure table in agreement (both name the design's errors).
                raise DependencyUnavailable("acquire", error.reason_code) from None
            except AcquireRefused:
                document = _refused_result(chosen_id, normalised)
                # Exit 6 is the failure bucket in the run row's own status map (``refused`` is
                # exit 2's status only), so the row is finished ``failed`` with the product's
                # code; the product outcome is the gap disposition in the written result. Both
                # refusals (policy and content) take this path: the class carries no exit code,
                # because the research lane must record the same gap and exit 0.
                finish_run(database, chosen_id, status="failed", exit_code=6)
                return IngestOutcome(
                    run_id=chosen_id,
                    exit_code=6,
                    status="failed",
                    result=document,
                    master_hash=master_result_hash(document),
                    result_json=master_result_json(document),
                    doi=normalised,
                    state=POLICY_REFUSED_GAP,
                )
            coverage = build_coverage(
                dispositions=[(normalised, row.state)],
                status="complete",
                spend_used=build_spend_used(cloud_helpers_usd=0.0, search_requests_usd=0.0),
            )
            document = build_master_result_v2(
                run_id=chosen_id,
                mode="ingest",
                sources=_sources(),
                versions=_versions(),
                coverage=coverage,
                candidates=None,
                acquisition_rows=[row],
            )
        except BaseException as exc:
            finish_failed(database, chosen_id, exc)
            raise
        finish_run(database, chosen_id, status="complete", exit_code=0)
        return IngestOutcome(
            run_id=chosen_id,
            exit_code=0,
            status="complete",
            result=document,
            master_hash=master_result_hash(document),
            result_json=master_result_json(document),
            doi=normalised,
            state=row.state,
        )


@asynccontextmanager
async def open_ingest_services(config: LoadedConfig) -> AsyncIterator[IngestServices]:
    """The production ``IngestServices``; the store, lock and key are released on exit.

    The egress policy and the acquisition engine are built from the loaded configuration (the
    composition C-25 keeps unchanged). No remote-role client is opened: an ingest run makes no
    model call.
    """
    # Deferred: ``martes.cli`` imports this package, so a module-level import closes the cycle.
    from martes.audit import provision_key
    from martes.cli.compose import effective_egress_policy
    from martes.state import acquire_engine_lock, prepare_data_directory

    policy = effective_egress_policy(config)
    with ExitStack() as stack:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory, wait_seconds=None))
        database = Database.open(directory)
        stack.callback(database.close)
        key = provision_key(Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir)
        audit = AuditWriter(database, key)
        _robots, engine, clients = build_acquisition(
            config=config,
            policy=policy,
            audit=audit,
            database=database,
            directory=directory,
        )
        try:
            yield IngestServices(database=database, audit=audit, key=key, acquire=engine)
        finally:
            for client in clients:
                await client.aclose()


async def ingest_from_config(
    doi: str, config: LoadedConfig, *, run_id: str | None = None
) -> IngestOutcome:
    """Open the production services and run one ingest (the call ``martes ingest`` makes)."""
    async with open_ingest_services(config) as services:
        return await run_ingest(doi, config=config, services=services, run_id=run_id)


# ---- the stage machine and the parse stage (design §B.6.2, §B.2) --------------------

_PARSE_STAGE: Final[StageName] = "parse"
_PARSE_JOB_PREFIX: Final = "job_"
_PARSE_PDF_NAME: Final = "paper.pdf"
# The design's CAS kind for the ``martes.parse/1`` sidecar (§B.10.1, §D.2: ``CAS_KINDS`` gains
# ``parse``, ``jsonld`` and ``shacl``). ``evidence/cas.py`` admits the three kinds; the parse
# stage writes the sidecar under ``parse`` (markdown and
# crops under their existing kinds), while ``jsonld`` and ``shacl`` get their writers in S15/S28.
_PARSE_CAS_KIND: Final = "parse"
_CROP_FILE: Final = re.compile(r"([0-9a-f]{64})\.png")
_STATUS_LIMIT_BYTES: Final = 64 * 1024


def _utc_timestamp() -> str:
    """The ``UtcTimestamp`` shape: seconds precision, which the stage row's type pins."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _new_parse_job_id() -> str:
    """A ``martes.parse_job/1`` id: ``job_`` plus 32 lowercase hex characters.

    The id is fresh per parse: a re-run never reads a previous job's ``status.json`` (the parser
    short-circuits on an existing status), and the startup sweep (S28) reclaims an orphaned
    directory left by a crash.
    """
    return _PARSE_JOB_PREFIX + secrets.token_hex(16)


async def _sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


def _read_spool_file(path: Path, limit: int) -> bytes:
    """Read one untrusted spool file once, without following a link, into a single buffer.

    The same buffer is hashed and written to CAS, so a process that can write the spool volume
    cannot make the CAS object differ from the bytes the engine verified (the design's R1-a
    TOCTOU fixture asserts exactly this). ``protocol`` keeps its own private reader for the
    parser side; this is the engine-side boundary and refuses a non-regular file and an
    over-limit size the same way.
    """
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise OSError("not a readable spool file")
        return os.read(descriptor, info.st_size)
    finally:
        os.close(descriptor)


class _ParseFault(Exception):
    """A terminal parse-stage failure carrying one closed reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


def _read_status_document(paths: spool.JobPaths, publication_id: str) -> ParseJob | None:
    """The status document, or ``None`` while it is absent; a bad one is a terminal fault."""
    try:
        raw = _read_spool_file(paths.status, _STATUS_LIMIT_BYTES)
    except FileNotFoundError:
        return None
    except OSError:
        raise _ParseFault("parser_failed") from None
    try:
        status = ParseJob.from_untrusted_json(raw)
    except ContractInvalid:
        raise _ParseFault("parser_failed") from None
    if (
        status.kind != "status"
        or status.parse_job_id != paths.parse_job_id
        or status.publication_id != publication_id
    ):
        raise _ParseFault("parser_failed")
    return status


async def _poll_status(
    paths: spool.JobPaths,
    publication_id: str,
    *,
    deadline_s: float,
    poll_interval_s: float,
    clock: Callable[[], float],
    sleep: Callable[[float], Awaitable[None]],
) -> ParseJob | None:
    """The parser's status, or ``None`` once the engine's deadline passes."""
    started = clock()
    while True:
        status = _read_status_document(paths, publication_id)
        if status is not None:
            return status
        if clock() - started >= deadline_s:
            return None
        await sleep(poll_interval_s)


@dataclass(frozen=True)
class StageRun:
    """One pass of the stage machine: the rows it produced, in execution order.

    The machine stops at the first ``failed`` row, so no later stage runs; :attr:`failed` is that
    row and :attr:`complete` says no stage failed. The rows are the ``martes.stage/1`` contracts
    the wire pass records.
    """

    rows: tuple[StageRow, ...]

    @property
    def failed(self) -> StageRow | None:
        last = self.rows[-1] if self.rows else None
        return last if last is not None and last.state == "failed" else None

    @property
    def complete(self) -> bool:
        return self.failed is None


@dataclass(frozen=True)
class StageMachine:
    """The twelve-stage machine: stages in the contract's order, terminal states out.

    A mapping registers a stage by its ``martes.stage/2`` name; :meth:`run` executes the
    registered stages in :data:`STAGE_ORDER` (never the mapping's insertion order), binds the
    publication id as the ``job_id`` for every line the stages emit, and stops at the first
    failed row. ``record`` is the wire pass's hook for persisting a row and advancing the
    publication row; the machine itself writes no state and commits nothing. ``context_for`` is
    the same hook's read side: after each row the machine asks it for the publication row the
    next stage should see, so a stage reads the facts its predecessors advanced (the parsed
    hashes, the graph address) rather than the staged row the run began with.
    """

    stages: Mapping[str, Stage]
    record: Callable[[StageRow], object] | None = None
    context_for: Callable[[], Publication] | None = None
    clock: Callable[[], float] = time.monotonic
    on_stage_fault: Callable[[str, BaseException], None] | None = None

    def __post_init__(self) -> None:
        if not self.stages:
            raise ValueError("a stage machine has at least one stage")
        if set(self.stages).difference(STAGE_ORDER):
            raise ValueError("a stage machine registers only martes.stage/1 stages")

    async def run(self, context: Publication) -> StageRun:
        rows: list[StageRow] = []
        with job_scope(context.publication_id):
            for name in STAGE_ORDER:
                stage = self.stages.get(name)
                if stage is None:
                    continue
                started = self.clock()
                with stage_context(name):
                    try:
                        row = await stage.run(context)
                    except (DependencyError, StoreUnavailable) as fault:
                        # A dependency that is down is a terminal stage outcome, not a crash:
                        # the record hook writes the row and the failure path abandons the
                        # publication. Without this the exception escaped the machine, so a
                        # stage fault wrote no row and no publication row was abandoned.
                        if self.on_stage_fault is not None:
                            self.on_stage_fault(name, fault)
                        row = _failed_row(
                            context,
                            name,
                            started,
                            self.clock,
                            fault.reason_code,
                        )
                    except (ContractInvalid, pydantic.ValidationError):
                        # A contract-construction failure inside a stage is a terminal failed row
                        # carrying the existing ``validation_failed`` reason. A
                        # *separate* clause on purpose: ``on_stage_fault`` must not run (a
                        # recorded fault makes the closer decline at 70 and leaves the row
                        # ``running``), and the reason is the literal, never the exception's
                        # (pydantic has none; ContractInvalid's names no run-row exit).
                        row = _failed_row(
                            context,
                            name,
                            started,
                            self.clock,
                            "validation_failed",
                        )
                if row.stage != name or row.publication_id != context.publication_id:
                    raise ValueError("a stage returned a row that is not its own")
                rows.append(row)
                if self.record is not None:
                    self.record(row)
                if row.state == "failed":
                    break
                if self.context_for is not None:
                    context = self.context_for()
        return StageRun(rows=tuple(rows))


@dataclass(frozen=True)
class ParseArtifact:
    """What an ``ok`` parse leaves in CAS: the two hashes and the parser's crop count.

    The wire pass advances the publication row with these facts; the parse stage itself writes
    no state row. ``parse_sha256`` is the digest of the ``martes.parse/1`` sidecar under the
    design's ``parse`` CAS kind, ``markdown_sha256`` the parser's canonical body, and
    ``crop_count`` the number of crop images the parser reported. ``visuals_sha256`` is the
    digest of the optional ``martes.visuals/1`` document under the ``visuals`` CAS kind, or
    ``None`` when the parser wrote no ``visuals.json``.
    """

    parse_sha256: str
    markdown_sha256: str
    crop_count: int
    visuals_sha256: str | None = None


class ParseSink(Protocol):
    """Where an ``ok`` parse's artifact goes: the wire pass receives it."""

    def deliver(self, artifact: ParseArtifact) -> None: ...


@dataclass(frozen=True)
class ParseStage:
    """The engine side of the parser spool: request in, terminal status out, no residue.

    Writes ``spool/admit/<job>/paper.pdf`` and ``request.json`` (the request last), polls
    ``spool/out/<job>/status.json`` at ``poll_interval_s`` until ``deadline_s``, ingests the
    sidecar, markdown and crops into CAS on an ``ok`` status, and deletes **both** job
    directories on every terminal path (success, parser failure, timeout, engine fault). It
    returns the ``martes.stage/1`` row for ``parse``; the wire pass records it and advances the
    publication row. The parser reports at 300 s, before the engine's 320 s deadline, so a
    parser failure is read rather than timed out.
    """

    store: ContentStore
    admit_root: Path = spool.SPOOL_ADMIT
    out_root: Path = spool.SPOOL_OUT
    deadline_s: float = spool.ENGINE_DEADLINE_S
    poll_interval_s: float = spool.POLL_INTERVAL_S
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[None]] = _sleep
    new_job_id: Callable[[], str] = _new_parse_job_id
    # The bound the request's caps carry; a test may lower it to exercise the total check.
    out_limit: int = DEFAULT_CAPS.out_bytes
    # The resolved ``deployment.profile``; ``bare_host`` starts the one worker (V14x-S).
    profile: str | None = None
    # The wire pass's hook: the CAS digests an ``ok`` parse produced.
    sink: ParseSink | None = None

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        started_at = _utc_timestamp()
        job_id = self.new_job_id()
        paths = spool.JobPaths(
            parse_job_id=job_id,
            admit=spool.admit_dir(self.admit_root, job_id),
            out=spool.out_dir(self.out_root, job_id),
        )
        artifact: ParseArtifact | None = None
        try:
            with parser_launch(
                self.profile, admit_root=self.admit_root, out_root=self.out_root
            ):
                reason, artifact = await self._parse(context, paths)
        except _ParseFault as fault:
            reason = fault.reason_code
        except Exception:
            # A stage does not raise across the seam: an unexpected fault is the parse stage's
            # own failure, named with the engine's generic code (never the exception's text).
            reason = "parser_failed"
        finally:
            spool.remove_job_dirs(self.admit_root, self.out_root, job_id)
        if artifact is not None and self.sink is not None:
            self.sink.deliver(artifact)
        duration = max(0, int((self.clock() - started) * 1000.0))
        state: StageState = "failed" if reason is not None else "ok"
        return StageRow(
            publication_id=context.publication_id,
            stage=_PARSE_STAGE,
            seq=STAGE_ORDER.index(_PARSE_STAGE) + 1,
            state=state,
            reason_code=reason,
            duration_ms=duration,
            started_at=started_at,
        )

    async def _parse(
        self, context: Publication, paths: spool.JobPaths
    ) -> tuple[str | None, ParseArtifact | None]:
        """The whole job: the request, the wait, and the ingest; ``(None, artifact)`` on success."""
        if context.pdf_sha256 is None:
            raise _ParseFault("parser_failed")
        try:
            pdf = self.store.get(context.pdf_sha256)
        except (KeyError, CasCorrupt):
            raise _ParseFault("parser_failed") from None
        try:
            paths.admit.mkdir(mode=0o700, parents=False)
        except FileExistsError:
            pass
        spool.write_bytes_atomic(paths.admit / _PARSE_PDF_NAME, pdf)
        request = ParseJob(
            kind="request",
            parse_job_id=paths.parse_job_id,
            publication_id=context.publication_id,
            pdf_filename=_PARSE_PDF_NAME,
            pdf_sha256=context.pdf_sha256,
            pdf_bytes=len(pdf),
            caps=DEFAULT_CAPS,
            splitter_version=SPLITTER_VERSION,
        )
        spool.write_json_atomic(paths.request, json.loads(request.model_dump_json()))
        status = await self._await_status(paths, context.publication_id)
        if status is None:
            raise _ParseFault("parser_timeout")
        if status.state == "failed":
            if status.reason_code is None:  # pragma: no cover - the contract requires it
                raise _ParseFault("parser_failed")
            raise _ParseFault(status.reason_code)
        return self._ingest(paths, status, context)

    async def _await_status(
        self, paths: spool.JobPaths, publication_id: str
    ) -> ParseJob | None:
        """The parser's status, or ``None`` once the engine's deadline passes."""
        return await _poll_status(
            paths,
            publication_id,
            deadline_s=self.deadline_s,
            poll_interval_s=self.poll_interval_s,
            clock=self.clock,
            sleep=self.sleep,
        )

    def _read_status(self, paths: spool.JobPaths, publication_id: str) -> ParseJob | None:
        """The status document, or ``None`` while it is absent; a bad one is a terminal fault."""
        return _read_status_document(paths, publication_id)

    def _ingest(
        self, paths: spool.JobPaths, status: ParseJob, context: Publication
    ) -> tuple[str | None, ParseArtifact | None]:
        """Verify the parser's output and put it in CAS; a reason code on any breach."""
        expected = {spool.STATUS_NAME, spool.SIDECAR_NAME, spool.MARKDOWN_NAME}
        if status.crop_count:
            expected.add(spool.CROPS_DIRNAME)
        try:
            present = {entry.name for entry in paths.out.iterdir()}
        except FileNotFoundError:  # pragma: no cover - the status we read lives there
            return "parser_output_incomplete", None
        # ``visuals.json`` is optional: accepted when the parser wrote it, never required.
        if spool.VISUALS_NAME in present:
            expected.add(spool.VISUALS_NAME)
        if expected.difference(present):
            return "parser_output_incomplete", None
        if present.difference(expected):
            return "parser_output_unexpected_extra", None
        try:
            sidecar_bytes = _read_spool_file(paths.output(spool.SIDECAR_NAME), self.out_limit)
            markdown_bytes = _read_spool_file(paths.output(spool.MARKDOWN_NAME), self.out_limit)
            visuals_bytes = (
                _read_spool_file(paths.output(spool.VISUALS_NAME), self.out_limit)
                if spool.VISUALS_NAME in present
                else None
            )
        except OSError:
            return "parser_output_incomplete", None
        if hashlib.sha256(sidecar_bytes).hexdigest() != status.sidecar_sha256:
            return "parser_output_hash_mismatch", None
        if len(markdown_bytes) != status.markdown_bytes:
            return "parser_output_bytes_mismatch", None
        if hashlib.sha256(markdown_bytes).hexdigest() != status.markdown_sha256:
            return "parser_output_hash_mismatch", None
        try:
            sidecar = Parse.from_untrusted_json(sidecar_bytes)
        except ContractInvalid:
            return "parser_failed", None
        if (
            sidecar.publication_id != context.publication_id
            or sidecar.pdf_sha256 != context.pdf_sha256
            or sidecar.markdown_sha256 != status.markdown_sha256
        ):
            return "parser_failed", None
        crops: list[bytes] = []
        crop_shas: set[str] = set()
        if status.crop_count:
            crop_dir = paths.output(spool.CROPS_DIRNAME)
            try:
                names = sorted(os.listdir(crop_dir))
            except OSError:
                return "parser_output_incomplete", None
            if len(names) != status.crop_count:
                return "parser_output_incomplete", None
            for name in names:
                matched = _CROP_FILE.fullmatch(name)
                if matched is None:
                    return "parser_output_unexpected_extra", None
                try:
                    blob = _read_spool_file(crop_dir / name, self.out_limit)
                except OSError:
                    return "parser_output_unexpected_extra", None
                if hashlib.sha256(blob).hexdigest() != matched.group(1):
                    return "parser_output_hash_mismatch", None
                crops.append(blob)
                crop_shas.add(matched.group(1))
        budget = len(sidecar_bytes) + len(markdown_bytes) + sum(map(len, crops))
        if visuals_bytes is not None:
            budget += len(visuals_bytes)
        if budget > self.out_limit:
            return "parser_output_oversized", None
        visuals_sha256: str | None = None
        if visuals_bytes is not None:
            try:
                visuals = parse_visuals(visuals_bytes)
            except ContractInvalid as exc:
                # A non-hex ``image_sha256`` or a repeated ``(page, bbox)`` is shape the closed
                # contract never allows: unexpected output, not a parse failure (8d §F).
                if exc.reason_code in {"string_pattern_mismatch", "visuals_duplicate_region"}:
                    return "parser_output_unexpected_extra", None
                return "parser_failed", None
            except Exception:
                # The contract's own exception type is the only escape this boundary allows: any
                # other type from the closed parse is this stage's failure, so it never reaches
                # the stage machine untyped and abandons the run (SEC-A24-1).
                return "parser_failed", None
            for figure in visuals.figures:
                # ``parse_visuals`` has no page count; the sidecar's count is the upper bound
                # (Q4).
                if figure.page > sidecar.page_count:
                    return "parser_failed", None
                # The crop set is the engine's own (filename sha == blob sha, count == status),
                # so a region can only name a blob this job produced (security Q3).
                if figure.image_sha256 not in crop_shas:
                    return "parser_output_incomplete", None
        parse_sha256 = self.store.put(sidecar_bytes, kind=_PARSE_CAS_KIND, tainted=False)
        markdown_sha256 = self.store.put(markdown_bytes, kind="markdown", tainted=False)
        for blob in crops:
            self.store.put(blob, kind="crop", tainted=False)
        if visuals_bytes is not None:
            visuals_sha256 = self.store.put(visuals_bytes, kind="visuals", tainted=False)
        return None, ParseArtifact(
            parse_sha256=parse_sha256,
            markdown_sha256=markdown_sha256,
            crop_count=len(crops),
            visuals_sha256=visuals_sha256,
        )



# ---- the local admission lane (design C-09, §B.6.4, §B.7.1) -------------------------

_ADMISSION_STAGE: Final[StageName] = "admission"
# Design C-09 / card C3: the four-byte PDF header is imported from ``martes.evidence.signature``
# and re-exported here, so the local admission lane and the DOI acquisition lane share one
# predicate (``is_pdf_bytes``) and one literal. The OA statuses that count as an OA record
# (§B.8.3's open set) live in ``contracts/provider.py`` beside ``OaStatus`` so one constant
# serves this lane and the egress gate; ``OA_OPEN_STATUSES`` stays importable from here.
# The admission lane's own refusals. The parser's codes are reused where the parser is the one
# that refused; the two sets never share a member, so a reason code names its own stage.
ADMISSION_REASON_CODES: Final = (
    "doi_not_verified",
    "oa_record_absent",
    "doi_record_incomplete",
    "path_symlink",
    "path_not_regular",
    "pdf_unreadable",
    "pdf_over_cap",
    "pdf_signature_invalid",
    "title_abstract_mismatch",
    # The document lane's refusals. The manifest's two codes are read
    # here and mapped by the CLI; the four content codes are this lane's alone.
    "document_origin_manifest_unreadable",
    "document_origin_manifest_invalid",
    "document_origin_mismatch",
    "document_title_mismatch",
    "document_abstract_mismatch",
    "document_text_has_doi_shaped_value",
)

# The pre-registered origin manifest (S61) is untrusted input: a fixed schema, a closed key set,
# a 64 KiB cap checked before the read, and two fixed reason codes that never echo the path.
_ORIGIN_MANIFEST_CAP_BYTES: Final = 64 * 1024
_ORIGIN_MANIFEST_SCHEMA: Final = "martes.document-origin/1"
_ORIGIN_MANIFEST_KEYS: Final = frozenset(
    {"schema", "kind", "document_id", "pdf_sha256", "title_sha256", "abstract_sha256"}
)
_DOCUMENT_ID_SHAPE: Final = re.compile(r"^doc_[0-9a-f]{32}$")
_HEX64: Final = re.compile(r"^[0-9a-f]{64}$")
# The DOI shape ``10.\d{4,9}/\S+`` searched **within** the canonical text, not anchored.
_DOI_SHAPED_IN_TEXT: Final = re.compile(r"10\.\d{4,9}/\S+")
# ``job_id DESC`` is the tiebreak: an acquisition row and a local-admission row for one DOI
# written in the same second would otherwise resolve nondeterministically.
_INBOX_JOB_FOR_DOI: Final = (
    "SELECT job_id FROM inbox_job WHERE doi = ? ORDER BY created_at DESC, job_id DESC"
)
# The page marker ``assemble_markdown`` writes before each page's sentences.
_PAGE_MARKER: Final = re.compile(r"^<!-- page: (\d+) -->$")
# A title may wrap across lines and a running header may sit above it; the compare tries every
# contiguous page-1 window of up to this many lines, still under exact canonical equality.
_TITLE_WINDOW_MAX_LINES: Final = 3


@dataclass(frozen=True)
class DoiAdmission:
    """The DOI record the admission order checks first, before any file access.

    ``verified_by`` is the verifying service and ``oa_status`` the resolver's OA label; both come
    from the DOI's recorded verification (the inbox row). ``title_sha256``/``abstract_sha256`` are
    the DOI record's **canonical** title and abstract digests (``contracts/_canonical.py``'s
    token multiset); the parser side canonicalises in memory at compare time, so the persisted
    ``martes.parse/1`` hashes keep their own meaning. ``pdf_sha256`` is the inbox row's content
    digest, the free tier-0 compare for a DOI martes itself fetched. A record that carries no
    title hash cannot complete C-09 step 6 and is refused, never assumed.

    ``resolver``/``license``/``oa_location``/``location_query_stripped`` are the advertised
    location's facts — carried so a successful local admission can write its one inbox row.
    They describe ``oa_location_url``, never the operator's bytes.
    """

    doi: str
    verified_by: str | None
    oa_status: str | None
    title_sha256: str | None = None
    abstract_sha256: str | None = None
    pdf_sha256: str | None = None
    resolver: Resolver | None = None
    license: License | None = None
    oa_location: InboxOaLocation | None = None
    location_query_stripped: bool = False


@dataclass(frozen=True)
class AdmissionOutcome:
    """One local admission: the CAS digest on a match, or the refusal's reason and byte length.

    A refusal carries the file's byte length (the one fact the audit row may hold); no path, no
    content and no title/abstract text is ever carried. ``byte_length`` is 0 when the refusal came
    before the file was read at all. ``inbox_job_id`` names the one row a successful local
    admission writes; ``abstract_state`` records the optional second tier -- ``None`` means the
    compare never reached it (refused earlier), and ``"absent"`` is a recorded absence, never a
    refusal.
    """

    pdf_sha256: str | None
    reason_code: str | None
    byte_length: int
    inbox_job_id: str | None = None
    abstract_state: Literal["matched", "absent", "mismatch"] | None = None

    @property
    def refused(self) -> bool:
        return self.reason_code is not None


class AdmissionSink(Protocol):
    """Where an admission's outcome goes: the wire pass reads the digest and the refusal."""

    def deliver(self, outcome: AdmissionOutcome) -> None: ...


class AdmissionRefused(ConfigError):
    """An ``ingest --pdf`` admission refusal: exit **6**, never ``PolicyRefusal``'s exit 2.

    It subclasses :class:`martes.config.ConfigError`, whose own ``exit_code`` is 6, so the CLI's
    ``exit_code_for`` maps it by class name (``exit_codes.py`` maps ``ConfigError`` to 6) rather
    than through the generic ``PolicyRefusal`` entry.
    The row it carries is ``(reason_code, byte_length)`` only.
    """

    def __init__(self, reason_code: str, *, byte_length: int) -> None:
        self.byte_length = byte_length
        super().__init__(
            "cli.admission", layer="per_query", reason_code=reason_code, message="admission refused"
        )


def _read_descriptor(descriptor: int, size: int, cap: int) -> bytes:
    """Read at most ``cap + 1`` bytes from the already-verified descriptor, in one buffer.

    One descriptor, one read path: the bytes that are hashed, spooled and (on a match) written to
    CAS are the bytes this descriptor yielded, so a mutation between the checks and the write
    cannot make the CAS object differ from the one the checks passed (the R1-a TOCTOU fixture
    asserts exactly this in S21). ``cap + 1`` catches a file that grew past the cap after ``fstat``.
    """
    limit = min(max(size, 0), cap) + 1
    buffer = bytearray()
    while len(buffer) < limit:
        chunk = os.read(descriptor, limit - len(buffer))
        if not chunk:
            break
        buffer.extend(chunk)
    return bytes(buffer)


async def _parser_sidecar(
    paths: spool.JobPaths,
    *,
    publication_id: str,
    pdf_sha256: str,
    pdf_bytes: int,
    deadline_s: float,
    poll_interval_s: float,
    clock: Callable[[], float],
    sleep: Callable[[float], Awaitable[None]],
) -> tuple[Parse, bytes]:
    """Run the parser on the quarantined copy; return its sidecar and canonical markdown body.

    C-09 step 6 needs the parser's first-page title and abstract. The persisted
    ``martes.parse/1`` hashes keep their own meaning, so admission canonicalises the page-1
    text **in memory at compare time** from the markdown body the parser already emits
    (``contracts/_canonical.py``). The request is written last, exactly as the parse stage
    writes it, so the parser sees one well-formed job.
    """
    request = ParseJob(
        kind="request",
        parse_job_id=paths.parse_job_id,
        publication_id=publication_id,
        pdf_filename=_PARSE_PDF_NAME,
        pdf_sha256=pdf_sha256,
        pdf_bytes=pdf_bytes,
        caps=DEFAULT_CAPS,
        splitter_version=SPLITTER_VERSION,
    )
    spool.write_json_atomic(paths.request, json.loads(request.model_dump_json()))
    status = await _poll_status(
        paths,
        publication_id,
        deadline_s=deadline_s,
        poll_interval_s=poll_interval_s,
        clock=clock,
        sleep=sleep,
    )
    if status is None:
        raise _ParseFault("parser_timeout")
    if status.state == "failed":
        raise _ParseFault(status.reason_code or "parser_failed")
    try:
        raw = _read_spool_file(paths.output(spool.SIDECAR_NAME), DEFAULT_CAPS.out_bytes)
        markdown = _read_spool_file(paths.output(spool.MARKDOWN_NAME), DEFAULT_CAPS.out_bytes)
    except OSError:
        raise _ParseFault("parser_output_incomplete") from None
    try:
        sidecar = Parse.from_untrusted_json(raw)
    except ContractInvalid:
        raise _ParseFault("parser_failed") from None
    if sidecar.publication_id != publication_id or sidecar.pdf_sha256 != pdf_sha256:
        raise _ParseFault("parser_failed")
    if (
        status.markdown_sha256 != hashlib.sha256(markdown).hexdigest()
        or sidecar.markdown_sha256 != status.markdown_sha256
    ):
        raise _ParseFault("parser_output_hash_mismatch")
    return sidecar, markdown


def _canonical_parser_digests(markdown: bytes) -> tuple[frozenset[str], str | None]:
    """The parser's page-1 title candidates and abstract as canonical digests, re-derived in memory.

    C-09 step 6's expected side is the DOI record's canonical digest
    (``contracts/_canonical.py``); the persisted ``martes.parse/1`` hashes are
    ``sha256(normalise(text))`` and keep their own meaning. So the parser side is canonicalised
    here, at compare time, from the markdown body the parser already emits — never re-typed and
    never back-filled. Page 1's first line is **not** assumed to be the title: a journal's
    running header sits above it and a long title wraps, so every contiguous window of up to
    ``_TITLE_WINDOW_MAX_LINES`` page-1 lines is a candidate and the record's digest must equal
    one of them exactly. An empty set means the page carried no text, which the caller refuses
    as a genuinely missing title (never a mismatch). The abstract runs from its heading to the
    next section heading (the parser's own heading rules).
    """
    lines = markdown.decode("utf-8").splitlines()
    page_one: list[str] = []
    in_first = False
    for line in lines:
        marker = _PAGE_MARKER.match(line)
        if marker is not None:
            in_first = marker.group(1) == "1"
            continue
        if in_first and line.strip():
            page_one.append(line)
    if not page_one:
        return frozenset(), None
    titles: set[str] = set()
    for start in range(len(page_one)):
        for width in range(1, _TITLE_WINDOW_MAX_LINES + 1):
            window = " ".join(line.strip() for line in page_one[start : start + width])
            digest = canonical_digest(window)
            if digest is not None:
                titles.add(digest)
    abstract_lines: list[str] = []
    collecting = False
    for line in page_one[1:]:
        if not collecting:
            if _ABSTRACT_HEADING.match(line):
                collecting = True
                remainder = _ABSTRACT_HEADING.sub("", line).strip()
                if remainder:
                    abstract_lines.append(remainder)
            continue
        if _SECTION_HEADING.match(line):
            break
        abstract_lines.append(line)
    abstract = canonical_digest(" ".join(abstract_lines)) if abstract_lines else None
    return frozenset(titles), abstract


def _admission_refusal(
    reason_code: str, byte_length: int, audit: AuditWriter | None
) -> AdmissionOutcome:
    """Record the refusal's one audit row (reason code and byte length) and return the outcome."""
    if audit is not None:
        audit.append("admission_refused", reason_code=reason_code, byte_length=byte_length)
    return AdmissionOutcome(pdf_sha256=None, reason_code=reason_code, byte_length=byte_length)


def _read_operator_bytes(path: str, *, cap: int) -> tuple[bytes | None, str | None, int]:
    """C-09's file-safety order, shared by the DOI and document admission lanes.

    Returns ``(blob, None, 0)`` on success, or ``(None, reason_code, byte_length)`` on refusal:
    ``lstat`` without following a link, the regular-file and cap checks, one ``O_NOFOLLOW``
    open (an ``ELOOP`` from a link swapped in after the ``lstat`` is ``path_symlink``),
    ``fstat`` on the opened descriptor (regular, within the cap), and one bounded read from
    that same descriptor. The descriptor is closed on every path. The order is the design's
    and is unchanged for the DOI lane: this helper is that order, extracted so it exists once.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return None, "pdf_unreadable", 0
    if stat.S_ISLNK(info.st_mode):
        return None, "path_symlink", 0
    if not stat.S_ISREG(info.st_mode):
        return None, "path_not_regular", 0
    if info.st_size > cap:
        return None, "pdf_over_cap", info.st_size

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno == errno.ELOOP:
            return None, "path_symlink", 0
        return None, "pdf_unreadable", 0

    try:
        described = os.fstat(descriptor)
        if not stat.S_ISREG(described.st_mode):
            return None, "path_not_regular", 0
        if described.st_size > cap:
            return None, "pdf_over_cap", described.st_size
        try:
            blob = _read_descriptor(descriptor, described.st_size, cap)
        except OSError:
            return None, "pdf_unreadable", 0
    finally:
        os.close(descriptor)
    if len(blob) > cap:
        return None, "pdf_over_cap", len(blob)
    return blob, None, 0


async def admit_local_pdf(
    path: str,
    *,
    job_id: str,
    publication_id: str,
    doi: str,
    record: DoiAdmission | None,
    store: ContentStore,
    admit_root: Path = spool.SPOOL_ADMIT,
    out_root: Path = spool.SPOOL_OUT,
    audit: AuditWriter | None = None,
    deadline_s: float = spool.ENGINE_DEADLINE_S,
    poll_interval_s: float = spool.POLL_INTERVAL_S,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[None]] = _sleep,
    cap: int = DEFAULT_CAPS.pdf_bytes,
    profile: str | None = None,
) -> AdmissionOutcome:
    """C-09's local-PDF admission order, in order, with the zero-byte refusal.

    The order is the design's, unchanged: the DOI record is checked first and **no file access
    happens** until it passes; then ``lstat`` without following a link; one ``O_NOFOLLOW`` open;
    ``fstat`` for a regular file within the cap; the ``%PDF`` signature; a copy from that same
    descriptor into ``spool/admit/<job_id>/``; the parser's first-page title/abstract compare; and
    on a match the quarantined bytes — the same buffer the descriptor yielded — go to CAS. On any
    refusal the quarantine is removed and one audit row carries ``(reason_code, byte_length)``.

    The spool directory is removed on **every** terminal path, so a refused file leaves zero
    content bytes in CAS, the spool, the logs or the audit row.
    """
    # 1. The DOI record, before any file access (C-09 step 1).
    if record is None or record.verified_by not in ("crossref", "openalex"):
        return _admission_refusal("doi_not_verified", 0, audit)
    if record.oa_status not in OA_OPEN_STATUSES:
        return _admission_refusal("oa_record_absent", 0, audit)

    # 2-4. The C-09 file-safety order, shared with the document lane so it exists once:
    # ``lstat`` without following a link, the type and cap checks, one ``O_NOFOLLOW`` open,
    # ``fstat`` on that descriptor, and one read from it (C-09 steps 2-4).
    blob, refusal, byte_length = _read_operator_bytes(path, cap=cap)
    if blob is None:
        return _admission_refusal(refusal or "pdf_unreadable", byte_length, audit)

    # 5. The ``%PDF`` signature (C-09 step 5): the shared predicate, byte-identical to the
    # door-check the DOI acquisition lane runs before its CAS write.
    if not is_pdf_bytes(blob):
        return _admission_refusal("pdf_signature_invalid", len(blob), audit)

    paths = spool.JobPaths(
        parse_job_id=job_id,
        admit=spool.admit_dir(admit_root, job_id),
        out=spool.out_dir(out_root, job_id),
    )
    try:
        try:
            paths.admit.mkdir(mode=0o700, parents=False)
        except FileExistsError:
            pass
        # 5b. Copy from that same descriptor's bytes into the quarantine.
        spool.write_bytes_atomic(paths.admit / _PARSE_PDF_NAME, blob)
        digest = hashlib.sha256(blob).hexdigest()
        # 6a. Tier 0 -- byte identity against the inbox row's content digest: a free fast path
        # for a DOI martes itself fetched (no parser run, no provider read). It is not D8's
        # evidence: an operator-supplied DOI with no row has no digest to compare against.
        if record.pdf_sha256 is not None and record.pdf_sha256 == digest:
            stored = store.put(blob, kind="pdf", tainted=False)
            return AdmissionOutcome(pdf_sha256=stored, reason_code=None, byte_length=len(blob))
        # 6b. The parser's first-page title/abstract, canonicalised in memory at compare time
        # and compared with the DOI record's canonical digests (C-09 step 6).
        try:
            with parser_launch(profile, admit_root=admit_root, out_root=out_root):
                _sidecar, markdown = await _parser_sidecar(
                    paths,
                    publication_id=publication_id,
                    pdf_sha256=digest,
                    pdf_bytes=len(blob),
                    deadline_s=deadline_s,
                    poll_interval_s=poll_interval_s,
                    clock=clock,
                    sleep=sleep,
                )
        except _ParseFault as fault:
            return _admission_refusal(fault.reason_code, len(blob), audit)
        try:
            parser_titles, parser_abstract = _canonical_parser_digests(markdown)
        except UnicodeDecodeError:
            return _admission_refusal("parser_failed", len(blob), audit)
        # Tier 1 -- the title, required. A missing title on either side is a genuinely missing
        # title (a record that cannot complete the compare), never a mismatch.
        if record.title_sha256 is None or not parser_titles:
            return _admission_refusal("doi_record_incomplete", len(blob), audit)
        if record.title_sha256 not in parser_titles:
            return _admission_refusal("title_abstract_mismatch", len(blob), audit)
        # Tier 2 -- the abstract, optional: compared only when both sides carry it, and recorded
        # (matched / absent / mismatch) but never a refusal.
        abstract_state: Literal["matched", "absent", "mismatch"]
        if record.abstract_sha256 is None or parser_abstract is None:
            abstract_state = "absent"
        elif parser_abstract == record.abstract_sha256:
            abstract_state = "matched"
        else:
            abstract_state = "mismatch"
        # 7. On a match, the quarantined bytes move into CAS. The digest is the one computed over
        # the descriptor's own bytes and cross-checked by ``put``.
        stored = store.put(blob, kind="pdf", tainted=False)
        return AdmissionOutcome(
            pdf_sha256=stored,
            reason_code=None,
            byte_length=len(blob),
            abstract_state=abstract_state,
        )
    finally:
        # Every terminal path: success and refusal alike leave zero content bytes spooled.
        spool.remove_job_dirs(admit_root, out_root, job_id)


@dataclass(frozen=True)
class AdmissionStage:
    """The ``admission`` stage: C-09's descriptor order and the zero-byte rule.

    The local path and the DOI record are constructor fields because the frozen seam's context
    (``martes.publish/1``) carries neither — it names the publication, not the operator's file.
    ``run`` returns the ``martes.stage/1`` row for ``admission``; the wire pass (S28) records it
    and advances the publication row with the digest the same call returned. The audit row is
    written here, on the refusal path, exactly as C-09 step 7 states.
    """

    store: ContentStore
    path: str
    record: DoiAdmission | None
    audit: AuditWriter | None = None
    admit_root: Path = spool.SPOOL_ADMIT
    out_root: Path = spool.SPOOL_OUT
    deadline_s: float = spool.ENGINE_DEADLINE_S
    poll_interval_s: float = spool.POLL_INTERVAL_S
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[None]] = _sleep
    new_job_id: Callable[[], str] = _new_parse_job_id
    cap: int = DEFAULT_CAPS.pdf_bytes
    profile: str | None = None
    # The wire pass's hook: the digest (or refusal) the stage produced.
    sink: AdmissionSink | None = None

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        started_at = _utc_timestamp()
        outcome = await admit_local_pdf(
            self.path,
            job_id=self.new_job_id(),
            publication_id=context.publication_id,
            doi=context.doi,
            record=self.record,
            store=self.store,
            admit_root=self.admit_root,
            out_root=self.out_root,
            audit=self.audit,
            deadline_s=self.deadline_s,
            poll_interval_s=self.poll_interval_s,
            clock=self.clock,
            sleep=self.sleep,
            cap=self.cap,
            profile=self.profile,
        )
        if self.sink is not None:
            self.sink.deliver(outcome)
        duration = max(0, int((self.clock() - started) * 1000.0))
        state: StageState = "failed" if outcome.refused else "ok"
        return StageRow(
            publication_id=context.publication_id,
            stage=_ADMISSION_STAGE,
            seq=STAGE_ORDER.index(_ADMISSION_STAGE) + 1,
            state=state,
            reason_code=outcome.reason_code,
            duration_ms=duration,
            started_at=started_at,
        )


def inbox_job_for_doi(database: Database, doi: str) -> InboxJob | None:
    """The newest inbox row for ``doi``, or ``None`` (the row an admission or acquisition wrote).

    A publication's identity is its first inbox row and the store's triggers never let it move,
    so a caller that must re-run an existing publication reads that row, not this one; this
    lookup answers "which row is newest for this DOI".
    """
    rows = database.query(_INBOX_JOB_FOR_DOI, (doi,))
    if not rows:
        return None
    return read_inbox_job(database, str(rows[0][0]))


def doi_admission(database: Database, doi: str) -> DoiAdmission | None:
    """The DOI record an admission checks first: its newest inbox row, or ``None``.

    A DOI reaches the inbox only after C-09 has verified it and resolved an OA record, so the
    latest row is the record the order asks for and no network call is made here. The row carries
    no provider title/abstract text, so the expected title/abstract hashes are absent until
    the verification layer records them; ``admit_local_pdf`` refuses ``doi_record_incomplete``
    rather than admitting a file it could not match.
    """
    job = inbox_job_for_doi(database, doi)
    if job is None:
        return None
    return DoiAdmission(
        doi=job.doi,
        verified_by=job.doi_verified_by,
        oa_status=job.oa_status,
        pdf_sha256=job.sha256,
        resolver=job.resolver,
        license=job.license,
        oa_location=job.oa_location,
        location_query_stripped=job.location_query_stripped,
    )


def _record_from_verification(verification: DoiVerification) -> DoiAdmission:
    """The admission record C-09 step 1's self-verification supplies, before any file access.

    Openness is not decided here: ``admit_local_pdf`` refuses a non-open ``oa_status`` first and
    unconditionally, so no record built here can make a closed row admissible. A verified DOI
    whose resolution carries no advertised location has no honest inbox row to write, so
    its status is left unset and admission refuses ``oa_record_absent`` before the file is
    touched.
    """
    if verification.verified_by is None:
        return DoiAdmission(
            doi=verification.doi, verified_by=None, oa_status=verification.oa_status
        )
    if verification.resolver is None or verification.location is None:
        return DoiAdmission(
            doi=verification.doi, verified_by=verification.verified_by, oa_status=None
        )
    location, query_stripped = sanitised_location(verification.location)
    return DoiAdmission(
        doi=verification.doi,
        verified_by=verification.verified_by,
        oa_status=verification.oa_status,
        title_sha256=verification.title_sha256,
        abstract_sha256=verification.abstract_sha256,
        resolver=verification.resolver,
        license=verification.location.license,
        oa_location=location,
        location_query_stripped=query_stripped,
    )


async def _admission_record(
    database: Database,
    doi: str,
    verify: Callable[[str], Awaitable[DoiVerification]],
) -> DoiAdmission:
    """The row-derived admission record, completed with the verification layer's digests.

    An inbox row is the record for a DOI martes already verified, but provider text is kept
    out of the row and no column carries the canonical title/abstract digests, so a row-derived
    record cannot satisfy the title compare on its own. The verification layer supplies exactly
    those two digests; the row keeps its own OA facts. A verification that yields no title
    digest leaves the record as it was, so a refusal stays honest rather than papered over.
    """
    chosen = doi_admission(database, doi)
    if chosen is None:
        return _record_from_verification(await verify(doi))
    verified = _record_from_verification(await verify(doi))
    if verified.title_sha256 is None:
        return chosen
    return replace(
        chosen,
        title_sha256=verified.title_sha256,
        abstract_sha256=verified.abstract_sha256,
    )


def _write_admission_row(
    database: Database,
    *,
    doi: str,
    run_id: str,
    record: DoiAdmission,
    outcome: AdmissionOutcome,
    operator_rights_attested_by: str | None,
) -> str:
    """Write the one append-only inbox row a successful local admission needs; return its id.

    ``digest_source='operator_local'`` is written **explicitly** — never defaulted, because a
    default would label the operator's bytes with the provider's artifact. ``ev-admit-…`` is
    minted so a local row never impersonates a fetch. The attestation is written only when the
    operator supplied it; an all-NULL row is the honest "not attested" state the egress gate
    refuses — the row records only **that** an operator asserted rights, never that it is true.
    """
    digest = outcome.pdf_sha256
    if (
        digest is None
        or record.resolver is None
        or record.oa_location is None
        or record.oa_status is None
    ):
        raise ValueError("an admitted row needs its digest, verifier and advertised location facts")
    if record.verified_by == "crossref":
        verified_by: Literal["crossref", "openalex"] = "crossref"
    elif record.verified_by == "openalex":
        verified_by = "openalex"
    else:
        raise ValueError("an admitted row needs a named verifier")
    now = format_utc(time.time())
    attested: bool | None
    statement: Literal["licensed-copy-v1"] | None
    if operator_rights_attested_by is None:
        attested = None
        attested_by = None
        attested_at = None
        statement = None
    else:
        attested = True
        attested_by = operator_rights_attested_by
        attested_at = now
        statement = "licensed-copy-v1"
    job_id = f"job-admit-{run_id}-{digest[:16]}"
    insert_inbox_job(
        database,
        InboxJob(
            job_id=job_id,
            doi=doi,
            doi_verified_by=verified_by,
            resolver=record.resolver,
            oa_status=record.oa_status,
            license=record.license,
            oa_location=record.oa_location,
            location_query_stripped=record.location_query_stripped,
            sha256=digest,
            byte_length=outcome.byte_length,
            digest_source="operator_local",
            operator_rights_attested=attested,
            operator_rights_attested_by=attested_by,
            operator_rights_attested_at=attested_at,
            operator_rights_statement=statement,
            fetch_run_id=run_id,
            evidence_id=f"ev-admit-{digest[:16]}",
            created_at=now,
            contract_version=INBOX_CONTRACT_ID,
        ),
    )
    return job_id


async def admit_from_config(
    doi: str,
    path: str,
    config: LoadedConfig,
    *,
    run_id: str | None = None,
    record: DoiAdmission | None = None,
    operator_rights_attested_by: str | None = None,
) -> AdmissionOutcome:
    """Run one ``martes ingest --pdf`` admission (the call the CLI makes).

    The DOI is re-checked at this boundary before the run row exists, so no non-DOI string
    reaches the admission. ``record`` overrides the inbox-row lookup for a caller that already
    holds the DOI record (a test, or the future wire pass); the production path reads the inbox.
    When no inbox row exists, C-09 step 1's verification is performed here — a provider **read**
    (``verify_and_resolve``), before any file access and with no content fetched. On a match the
    admission writes its one ``inbox_job`` row; ``operator_rights_attested_by`` is the operator's
    self-declared attestation, written to that row and never used to admit the file.
    """
    # Deferred: ``martes.cli`` imports this package, so a module-level import closes the cycle.
    from martes.state import prepare_data_directory

    normalised = normalise_doi(doi)
    if normalised is None:
        raise ConfigInvalid(_ARGUMENTS_KEY, layer="per_query", reason_code="argument_not_doi")
    chosen_id = run_id if run_id is not None else secrets.token_hex(8)
    async with open_ingest_services(config) as services:
        database = services.database
        # Route the spool the same way the document lane does: on ``bare_host`` there is no
        # ``/spool`` mount, so the roots are state under ``data_dir`` (created 0700 by
        # ``prepare_data_directory``); ``container`` keeps its mounted paths unchanged. Resolve
        # before the run row, exactly as the document lane does, so a root failure is a typed
        # ``DataDirectoryUnsafe`` (exit 6) that leaves no dangling ``running`` row rather than an
        # uncaught ``FileNotFoundError`` from the quarantine ``mkdir``.
        admit_root, out_root = _admission_spool_roots(config)
        ensure_runs(database)
        with run_scope(chosen_id):
            raw = normalised.encode("utf-8", "surrogatepass")
            start_run(
                database,
                RunStart(
                    run_id=chosen_id,
                    mode="ingest",
                    started_at=format_ts(time.time()),
                    request_byte_length=len(raw),
                    request_keyed_hash=services.key.keyed_hash(raw),
                    key_id=services.key.key_id,
                ),
            )
            chosen_record = (
                record
                if record is not None
                else await _admission_record(
                    database, normalised, services.acquire.verify_and_resolve
                )
            )
            store = ContentStore(prepare_data_directory(config.data_dir))
            outcome = await admit_local_pdf(
                path,
                job_id=_new_parse_job_id(),
                publication_id="pub_" + secrets.token_hex(16),
                doi=normalised,
                record=chosen_record,
                store=store,
                audit=services.audit,
                admit_root=admit_root,
                out_root=out_root,
                profile=config.profile,
            )
            if not outcome.refused:
                outcome = replace(
                    outcome,
                    inbox_job_id=_write_admission_row(
                        database,
                        doi=normalised,
                        run_id=chosen_id,
                        record=chosen_record,
                        outcome=outcome,
                        operator_rights_attested_by=operator_rights_attested_by,
                    ),
                )
            finish_run(
                database,
                chosen_id,
                status="failed" if outcome.refused else "complete",
                exit_code=6 if outcome.refused else 0,
            )
            return outcome


# ---- the document admission lane (design §1.4, §4.3) ----------------


@dataclass(frozen=True)
class _DocumentManifest:
    """The pre-registered ``martes.document-origin/1`` facts the lane compares against.

    Only the digests and identity the lane needs: the manifest carries no statement, no author
    and no DOI value, so nothing here can author one.
    """

    document_id: str
    pdf_sha256: str
    title_sha256: str
    abstract_sha256: str


def _read_origin_manifest(path: str) -> tuple[_DocumentManifest | None, str | None]:
    """Read and validate the manifest: ``O_NOFOLLOW``, ``fstat``, 64 KiB cap before the read.

    A symlink, a non-regular file, an oversize file or an unreadable one is
    ``document_origin_manifest_unreadable``; malformed JSON, a wrong schema, a wrong ``doc_``
    id or a key outside the closed set is ``document_origin_manifest_invalid``. Neither code
    echoes the path — the path is never carried into a log, error, row or result (S74 §8).
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None, "document_origin_manifest_unreadable"
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _ORIGIN_MANIFEST_CAP_BYTES:
            return None, "document_origin_manifest_unreadable"
        try:
            raw = os.read(descriptor, info.st_size)
        except OSError:
            return None, "document_origin_manifest_unreadable"
    finally:
        os.close(descriptor)
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, "document_origin_manifest_invalid"
    return _validate_origin_manifest(document)


def _validate_origin_manifest(document: object) -> tuple[_DocumentManifest | None, str | None]:
    """The manifest's closed shape: six keys, the fixed schema, ``synthetic`` and three digests."""
    if not isinstance(document, dict) or set(document) != _ORIGIN_MANIFEST_KEYS:
        return None, "document_origin_manifest_invalid"
    if document["schema"] != _ORIGIN_MANIFEST_SCHEMA or document["kind"] != "synthetic":
        return None, "document_origin_manifest_invalid"
    document_id = document["document_id"]
    if not isinstance(document_id, str) or _DOCUMENT_ID_SHAPE.fullmatch(document_id) is None:
        return None, "document_origin_manifest_invalid"
    digests = (document["pdf_sha256"], document["title_sha256"], document["abstract_sha256"])
    if any(not isinstance(value, str) or _HEX64.fullmatch(value) is None for value in digests):
        return None, "document_origin_manifest_invalid"
    return (
        _DocumentManifest(
            document_id=document_id,
            pdf_sha256=document["pdf_sha256"],
            title_sha256=document["title_sha256"],
            abstract_sha256=document["abstract_sha256"],
        ),
        None,
    )


def _write_document_row(
    database: Database,
    *,
    run_id: str,
    origin: DocumentOrigin,
    outcome: AdmissionOutcome,
) -> str:
    """Write the one inbox row a successful document admission needs; return its id.

    ``digest_source='operator_local'`` is written explicitly; the four DOI-only acquisition
    columns are null; the four ``operator_rights_*`` columns are absent (a document admission
    carries no rights attestation). ``document_origin`` is the four-field marker the contract's
    own validator makes unambiguous.
    """
    digest = outcome.pdf_sha256
    if digest is None:
        raise ValueError("an admitted document needs its digest")
    now = format_utc(time.time())
    job_id = f"job-doc-{run_id}-{digest[:16]}"
    insert_inbox_job(
        database,
        InboxJob(
            job_id=job_id,
            doi=None,
            doi_verified_by=None,
            resolver=None,
            oa_status=None,
            license=None,
            oa_location=None,
            document_origin=origin,
            location_query_stripped=False,
            sha256=digest,
            byte_length=outcome.byte_length,
            digest_source="operator_local",
            fetch_run_id=run_id,
            evidence_id=f"ev-doc-{digest[:16]}",
            created_at=now,
            contract_version=INBOX_CONTRACT_ID,
        ),
    )
    return job_id


async def admit_document(
    path: str,
    manifest_path: str,
    authored_by: str,
    *,
    run_id: str,
    database: Database,
    store: ContentStore,
    audit: AuditWriter | None = None,
    parse_job_id: str | None = None,
    admit_root: Path = spool.SPOOL_ADMIT,
    out_root: Path = spool.SPOOL_OUT,
    deadline_s: float = spool.ENGINE_DEADLINE_S,
    poll_interval_s: float = spool.POLL_INTERVAL_S,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[None]] = _sleep,
    cap: int = DEFAULT_CAPS.pdf_bytes,
    profile: str | None = None,
) -> AdmissionOutcome:
    """The document admission lane, in the design's ten-step order.

    1. read and validate the pre-registered manifest, before any access to the PDF;
    2. the manifest's ``document_id`` is its own derivation from ``pdf_sha256``;
    3-4. the shared C-09 file-safety order (``lstat``, type, cap, ``O_NOFOLLOW`` open,
       ``fstat``, one read);
    5. the shared ``%PDF`` signature predicate;
    6. the bytes' sha256 equals the manifest's ``pdf_sha256`` (the non-tautological check);
    7. the quarantine copy and the parser's sidecar;
    8. the parser's page-1 title/abstract canonical digests equal the manifest's;
    9. no DOI-shaped value in the canonical text layer;
    10. the CAS put and the one inbox row, with the spool removed on every path.

    A manifest failure returns its fixed code before the PDF is touched. No resolver client is
    constructed and no provider credential is read: this lane never verifies a DOI. The spool is
    removed on every terminal path, so a refused document leaves zero content bytes in CAS.
    """
    if not authored_by.strip() or len(authored_by) > 128:
        # The CLI refuses an absent or empty ``--document-authored-by`` as ``argument_missing``;
        # a library caller that bypasses it cannot write an unattributed row.
        raise ValueError("a document admission needs a non-empty authored_by")

    manifest, refusal = _read_origin_manifest(manifest_path)
    if manifest is None:
        return _admission_refusal(refusal or "document_origin_manifest_invalid", 0, audit)

    if manifest.document_id != document_id_for_sha256(manifest.pdf_sha256):
        return _admission_refusal("document_origin_mismatch", 0, audit)

    blob, refusal, byte_length = _read_operator_bytes(path, cap=cap)
    if blob is None:
        return _admission_refusal(refusal or "pdf_unreadable", byte_length, audit)

    if not is_pdf_bytes(blob):
        return _admission_refusal("pdf_signature_invalid", len(blob), audit)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != manifest.pdf_sha256:
        return _admission_refusal("document_origin_mismatch", len(blob), audit)

    publication_id = publication_id_for_document(manifest.document_id)
    job_id = parse_job_id if parse_job_id is not None else _new_parse_job_id()
    paths = spool.JobPaths(
        parse_job_id=job_id,
        admit=spool.admit_dir(admit_root, job_id),
        out=spool.out_dir(out_root, job_id),
    )
    try:
        try:
            paths.admit.mkdir(mode=0o700, parents=False)
        except FileExistsError:
            pass
        spool.write_bytes_atomic(paths.admit / _PARSE_PDF_NAME, blob)
        try:
            with parser_launch(profile, admit_root=admit_root, out_root=out_root):
                _sidecar, markdown = await _parser_sidecar(
                    paths,
                    publication_id=publication_id,
                    pdf_sha256=digest,
                    pdf_bytes=len(blob),
                    deadline_s=deadline_s,
                    poll_interval_s=poll_interval_s,
                    clock=clock,
                    sleep=sleep,
                )
        except _ParseFault as fault:
            return _admission_refusal(fault.reason_code, len(blob), audit)
        try:
            parser_titles, parser_abstract = _canonical_parser_digests(markdown)
        except UnicodeDecodeError:
            return _admission_refusal("parser_failed", len(blob), audit)
        if manifest.title_sha256 not in parser_titles:
            return _admission_refusal("document_title_mismatch", len(blob), audit)
        if parser_abstract != manifest.abstract_sha256:
            return _admission_refusal("document_abstract_mismatch", len(blob), audit)
        # The compare above decoded the body, so this decode cannot fail.
        if _DOI_SHAPED_IN_TEXT.search(markdown.decode("utf-8")):
            return _admission_refusal("document_text_has_doi_shaped_value", len(blob), audit)

        stored = store.put(blob, kind="pdf", tainted=False)
        origin = DocumentOrigin(
            kind="synthetic",
            document_id=manifest.document_id,
            statement=SYNTHETIC_DOCUMENT_STATEMENT,
            authored_by=authored_by,
        )
        outcome = AdmissionOutcome(pdf_sha256=stored, reason_code=None, byte_length=len(blob))
        inbox_job_id = _write_document_row(database, run_id=run_id, origin=origin, outcome=outcome)
        return replace(outcome, inbox_job_id=inbox_job_id)
    finally:
        spool.remove_job_dirs(admit_root, out_root, job_id)


@dataclass(frozen=True)
class DocumentServices:
    """The document lane's collaborators: the store, its audit writer and the run key.

    Deliberately **no** acquisition engine and no resolver client: the document lane reads no
    provider credential and makes no network call (the S73 credential posture).
    """

    database: Database
    audit: AuditWriter
    key: AuditKey
    store: ContentStore


@asynccontextmanager
async def open_document_services(config: LoadedConfig) -> AsyncIterator[DocumentServices]:
    """The production document-lane services: the store, lock and key, and no resolver client.

    ``open_ingest_services`` builds the acquisition engine and therefore demands both provider
    credentials; the document lane must not inherit that (IO-6). This builder opens the data
    directory, the engine lock, the state database, the audit key and one content store, and
    nothing else.
    """
    from martes.audit import provision_key
    from martes.state import acquire_engine_lock, prepare_data_directory

    with ExitStack() as stack:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory, wait_seconds=None))
        database = Database.open(directory)
        stack.callback(database.close)
        key = provision_key(Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir)
        audit = AuditWriter(database, key)
        yield DocumentServices(
            database=database,
            audit=audit,
            key=key,
            store=ContentStore(directory),
        )


def _admission_spool_roots(config: LoadedConfig) -> tuple[Path, Path]:
    """The document lane's spool roots: the mounted paths on ``container``, else under the data dir.

    ``container`` keeps the parser's mounted ``/spool/admit`` and ``/spool/out`` unchanged. On
    ``bare_host`` the spool is state the data directory guards (``martes.state.datadir``), so it is
    created under ``config.data_dir`` through ``prepare_data_directory`` (0700, no symlink, own
    owner) rather than hand-rolled: the helper creates one final component at a time, so the
    parent is made first and each level is judged like any other data subdirectory.
    """
    from martes.state import prepare_data_directory

    if config.profile == "container":
        return spool.SPOOL_ADMIT, spool.SPOOL_OUT
    spool_root = config.data_dir / "spool"
    admit_root = spool_root / "admit"
    out_root = spool_root / "out"
    for directory in (spool_root, admit_root, out_root):
        prepare_data_directory(directory)
    return admit_root, out_root


async def admit_document_from_config(
    path: str,
    manifest_path: str,
    authored_by: str,
    config: LoadedConfig,
    *,
    run_id: str | None = None,
) -> AdmissionOutcome:
    """Run one document admission (the call the CLI makes): one run row, one lane pass.

    The run is keyed on the operator's declaration, never on either path: a document admission
    has no URI or DOI request, and neither path may be echoed into a row.
    """
    chosen_id = run_id if run_id is not None else secrets.token_hex(8)
    async with open_document_services(config) as services:
        database = services.database
        # Resolve the spool before the run row: a root failure is a state fault for the CLI's
        # ``exit_code_for`` (exit 6), never a document refusal, and it leaves no dangling run.
        admit_root, out_root = _admission_spool_roots(config)
        ensure_runs(database)
        ensure_inbox_schema(database)
        with run_scope(chosen_id):
            raw = b"martes.document-admission/1\0" + authored_by.encode("utf-8", "surrogatepass")
            start_run(
                database,
                RunStart(
                    run_id=chosen_id,
                    mode="ingest",
                    started_at=format_ts(time.time()),
                    request_byte_length=len(raw),
                    request_keyed_hash=services.key.keyed_hash(raw),
                    key_id=services.key.key_id,
                ),
            )
            outcome = await admit_document(
                path,
                manifest_path,
                authored_by,
                run_id=chosen_id,
                database=database,
                store=services.store,
                audit=services.audit,
                admit_root=admit_root,
                out_root=out_root,
                profile=config.profile,
            )
            finish_run(
                database,
                chosen_id,
                status="failed" if outcome.refused else "complete",
                exit_code=6 if outcome.refused else 0,
            )
            return outcome


# ---- the wire pass (design §B.6.2, §B.6.3, §B.9.5) -------------------------------


def delete_publication_points(client: QdrantClient, publication_id: str) -> None:
    """Delete one publication's points from both collections (the failure path's Qdrant half).

    The store keeps no delete primitive of its own (S18's report records that the payload
    ``publication_id`` filter is the only handle), so the wire pass supplies this deleter to
    ``abandon_publication``. It is the same filter the store's own count uses: one field on
    ``publication_id``, applied to both collections, never a collection-wide drop.
    """
    selector = models.Filter(
        must=[
            models.FieldCondition(
                key="publication_id", match=models.MatchValue(value=publication_id)
            )
        ]
    )
    for collection in COLLECTIONS:
        # A failure before the qdrant stage leaves no collection at all; the sweep and the
        # synchronous failure path must both be safe against that, not only against an empty one.
        if not client.collection_exists(collection):
            continue
        client.delete(
            collection_name=collection,
            points_selector=models.FilterSelector(filter=selector),
            wait=True,
        )


class Embedder(Protocol):
    """The embedding role as the ``qdrant`` stage needs it: one text or one image, one vector."""

    async def embed_text(self, text: str, *, dimension: int | None = None) -> EmbeddingResult: ...

    async def embed_image(
        self, image: bytes, *, text: str | None = None, dimension: int | None = None
    ) -> EmbeddingResult: ...


@dataclass(frozen=True)
class PipelineServices:
    """The wire pass's collaborators: the stores, the model path, the meter and the deleter.

    ``meter`` is the run's ``SpendMeter``; the client that makes the calls must already carry
    it (``DaemonClient.start(meter=...)``), so the per-call split is recorded at its call site.
    ``delete_points`` is the failure path's Qdrant half; a run with no vector store passes
    ``None`` and no deletion is attempted.
    """

    database: Database
    store: ContentStore
    graph_store: GraphStore
    vectors: VectorStore
    embedder: Embedder
    chat: IngestionChat
    meter: SpendMeter | None = None
    delete_points: Callable[[str], None] | None = None
    audit: AuditWriter | None = None


@dataclass(frozen=True)
class PipelineOutcome:
    """One wired publication run: the final row, its stage rows, the result and its spend.

    ``result`` is the ``martes.ingest_result/1`` document (the stage rows and the per-stage
    split); ``document`` is the ``martes.result/2`` run document whose
    ``coverage.spend_used.total_usd`` is the same figure as ``sum(stage_spend.usd)`` and the
    meter's ``used``.
    """

    run_id: str
    publication: Publication
    stages: tuple[StageRow, ...]
    result: IngestResult
    document: MasterResultV2
    stage_spend: tuple[StageSpend, ...]
    provenance_drop_fraction: float | None

    @property
    def committed(self) -> bool:
        return self.publication.state == "committed"

    @property
    def failed_stage(self) -> StageRow | None:
        last = self.stages[-1] if self.stages else None
        return last if last is not None and last.state == "failed" else None


@dataclass
class _WireState:
    """The mutable facts one wired run accumulates; the stage machine passes the row onward."""

    publication: Publication
    inbox_job: InboxJob
    pdf_sha256: str | None = None
    parse_sha256: str | None = None
    markdown_sha256: str | None = None
    crop_count: int = 0
    visuals_sha256: str | None = None
    extraction: ExtractionOutcome | None = None
    vocabulary: OntologyOutcome | None = None
    graph: GraphOutcome | None = None
    claims: ClaimOutcome | None = None
    graph_claims: ClaimsGraphOutcome | None = None
    point_count: int = 0
    pipeline: MarkdownPipeline | None = None
    fault: BaseException | None = None

    def record_fault(self, fault: BaseException) -> None:
        """Remember a dependency fault the machine turned into a failed row.

        The row is what stops the machine; the exception is what tells the run row its exit
        class (``finish_failed`` reads the class, not the reason string), so it is kept rather
        than reduced to a reason code here.
        """
        self.fault = fault


def _vocabulary_record(state: _WireState) -> PaperVocabulary | None:
    """The vocabulary record the ``ontology`` stage delivered, or ``None`` when it has not run.

    The graph and claim stages consume it through their expander/append seams (V8); a wire run
    reaches them only after ``ontology`` succeeded, so ``None`` is the pre-vocabulary shape.
    """
    return state.vocabulary.vocabulary if state.vocabulary is not None else None


def _vocabulary_signal(
    state: _WireState, database: Database, publication_id: str
) -> IngestVocabulary | None:
    """The persisted vocabulary numbers as the result's signal (V11's in-process carrier).

    The four numbers are read back from the ``publications`` row — the same carrier V7 writes
    and ``doctor`` reads — so the in-process signal and the durable row cannot disagree. A run
    whose ``ontology`` stage never delivered has no vocabulary, so the signal stays ``None``
    rather than reporting the row's coalesced zeros; that keeps "the stage did not run"
    distinguishable from "it ran and found nothing".
    """
    if state.vocabulary is None:
        return None
    stats = read_vocabulary_stats(database, publication_id)
    if stats is None:
        return None
    return IngestVocabulary(
        term_count=stats.term_count,
        unmapped_count=stats.unmapped_count,
        conflicted_count=stats.conflicted_count,
        append_refused_count=stats.append_refused_count,
    )


class _AdmissionSink:
    """Receives the admission stage's outcome (the digest, or the refusal)."""

    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, outcome: AdmissionOutcome) -> None:
        self._state.pdf_sha256 = outcome.pdf_sha256


class _ParseSink:
    """Receives an ``ok`` parse's CAS artifact."""

    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, artifact: ParseArtifact) -> None:
        self._state.parse_sha256 = artifact.parse_sha256
        self._state.markdown_sha256 = artifact.markdown_sha256
        self._state.crop_count = artifact.crop_count
        # The optional document's digest is copied, not derived: the design declares and populates the
        # field on the artifact, and the carrier's job is to carry it to the wire pass.
        self._state.visuals_sha256 = artifact.visuals_sha256


class _ExtractionSink:
    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, outcome: ExtractionOutcome) -> None:
        self._state.extraction = outcome


class _VocabularySink:
    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, outcome: OntologyOutcome) -> None:
        self._state.vocabulary = outcome


class _GraphSink:
    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, outcome: GraphOutcome) -> None:
        self._state.graph = outcome


class _ClaimSink:
    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, outcome: ClaimOutcome) -> None:
        self._state.claims = outcome


class _ClaimsGraphSink:
    def __init__(self, state: _WireState) -> None:
        self._state = state

    def deliver(self, outcome: ClaimsGraphOutcome) -> None:
        self._state.graph_claims = outcome


def _failed_row(
    context: Publication,
    stage: StageName,
    started: float,
    clock: Callable[[], float],
    reason_code: str,
) -> StageRow:
    return StageRow(
        publication_id=context.publication_id,
        stage=stage,
        seq=STAGE_ORDER.index(stage) + 1,
        state="failed",
        reason_code=reason_code,
        duration_ms=max(0, int((clock() - started) * 1000)),
        started_at=_utc_timestamp(),
    )


def _advanced(publication: Publication, **changes: object) -> Publication:
    """The row with ``changes`` applied, re-validated by ``martes.publish/1``'s own rules."""
    values = publication.model_dump()
    values.update(changes)
    return Publication.model_validate(values)


def _wire_pipeline(
    state: _WireState,
    store: ContentStore,
    database: Database,
    transcriber: Transcriber | None,
    figures: Sequence[RenderedFigure] = (),
    renders: Sequence[PageRender] = (),
) -> MarkdownPipeline:
    """The two markdown stages' one pipeline, built from the parse stage's CAS artifact.

    The parse artifact's ``visuals_sha256`` — set only when the parser wrote a ``visuals.json``
    — is the source of both visual lists: the document is read from CAS once and
    the crop limb's figures and the transcription limb's page renders are built together through
    the one loader (:mod:`martes.markdown.visuals`). The caller's ``figures``/``renders``
    arguments are the **fallback** for a run whose parse carried no document; a CAS-loaded set
    never merges with them, so an entry the document does not name reaches neither limb.
    """
    if state.pipeline is not None:
        return state.pipeline
    if state.parse_sha256 is None or state.markdown_sha256 is None:
        raise ValueError("parse_artifact_absent")
    sidecar = Parse.from_untrusted_json(store.get(state.parse_sha256))
    body = store.get(state.markdown_sha256)
    crop_figures: Sequence[RenderedFigure] = figures
    page_renders: Sequence[PageRender] = renders
    if state.visuals_sha256 is not None:
        loaded = load_visuals(
            store.get(state.visuals_sha256),
            store,
            state.publication.publication_id,
            transcription_pages=pages_needing_transcription(sidecar),
        )
        crop_figures = loaded.figures
        page_renders = loaded.renders
    pipeline = MarkdownPipeline(
        sidecar=sidecar,
        body=body,
        store=store,
        database=database,
        figures=crop_figures,
        renders=page_renders,
        transcriber=transcriber,
    )
    state.pipeline = pipeline
    return pipeline


@dataclass(frozen=True)
class _TranscribeStage:
    """The ``transcribe`` stage, plus D2's dispute rule: a disputed page stops the body."""

    state: _WireState
    store: ContentStore
    database: Database
    transcriber: Transcriber | None = None
    figures: Sequence[RenderedFigure] = ()
    renders: Sequence[PageRender] = ()
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        try:
            pipeline = _wire_pipeline(
                self.state,
                self.store,
                self.database,
                self.transcriber,
                figures=self.figures,
                renders=self.renders,
            )
        except (KeyError, CasCorrupt, ContractInvalid, ValueError):
            return _failed_row(context, "transcribe", started, self.clock, "parse_invalid")
        row = await TranscribeStage(pipeline, clock=self.clock).run(context)
        if row.state != "ok":
            return row
        bundle = await pipeline.transcribe(row=self.state.inbox_job)
        disputed = tuple(
            outcome for outcome in bundle.outcomes if outcome.reconciliation.disputed
        )
        if not disputed:
            return row
        # D2: a disputed transcription is written to the review queue as ``disputed`` and is
        # excluded from the graph and the vector store. The stage fails, so the machine stops
        # before the markdown body is assembled and no sentence of the page reaches either store.
        for outcome in disputed:
            write_review(
                self.database,
                make_review_row(
                    publication_id=context.publication_id,
                    property_id="transcription",
                    reason_code="disputed",
                    member_count=1,
                    discriminator=outcome.page_id,
                ),
            )
        return StageRow(
            publication_id=context.publication_id,
            stage="transcribe",
            seq=STAGE_ORDER.index("transcribe") + 1,
            state="failed",
            reason_code="transcription_disputed",
            duration_ms=row.duration_ms,
            started_at=row.started_at,
        )


@dataclass(frozen=True)
class _MarkdownStage:
    """The ``markdown`` stage, plus the corrected sidecar the wire pass puts under ``parse``."""

    state: _WireState
    store: ContentStore
    database: Database
    transcriber: Transcriber | None = None
    figures: Sequence[RenderedFigure] = ()
    renders: Sequence[PageRender] = ()
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        try:
            pipeline = _wire_pipeline(
                self.state,
                self.store,
                self.database,
                self.transcriber,
                figures=self.figures,
                renders=self.renders,
            )
        except (KeyError, CasCorrupt, ContractInvalid, ValueError):
            return _failed_row(context, "markdown", started, self.clock, "parse_invalid")
        row = await MarkdownStage(pipeline, clock=self.clock).run(context)
        if row.state != "ok":
            return row
        # The core stage derived the corrected sidecar onto its assembly but does not write it;
        # the wire pass is where the ``parse`` CAS object lands, and the publication row takes
        # its digest and the body hash from the same assembly ``commit`` used.
        bundle = await pipeline.transcribe(row=self.state.inbox_job)
        try:
            assembly = pipeline.assemble(bundle)
            digest = self.store.put(
                assembly.corrected_sidecar.model_dump_json().encode("utf-8"),
                kind="parse",
                tainted=False,
            )
        except (KeyError, CasCorrupt, ContractInvalid, ValueError):
            return _failed_row(context, "markdown", started, self.clock, "parse_sidecar_unwritable")
        self.state.parse_sha256 = digest
        self.state.markdown_sha256 = assembly.corrected_sidecar.markdown_sha256
        self.state.crop_count = len(assembly.crops)
        return row


@dataclass(frozen=True)
class _ResolveStage:
    """The ``resolve`` stage: every resolved material becomes a confirmed identity row."""

    state: _WireState
    database: Database
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        outcome = self.state.extraction
        if outcome is None:
            return _failed_row(context, "resolve", started, self.clock, "extraction_absent")
        seen: set[str] = set()
        try:
            for item in outcome.extraction.items:
                if item.material_entity_id is None or item.material_key is None:
                    continue
                if item.material_entity_id in seen:
                    continue
                seen.add(item.material_entity_id)
                write_entity_identity(
                    self.database,
                    EntityIdentity(
                        entity_id=item.material_entity_id,
                        material_key=item.material_key,
                        model_assisted=False,
                        source_entity_ids=[],
                        rule_id=None,
                        rule_version=None,
                        evidence_ids=[],
                        review_status="confirmed",
                        prompt_id=None,
                        prompt_version=None,
                        model_tag=None,
                        created_at=_utc_timestamp(),
                    ),
                )
        except ValueError:
            return _failed_row(context, "resolve", started, self.clock, "entity_write_refused")
        return StageRow(
            publication_id=context.publication_id,
            stage="resolve",
            seq=STAGE_ORDER.index("resolve") + 1,
            state="ok",
            reason_code=None,
            duration_ms=max(0, int((self.clock() - started) * 1000)),
            started_at=_utc_timestamp(),
        )


@dataclass(frozen=True)
class _OntologyStage:
    """The ``ontology`` stage built against the extraction the ``extract`` stage delivered.

    The audit writer is the run's; a run without one cannot produce the ``vocabulary_digest``
    the audit row's ``row_hash`` is, so the stage refuses rather than writes an unaudited
    vocabulary.
    """

    state: _WireState
    chat: IngestionChat
    database: Database
    store: ContentStore
    audit: AuditWriter | None
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        outcome = self.state.extraction
        if outcome is None:
            return _failed_row(context, "ontology", started, self.clock, "extraction_absent")
        if self.audit is None:
            return _failed_row(context, "ontology", started, self.clock, "audit_unavailable")
        core = OntologyStage(
            chat=self.chat,
            database=self.database,
            store=self.store,
            audit=self.audit,
            extraction=outcome.extraction,
            sink=_VocabularySink(self.state),
            unit_equivalences=M3Profile.from_package().unit_equivalents,
            clock=self.clock,
        )
        return await core.run(context)


@dataclass(frozen=True)
class _GraphStage:
    """The ``graph`` stage built against the extraction the ``extract`` stage delivered."""

    state: _WireState
    store: ContentStore
    graph_store: GraphStore
    database: Database
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        outcome = self.state.extraction
        if outcome is None:
            return _failed_row(context, "graph", started, self.clock, "extraction_absent")
        vocabulary = _vocabulary_record(self.state)
        core = GraphStage(
            database=self.database,
            store=self.store,
            graph_store=self.graph_store,
            extraction=outcome.extraction,
            vocabulary=vocabulary,
            expand=partial(expand_graph, vocabulary=vocabulary),
            sink=_GraphSink(self.state),
            clock=self.clock,
        )
        return await core.run(context)


@dataclass(frozen=True)
class _ClaimsStage:
    """The ``claimify`` stage built against the extraction the ``extract`` stage delivered."""

    state: _WireState
    chat: IngestionChat
    database: Database
    store: ContentStore
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        outcome = self.state.extraction
        if outcome is None:
            return _failed_row(context, "claimify", started, self.clock, "extraction_absent")
        core = ClaimsStage(
            chat=self.chat,
            database=self.database,
            store=self.store,
            extraction=outcome.extraction,
            vocabulary=_vocabulary_record(self.state),
            sink=_ClaimSink(self.state),
            clock=self.clock,
        )
        return await core.run(context)


@dataclass(frozen=True)
class _ClaimsGraphStage:
    """The ``graph_claims`` stage built against the claim set ``claimify`` delivered."""

    state: _WireState
    store: ContentStore
    graph_store: GraphStore
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        claims = self.state.claims
        if claims is None:
            return _failed_row(context, "graph_claims", started, self.clock, "claims_absent")
        core = ClaimsGraphStage(
            store=self.store,
            graph_store=self.graph_store,
            publication_id=claims.publication_id,
            claims=claims.claims,
            publishable=claims.publishable,
            expand=partial(
                expand_claims,
                vocabulary=_vocabulary_record(self.state),
                claim_assertions=claims.claim_assertions,
            ),
            sink=_ClaimsGraphSink(self.state),
            clock=self.clock,
        )
        return await core.run(context)


@dataclass(frozen=True)
class _QdrantStage:
    """The ``qdrant`` stage: publishable claims and published crops, embedded and upserted."""

    state: _WireState
    database: Database
    store: ContentStore
    vectors: VectorStore
    embedder: Embedder
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        claims = self.state.claims
        graph = self.state.graph
        if claims is None:
            return _failed_row(context, "qdrant", started, self.clock, "claims_absent")
        if graph is None:
            return _failed_row(context, "qdrant", started, self.clock, "graph_absent")
        publishable = set(claims.publishable)
        crops = read_crops_for_publication(self.database, context.publication_id)
        pending: list[PendingPoint] = []
        try:
            for claim in claims.claims:
                if claim.claim_id not in publishable:
                    continue
                if claim.source.origin != "text":
                    return _failed_row(
                        context, "qdrant", started, self.clock, "claim_origin_not_vectorisable"
                    )
                embedding = await self.embedder.embed_text(claim.statement)
                pending.append(
                    PendingPoint(
                        point=_claim_point(claim, embedding, graph_iri=graph.graph_iri),
                        vector=embedding.vectors[0],
                    )
                )
            for crop in crops:
                try:
                    image = self.store.get(crop.image_sha256)
                except (KeyError, CasCorrupt):
                    return _failed_row(
                        context, "qdrant", started, self.clock, "crop_object_absent"
                    )
                embedding = await self.embedder.embed_image(image)
                pending.append(
                    PendingPoint(
                        point=_crop_point(crop, embedding, publication=context),
                        vector=embedding.vectors[0],
                    )
                )
            self.vectors.preflight()
            written = self.vectors.upsert(pending)
            self.vectors.assert_counts(
                publication_id=context.publication_id,
                claims=len(publishable),
                crops=len(crops),
            )
            for entry in pending:
                self.vectors.round_trip(entry.point)
        except (CollectionConfigMismatch, PointCountMismatch, PointGraphMismatch) as refusal:
            return _failed_row(context, "qdrant", started, self.clock, refusal.reason_code)
        except VectorStoreNotReady:
            return _failed_row(context, "qdrant", started, self.clock, "vector_store_not_ready")
        except ValidationFailed as failure:
            return _failed_row(context, "qdrant", started, self.clock, failure.reason_code)
        self.state.point_count = written
        return StageRow(
            publication_id=context.publication_id,
            stage="qdrant",
            seq=STAGE_ORDER.index("qdrant") + 1,
            state="ok",
            reason_code=None,
            duration_ms=max(0, int((self.clock() - started) * 1000)),
            started_at=_utc_timestamp(),
        )


def _checked_embedding(embedding: EmbeddingResult) -> None:
    """A returned embedding must be the measured dimension and one vector; never a guess."""
    if embedding.dimension != EMBEDDING_DIMENSION or len(embedding.vectors) != 1:
        raise ValidationFailed("embedding", "embedding_dimension_mismatch")


def _claim_point(claim: Claim, embedding: EmbeddingResult, *, graph_iri: str) -> VectorPoint:
    """One claim-text point: its graph node, its provenance and the embedding's identity.

    The point names the claim's own origin: a document-origin claim carries its ``document_id``
    and no DOI, a DOI claim the reverse — the same exclusion the ``martes.vector_point/1``
    contract and the claim contract both enforce.
    """
    _checked_embedding(embedding)
    return VectorPoint(
        kind="claim",
        graph_node_id=claim_iri(graph_iri, claim.claim_id),
        publication_id=claim.publication_id,
        publication_origin="doi" if claim.doi is not None else "document",
        doi=claim.doi,
        document_id=claim.document_id,
        page=claim.source.page,
        origin="text",
        claim_id=claim.claim_id,
        sentence_hash=claim.source.sentence_hash,
        span_id=claim.source.span_id,
        section=claim.source.section,
        claim_text_sha256=hashlib.sha256(claim.statement.encode("utf-8")).hexdigest(),
        prompt_id=claim.prompt_id,
        prompt_version=claim.prompt_version,
        model_tag=claim.model_tag,
        embedding_tag=embedding.model_tag,
        embedding_digest=contract_embedding_digest(embedding.model_digest),
        embedding_dim=EMBEDDING_DIMENSION,
        embedding_source="text",
    )


def _crop_point(crop: Crop, embedding: EmbeddingResult, *, publication: Publication) -> VectorPoint:
    """One crop-image point: its graph node and the closed crop payload.

    The point's origin is the publication's own: a document run's crop names its
    ``document_id`` and carries no DOI, exactly as the publication row it belongs to does.
    """
    _checked_embedding(embedding)
    document_origin = publication.document_origin
    return VectorPoint(
        kind="crop",
        graph_node_id=crop.graph_node_id,
        publication_id=crop.publication_id,
        publication_origin="doi" if publication.doi is not None else "document",
        doi=publication.doi,
        document_id=None if document_origin is None else document_origin.document_id,
        page=crop.page,
        origin="figure",
        crop_id=crop.crop_id,
        image_sha256=crop.image_sha256,
        caption_sha256=crop.caption_sha256,
        detector_version=crop.detector_version,
        embedding_tag=embedding.model_tag,
        embedding_digest=contract_embedding_digest(embedding.model_digest),
        embedding_dim=EMBEDDING_DIMENSION,
        embedding_source="image",
    )


@dataclass(frozen=True)
class _PublishedAdmissionStage:
    """The ``admission`` position for a publication already in CAS: confirm its bytes exist."""

    state: _WireState
    store: ContentStore
    clock: Callable[[], float] = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        digest = self.state.inbox_job.sha256
        if not self.store.has(digest):
            return _failed_row(
                context, "admission", started, self.clock, "admission_content_absent"
            )
        self.state.pdf_sha256 = digest
        return StageRow(
            publication_id=context.publication_id,
            stage="admission",
            seq=STAGE_ORDER.index("admission") + 1,
            state="ok",
            reason_code=None,
            duration_ms=max(0, int((self.clock() - started) * 1000)),
            started_at=_utc_timestamp(),
        )


class _PipelineRecord:
    """The stage machine's record hook: write the stage row and advance the publication row.

    The rows the core stages deliver through their sinks are the facts that advance the row;
    this class owns none of them. A failed row enters the synchronous failure path
    (``abandon_publication``) in the same process, so no partial publish survives.
    """

    def __init__(
        self,
        *,
        state: _WireState,
        database: Database,
        graph_store: GraphStore,
        delete_points: Callable[[str], None] | None,
    ) -> None:
        self._state = state
        self._database = database
        self._graph_store = graph_store
        self._delete_points = delete_points
        # A publication can be re-run (the same id reached a later stage in an earlier run). The
        # stage table is keyed by (publication, stage) with no run column, so a row this run never
        # reaches would otherwise be read as this run's outcome (FU-M3-121).
        clear_stages_for_publication(database, state.publication.publication_id)

    def __call__(self, row: StageRow) -> None:
        write_stage(self._database, row)
        publication_id = self._state.publication.publication_id
        if row.state == "failed":
            abandon_publication(
                self._database,
                self._graph_store,
                publication_id,
                stage=row.stage,
                reason_code=row.reason_code or "stage_failed",
                delete_points=self._delete_points,
            )
            self._state.publication = read_publication(self._database, publication_id) or (
                self._state.publication
            )
            return
        self._state.publication = self._advance(row)
        if row.stage == "publish":
            # ``PublishStage`` wrote the committed row itself; a write of the in-memory row
            # would move it back to ``vectors_written``.
            self._state.publication = read_publication(self._database, publication_id) or (
                self._state.publication
            )
            return
        write_publication(self._database, self._state.publication)

    def _advance(self, row: StageRow) -> Publication:
        publication = self._state.publication
        now = _utc_timestamp()
        if row.stage == "admission" and self._state.pdf_sha256 is not None:
            return _advanced(publication, pdf_sha256=self._state.pdf_sha256)
        if row.stage == "parse" and self._state.parse_sha256 is not None:
            return _advanced(
                publication,
                parse_sha256=self._state.parse_sha256,
                markdown_sha256=self._state.markdown_sha256,
                crop_count=self._state.crop_count,
            )
        if row.stage == "markdown" and self._state.parse_sha256 is not None:
            return _advanced(
                publication,
                parse_sha256=self._state.parse_sha256,
                markdown_sha256=self._state.markdown_sha256,
                crop_count=self._state.crop_count,
            )
        if row.stage == "extract" and row.state == "ok" and self._state.extraction is not None:
            # The delivered count is written here, on the extract row itself, so a later stage's
            # failure leaves it readable on the abandoned row (FU-M3-105).
            return _advanced(
                publication,
                value_count=len(asserted_items(self._state.extraction.extraction)),
            )
        if row.stage == "graph" and self._state.graph is not None:
            graph = self._state.graph
            return _advanced(
                publication,
                state="graph_written",
                graph_iri=graph.graph_iri,
                jsonld_sha256=graph.jsonld_sha256,
                ontology_version=ONTOLOGY_VERSION,
                value_count=graph.value_count,
                crop_count=graph.crop_count,
                committed_at=now,
            )
        if row.stage == "graph_claims" and self._state.graph_claims is not None:
            return _advanced(
                publication,
                state="claims_written",
                claim_count=self._state.graph_claims.claim_count,
                committed_at=now,
            )
        if row.stage == "qdrant" and row.state == "ok":
            return _advanced(
                publication,
                state="vectors_written",
                point_count=self._state.point_count,
                committed_at=now,
            )
        return publication


def _ensure_pipeline_schemas(database: Database) -> None:
    """Create every M3 component the wired run writes (idempotent)."""
    ensure_runs(database)
    ensure_evidence_schema(database)
    ensure_inbox_schema(database)
    ensure_publication_schema(database)
    ensure_stage_schema(database)
    ensure_crop_schema(database)
    ensure_review_schema(database)
    ensure_entity_merge_schema(database)
    ensure_stage_spend_schema(database)
    ensure_term_occurrence_schema(database)


def _staged_publication(inbox_job: InboxJob, publication_id: str) -> Publication:
    """The staged row for one inbox job, naming the job's own origin.

    A document job's row carries no DOI and its four-field ``document_origin``; a DOI job's row
    carries its DOI and no origin. ``martes.publish/1`` refuses any other combination, so a
    document run's row can never carry a fabricated DOI to satisfy a DOI-shaped slot.
    """
    return Publication(
        publication_id=publication_id,
        doi=inbox_job.doi,
        document_origin=inbox_job.document_origin,
        inbox_job_id=inbox_job.job_id,
        pdf_sha256=inbox_job.sha256,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at=_utc_timestamp(),
        committed_at=None,
    )


def _pipeline_versions() -> Versions:
    registry = package_registry()
    return Versions(
        package=package_version(),
        registry=registry_tree_sha256(),
        registry_version=registry.registry_version,
        ontology="absent",
        prompts=[],
        daemon_version=None,
        models=[],
    )


def _spend_rows(
    entries: Sequence[SpendEntry], *, run_id: str, publication_id: str
) -> list[StageSpendRow]:
    """One ``stage_spend`` row per metered call, in billing order, from the meter's own entries."""
    now = _utc_timestamp()
    return [
        StageSpendRow(
            run_id=run_id,
            publication_id=publication_id,
            stage=entry.stage,
            call_kind=entry.call_kind,
            model_tag=entry.model_tag,
            input_tokens=entry.input_tokens,
            output_tokens=entry.output_tokens,
            usd=entry.usd,
            created_at=now,
        )
        for entry in entries
    ]


@dataclass(frozen=True)
class _StageSpendWriter:
    """Persist one metered entry at its own call site, so a raised run keeps the spend it made.

    ``DaemonClient._record_spend`` calls its sink as each call is billed; wiring this writer
    there means a dependency fault that ends the run still leaves the run's ``stage_spend`` rows
    behind, and ``sum(stage_spend.usd) == meter.used`` stays measurable on a failing run.
    """

    database: Database
    run_id: str
    publication_id: str

    def __call__(self, entry: SpendEntry) -> None:
        write_stage_spend(
            self.database,
            _spend_rows((entry,), run_id=self.run_id, publication_id=self.publication_id),
        )


def _spend_attacher(
    services: PipelineServices,
) -> Callable[[Callable[[SpendEntry], None] | None], None] | None:
    """The chat client's call-site sink hook, when it has one (the real client does)."""
    attach = getattr(services.chat, "set_spend_sink", None)
    return attach if callable(attach) else None


def _age_seconds(staged_at: str) -> int:
    """The uncommitted age, clamped at zero (design §B.9.5's clock rule)."""
    try:
        when = calendar.timegm(time.strptime(staged_at, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return 0
    return max(0, int(time.time() - when))


def _drop_fraction(outcome: ExtractionOutcome | None) -> float | None:
    if outcome is None:
        return None
    dropped = len(outcome.dropped)
    total = len(outcome.extraction.items) + dropped
    return None if total == 0 else dropped / total


def _close_run_for_outcome(
    database: Database,
    run_id: str,
    *,
    publication: Publication,
    failed: StageRow | None,
    fault: BaseException | None,
) -> None:
    """Close the run row exactly once for the terminal outcome ``run_pipeline`` reached (S37).

    The run closes for **every** outcome the pipeline returns, not only the ones that raised:
    a committed publication is ``(complete, 0)``; a recorded fault keeps ``finish_failed``'s
    class-derived close; a **returned** failed stage row with no fault maps its ``reason_code``
    through the total table (:data:`martes.orchestrate.failure.REASON_EXIT_CODES`) and is closed
    with ``finish_run``. Leaving the close to callers is what left a returned
    ``typed_output_failed`` row ``running`` (S20d, run ``92a7ba842debff54``).

    No outcome is silently dropped: a row with no reason, a reason outside the table, or a run
    that is neither committed nor failed nor faulted is an internal inconsistency — logged and
    raised, never reported as a success and never left ``running`` without a record.
    """
    if publication.state == "committed":
        finish_run(database, run_id, status="complete", exit_code=0)
        return
    if fault is not None:
        finish_failed(database, run_id, fault)
        return
    reason = None if failed is None else failed.reason_code
    exit_code = exit_for_reason(reason)
    status = None if exit_code is None else status_for_exit(exit_code)
    if exit_code is None or status is None:
        # ``run_left_running`` is the registered event for a terminal outcome the run row cannot
        # hold; the raise below carries the specific reason. A new event name would be refused
        # by the registry's ``finalize`` and is a platform concern, not this module's.
        _log.error("run_left_running", reason_code=reason or "internal_error")
        raise RuntimeError(f"run_row_unclosed: reason {reason!r} names no run-row outcome")
    finish_run(database, run_id, status=status, exit_code=exit_code)


async def run_pipeline(
    *,
    services: PipelineServices,
    inbox_job: InboxJob,
    run_id: str,
    gate_pass: GatePass | DocumentPass,
    publication_id: str | None = None,
    path: str | None = None,
    figures: Sequence[RenderedFigure] = (),
    renders: Sequence[PageRender] = (),
    transcriber: Transcriber | None = None,
    admit_root: Path = spool.SPOOL_ADMIT,
    out_root: Path = spool.SPOOL_OUT,
    poll_interval_s: float = spool.POLL_INTERVAL_S,
    deadline_s: float = spool.ENGINE_DEADLINE_S,
    profile: str | None = None,
) -> PipelineOutcome:
    """Wire every stage in pipeline order for one publication and return the run's outcome.

    ``gate_pass`` is the run's admitted pass: a ``GatePass`` for a DOI row, a ``DocumentPass``
    for a document row. The parameter keeps its historical name (renaming it would invalidate the
    eight historical evidence instruments that are records of past runs); it now admits two kinds.

    The publication row is created ``staged`` (or resumed from a non-committed row) and advanced
    by the stage machine's record hook. The stages run under ``pass_scope`` so the ingestion
    calls see the run's own pass. A stage that fails enters the synchronous failure path: its
    graph is dropped, the publication's points are deleted and the row is ``abandoned`` — no
    partial publish outlives the run. The stage rows, the per-stage split and the run document
    are the outcome; the meter's entries are written as ``stage_spend`` rows in billing order.

    The startup sweep runs here, before this run stages anything: a process that died mid-publish
    is repaired on the next start rather than left for a caller to remember. An uncommitted row
    from a prior attempt at the same publication is therefore swept too and restarts from
    admission; its partial graph and points are cleared first, so nothing partial is inherited.

    **The run row is closed here (S37).** For every outcome this function returns — committed,
    a recorded fault, or a returned failed stage row — it finishes the run row exactly once
    (``finish_run`` or ``finish_failed``). Callers therefore never call ``finish_run`` after
    ``run_pipeline`` returns; doing so raises ``RunTransitionRefused`` against the closed row.
    """
    database = services.database
    # The first act (S88): the pass must match the row's kind before any database work, so a
    # mis-wired pass refuses before ``_ensure_pipeline_schemas`` and the sweep. A refusal closes
    # the run row explicitly here (the check sits before the ``try`` that wraps ``machine.run``),
    # then raises. A present-but-malformed origin still means "a document-shaped row" and names
    # ``document_pass_required``; ``document_pass_row_not_document`` is the issuer's own code.
    admitted = admitted_pass_for_row(gate_pass, inbox_job)
    if admitted is None:
        refusal = DocumentPassRefused(
            "document_pass_required"
            if inbox_job.document_origin is not None
            else "gate_pass_required"
        )
        finish_failed(database, run_id, refusal)
        raise refusal
    _ensure_pipeline_schemas(database)
    sweep_publications(services)
    if publication_id is not None:
        chosen_id = publication_id
    elif inbox_job.document_origin is not None:
        # A document run's publication id derives from its ``document_id`` through the one
        # derivation S66 owns — never from a DOI and never a second, hand-rolled rule.
        chosen_id = publication_id_for_document(inbox_job.document_origin.document_id)
    else:
        chosen_id = publication_id_for_doi(inbox_job.doi)
    existing = read_publication(database, chosen_id)
    if existing is not None:
        if existing.state == "committed":
            raise ValueError("publication_already_committed")
        if existing.inbox_job_id != inbox_job.job_id:
            raise ValueError("publication_identity_mismatch")
        publication = _staged_publication(inbox_job, chosen_id)
    else:
        publication = _staged_publication(inbox_job, chosen_id)
    write_publication(database, publication)

    state = _WireState(publication=publication, inbox_job=inbox_job)
    # The per-call split is persisted as each metered call is billed, so a run that ends on a
    # dependency fault still leaves its spend rows behind (the batch write below is then skipped).
    attacher = _spend_attacher(services)
    spend_at_call_site = attacher is not None and services.meter is not None
    if attacher is not None and spend_at_call_site:
        attacher(_StageSpendWriter(database=database, run_id=run_id, publication_id=chosen_id))
    if path is not None:
        admission: Stage = AdmissionStage(
            store=services.store,
            profile=profile,
            path=path,
            record=doi_admission(database, inbox_job.doi),
            audit=services.audit,
            admit_root=admit_root,
            out_root=out_root,
            poll_interval_s=poll_interval_s,
            deadline_s=deadline_s,
            sink=_AdmissionSink(state),
        )
    else:
        admission = _PublishedAdmissionStage(state=state, store=services.store)
    stages: dict[str, Stage] = {
        "admission": admission,
        "parse": ParseStage(
            store=services.store,
            admit_root=admit_root,
            out_root=out_root,
            poll_interval_s=poll_interval_s,
            deadline_s=deadline_s,
            profile=profile,
            sink=_ParseSink(state),
        ),
        "transcribe": _TranscribeStage(
            state=state,
            store=services.store,
            database=database,
            transcriber=transcriber,
            figures=figures,
            renders=renders,
        ),
        "markdown": _MarkdownStage(
            state=state,
            store=services.store,
            database=database,
            transcriber=transcriber,
            figures=figures,
            renders=renders,
        ),
        "extract": ExtractionStage(
            chat=services.chat,
            database=database,
            store=services.store,
            sink=_ExtractionSink(state),
        ),
        "ontology": _OntologyStage(
            state=state,
            chat=services.chat,
            database=database,
            store=services.store,
            audit=services.audit,
        ),
        "resolve": _ResolveStage(state=state, database=database),
        "graph": _GraphStage(
            state=state,
            store=services.store,
            graph_store=services.graph_store,
            database=database,
        ),
        "claimify": _ClaimsStage(
            state=state, chat=services.chat, database=database, store=services.store
        ),
        "graph_claims": _ClaimsGraphStage(
            state=state, store=services.store, graph_store=services.graph_store
        ),
        "qdrant": _QdrantStage(
            state=state,
            database=database,
            store=services.store,
            vectors=services.vectors,
            embedder=services.embedder,
        ),
        "publish": PublishStage(database=database, graph_store=services.graph_store),
    }
    machine = StageMachine(
        stages,
        record=_PipelineRecord(
            state=state,
            database=database,
            graph_store=services.graph_store,
            delete_points=services.delete_points,
        ),
        context_for=lambda: state.publication,
        on_stage_fault=lambda _stage, fault: state.record_fault(fault),
    )
    try:
        with pass_scope(admitted):
            run = await machine.run(publication)
    except BaseException as exc:
        # An exception the machine did not turn into a row still must not leave the run row
        # saying ``running`` after the process exits.
        finish_failed(database, run_id, exc)
        raise
    finally:
        if attacher is not None and spend_at_call_site:
            attacher(None)

    final = read_publication(database, chosen_id) or state.publication
    # The single closer (S37): the run is finished here for every outcome this pipeline
    # returns. A fault the machine turned into a failed row keeps its class-derived close; a
    # returned failed row with no fault closes from its own reason code, so a caller never has
    # to finish the row and can never inherit a ``running`` one.
    _close_run_for_outcome(
        database,
        run_id,
        publication=final,
        failed=run.failed,
        fault=state.fault,
    )
    entries = () if services.meter is None else services.meter.entries
    if not spend_at_call_site and services.meter is not None and entries:
        write_stage_spend(database, _spend_rows(entries, run_id=run_id, publication_id=chosen_id))
    totals = () if services.meter is None else services.meter.stage_totals()
    used = 0.0 if services.meter is None else services.meter.used
    spend_used = build_spend_used(cloud_helpers_usd=used, search_requests_usd=0.0)
    document_origin = inbox_job.document_origin
    if document_origin is None:
        coverage = build_coverage(
            dispositions=[(inbox_job.doi, "inbox_job_created")],
            status="complete" if final.state == "committed" else "incomplete",
            spend_used=spend_used,
        )
        result_sources: list[SourceRef] = _sources()
    else:
        # A document run's result names its one synthetic source and disposes its one document;
        # it carries no DOI disposition because the run is not DOI-keyed (``martes.result/2``).
        # The coverage is built through the contract itself, so ``documents``' ``max_length 1``
        # refuses a second disposition rather than trusting this call site to keep it at one.
        coverage = Coverage(
            status="complete" if final.state == "committed" else "incomplete",
            pending_dois=[],
            documents=[
                DocumentDisposition(
                    document_id=document_origin.document_id, state="document_admitted"
                )
            ],
            gaps=[],
            spend_used=spend_used,
        )
        result_sources = [SourceRef(provider="synthetic_document")]
    document = build_master_result_v2(
        run_id=run_id,
        mode="ingest",
        sources=result_sources,
        versions=_pipeline_versions(),
        coverage=coverage,
        candidates=None,
        acquisition_rows=[],
    )
    drop_fraction = _drop_fraction(state.extraction)
    result = IngestResult(
        run_id=run_id,
        publication_id=chosen_id,
        stages=list(run.rows),
        stage_spend=list(totals) or None,
        signals=IngestSignals(
            provenance_drop_fraction=drop_fraction,
            publish_abandoned_count=1 if final.state == "abandoned" else 0,
            publish_uncommitted_age_seconds=(
                0
                if final.state in ("committed", "failed", "abandoned")
                else _age_seconds(final.staged_at)
            ),
            vocabulary=_vocabulary_signal(state, database, chosen_id),
        ),
    )
    return PipelineOutcome(
        run_id=run_id,
        publication=final,
        stages=run.rows,
        result=result,
        document=document,
        stage_spend=totals,
        provenance_drop_fraction=drop_fraction,
    )


def sweep_publications(services: PipelineServices) -> SweepResult:
    """The startup sweep over every publication row and graph (idempotent; the SIGKILL case)."""
    return sweep(
        services.database,
        services.graph_store,
        delete_points=services.delete_points,
    )

"""The C-19 research stage (design C-19; the D2 research run).

``run_research`` is the M2 research run: one run row at mode ``triage``, the same bind check,
startup probe and classifier gate a triage run uses, the interpret and database-fetch stages of
C-19, then the research arm — research planning → three minted helper children per researched
property → accepted briefs → the nominated DOI set → acquisition per nominated DOI — and
finally the ``martes.result/2`` assembly whose ``coverage`` is the D2 report. The collaborators
are the caller's (``ResearchServices``): the composition does not change for research (C-25),
so no existing command or module is reshaped.

* **Degradation (D2).** A search-provider **fault** (5xx, timeout, connection
  failure, or a ``429`` that persists past the bounded backoff) ends the helper arm: the kind
  ``search_provider_unavailable`` enters ``coverage.gaps[]`` and the run **exits 0** with what
  it already holds. The denominator is the nominated set; a fault truncates that set, never a
  disposition inside it, and the truncated nomination is told by ``status`` (``incomplete``),
  never by inventing a DOI. An **auth failure** (401/403, a status the service documents as a
  credential rejection such as Brave's 422, or an absent/invalid key) is
  ``DependencyAuthFailed("search")`` and is **not** a coverage gap: the run fails loudly,
  exit 3. A web-zone refusal inside a helper is a **dropped URL** (the run exits 0), so the
  child that hit it ends without a brief and the run continues — the zone transport has already
  written its own audit row. A DOI/OA service fault during acquisition,
  and a scholarly-service fault, are loud run failures, exit 3.
* **Spend (D5).** The cap is checked before each remote call; the search meter checks the next
  dispatch before it is sent and bills one dispatched request at list price whatever its
  outcome (D15 §4 counts conservatively; the provider's free credit is never netted). Crossing
  the cap is ``SpendCapReached``, exit 7, with the run row, the audit rows and any brief rows
  written so far persisted. The result's ``spend_used`` is the disaggregated report: cloud
  helper tokens, search requests at the price table's unit, and OpenAlex USD read from the
  acquisition client's accumulated per-request cost header (``services.acquire.openalex_usd``;
  a run whose only OpenAlex calls are singleton lookups reporting no cost stays at zero — no
  ``martes.price-table/3`` unit and no conversion constant is involved).
* **Helper children.** ``mint_children`` (S-94) mints exactly three specs per planned property,
  one per registered template; the eval guard refuses helper tools in an eval run before
  anything is minted. Each child runs as one harness child over its model seam: the registered
  template's martes-written text as the instructions, the three helper tools over the run's
  ``HelperRunState``, the code-owned caps, and the ``Brief`` typed output accepted by
  ``accept_brief`` (sourced DOIs, no pointer text, one S-96 brief row). The helper calls ride
  the run's ``GatePass``.
* **Records.** No sink carries request text, provider result text or a helper query term. The
  M2 stage events this module emits are the S-87 registry's ``research_plan`` and ``brief``
  stages and the per-dispatch ``spend_search`` stage; the helper-call lines are the S-94 tools'
  own, and the interpret and fetch stages keep their M1 C-19 names because they are those
  stages.
* **Coverage of a search fault.** A fault prevents nomination, so no DOI carries the gap
  (a DOI that was never nominated never enters the set). ``build_coverage``
  therefore records the kind with its disposition count (zero) and the run's ``status`` says
  ``incomplete`` — the kind is reported, and no disposition is invented.

**Disclosed seams (both lie outside this module).**

1. *The research prompt role has no C-06 binding.* The prompt registry registers the planning,
   angle and brief templates with role ``research`` (S-89), but ``ROLE_SPECS`` has no
   ``research`` role, and ``DaemonClient._prompt_for`` refuses a prompt whose role differs
   from the binding's. Every model call this module makes therefore uses the ``helpers``
   remote role (the research class's own) and is refused today with
   ``LlmPathRefused("prompt_role_mismatch")``; the fix is one role-mapping condition in
   ``martes/llm/client.py``, a file outside this module.
2. *The M0 content binding admits the first tool return (closed by S-99y).* S-28-01 admitted a
   tool return only as a bounded scalar or one of pydantic-ai's fixed acknowledgements, so the
   first tool return of a live helper loop — the JSON pointer list the S-94 flows return — was
   refused with ``pass_content_tool_return``. The check was widened:
   a child's pass now carries each helper tool's shipped return shape
   (``contracts.research.tool_return.*``), and a bounded JSON value of that closed shape is
   admitted. Offline nothing here exercises the binding (the tests' model seam is not it): the
   loop, caps, audit rows, briefs, brief rows and coverage are exercised directly; the live
   evidence is the ``S-99c`` re-run.
3. *The acquisition sub-stage events are S-95's.* ``doi_verify``, ``oa_resolve``,
   ``acquire_fetch``, ``cas_write`` and ``inbox_job`` are stages inside
   ``AcquisitionEngine.acquire``; this module owns the call, not the stages, and
   ``martes/acquire/engine.py`` is outside this step's outputs. They are recorded as unwired
   here rather than fabricated around the one call.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from contextlib import ExitStack, asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, Protocol, cast, runtime_checkable

from pydantic_ai import Agent
from pydantic_ai.capabilities import Instrumentation
from pydantic_ai.exceptions import UnexpectedModelBehavior, UsageLimitExceeded
from pydantic_ai.models import Model
from pydantic_ai.models.instrumented import InstrumentationSettings
from pydantic_ai.usage import UsageLimits

from martes.acquire import AcquireRefused, AcquireResolutionError
from martes.agents.helpers.audit import failure_reason_of
from martes.agents.helpers.briefs import accept_brief
from martes.agents.helpers.errors import HelperRefused, MintingRefused
from martes.agents.helpers.limits import ChildLimits
from martes.agents.helpers.mint import ChildSpec, mint_children
from martes.agents.helpers.runtime import HelperRunState
from martes.agents.helpers.scholarly import ScholarlyWorksClient
from martes.agents.helpers.templates import (
    RegisteredTemplate,
    plan_templates,
    registered_templates,
)
from martes.agents.helpers.tools import build_child_tools
from martes.audit import AuditKey, AuditWriter
from martes.config import LoadedConfig
from martes.contracts import Brief, HelperQuery, RequestDerived, ResearchPlan
from martes.contracts._base import ContractInvalid
from martes.contracts.query_spec import QuerySpec
from martes.contracts.result import ModelVersion, PromptVersion, SourceRef, Versions
from martes.contracts.result_v2 import MasterResultV2, SpendUsed, TerminalState
from martes.egress import (
    DependencyAuthFailed,
    DependencyError,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    RobotsHook,
    pass_scope,
)
from martes.egress.services import BraveSearchClient, SearchResults
from martes.evidence import EvidenceSnapshot, FetchOutcome, freeze_snapshot
from martes.fixtures.loader import ShippedFixture, package_fixture_manifest
from martes.llm import OUTPUT_RETRIES, GatePass, OutputMode, TypedOutputFailed
from martes.llm.listen import read_listen_addresses
from martes.llm.model import LedgeredModel, output_spec
from martes.llm.prompts import PromptTemplate
from martes.llm.roles import RoleBinding, normalize_digest
from martes.obs import counter, get_logger, run_scope, span
from martes.obs.context import stage_context
from martes.obs.records import format_ts
from martes.obs.startup_probe import StartupProbeSettings, probe_settings_of, run_startup_probe
from martes.orchestrate.assemble import interpret_input
from martes.orchestrate.bind import ListenObserver, bind_error, check_daemon_bind
from martes.orchestrate.failure import failure_of
from martes.orchestrate.ingest import (
    ROBOTS_MAX_WAIT_SECONDS,
    Acquisition,
    build_acquisition,
    contact_address,
)
from martes.orchestrate.run_support import POLICY_REFUSED_GAP, finish_failed, package_version
from martes.orchestrate.settings import TriageSettings, resolve_preset
from martes.orchestrate.spend import SpendMeter
from martes.orchestrate.triage import Fetcher, TriageDaemon
from martes.policy import PolicyData, PolicyGate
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
    ensure_brief_outcome_schema,
    ensure_brief_schema,
    ensure_evidence_schema,
    ensure_inbox_schema,
    ensure_runs,
    finish_run,
    set_daemon_bind_check,
    set_query_spec,
    start_run,
    write_brief_outcome,
)
from martes.state.reports import TERMINAL_STATES, write_result_digest
from martes.state.runs import RunStatus
from martes.tools import HELPER_TOOL_NAMES

__all__ = [
    "HELPERS_ROLE",
    "INTERPRET_PROMPT",
    "MARTES_ROLE",
    "RESEARCH_ANGLE_INPUT",
    "RESEARCH_PLAN_INPUT",
    "RESEARCH_PLAN_PROMPT",
    "ROBOTS_MAX_WAIT_SECONDS",
    "ChildModel",
    "ChildModelFactory",
    "MeteredSearch",
    "ResearchDaemon",
    "ResearchOutcome",
    "ResearchServices",
    "open_research_services",
    "research_from_config",
    "run_research",
]

INTERPRET_PROMPT: Final = "martes.prompt.query_spec"
RESEARCH_PLAN_PROMPT: Final = "martes.prompt.research_plan"
MARTES_ROLE: Final = "martes"
# The research remote role: the C-06 remote role of the research class and zone. The prompt
# registry's own role name is ``research``; see the module docstring's first disclosed seam.
HELPERS_ROLE: Final = "helpers"
RESEARCH_PLAN_INPUT: Final = "martes.prompt_input.research_plan/0"
RESEARCH_ANGLE_INPUT: Final = "martes.prompt_input.research_angle/0"
# The bounded backoff of a rate-limited search dispatch (the fault family's 429 clause): two
# further attempts, then the fault. Every attempt that dispatches bills one unit.
SEARCH_RETRIES: Final = 2
SEARCH_BACKOFF_SECONDS: Final = (0.25, 0.5)
_FORMULA_ELEMENT: Final = re.compile(r"[A-Z][a-z]?")
_EVIDENCE_IDS_MAX: Final = 64
_log = get_logger("martes.orchestrate")


class ResearchDaemon(TriageDaemon, Protocol):
    """What a research run needs of C-06: the triage daemon and the model seam.

    ``remote_model`` is C-06's own entry point for agents the engine composes itself (harness
    children; PT-6): the checked, ledgered model of one remote role and prompt.
    """

    def remote_model(self, role: str, prompt_id: str) -> Any: ...


class ChildModel(Protocol):
    """The model of one helper child: a pydantic-ai model that carries the prompt it was bound
    to and the role binding whose tag bills its tokens."""

    @property
    def model(self) -> Model: ...

    @property
    def prompt(self) -> PromptTemplate: ...

    @property
    def binding(self) -> RoleBinding: ...

    @property
    def output_mode(self) -> OutputMode: ...


ChildModelFactory = Callable[[ResearchDaemon, RegisteredTemplate], ChildModel]


@runtime_checkable
class _SettlingChildModel(Protocol):
    """A child model that sums its own per-request usage (the production ``LedgeredModel``).

    The production child settles idempotently at the child boundary; an offline child seam
    that does not sum its own usage falls back to the run total the harness reported.
    """

    def settle_usage(self) -> tuple[int, int] | None: ...


@dataclass(frozen=True)
class ResearchServices:
    """The collaborators of one research run, built by the caller.

    ``open_daemon`` is called after the bind check, so a refused bind opens nothing. The
    search, scholarly and acquisition objects are the run's own (the caller opens and closes
    them); ``policy`` and ``robots`` are the run's one egress policy and robots decision, so
    every web and acquire hop shares one cache and one pacing budget.
    """

    database: Database
    audit: AuditWriter
    key: AuditKey
    fetcher: Fetcher
    open_daemon: Callable[[], Awaitable[ResearchDaemon]]
    braves: BraveSearchClient
    scholarly: ScholarlyWorksClient
    acquire: Acquisition
    policy: EgressPolicy
    robots: RobotsHook
    child_model: ChildModelFactory
    observe_listeners: ListenObserver = read_listen_addresses
    policy_data: PolicyData | None = None


@dataclass(frozen=True)
class ResearchOutcome:
    """A finished research run: the ``martes.result/2`` document and its file text.

    ``exit_code`` is 0 for a run whose nominated set is fully disposed — including a run the
    search-provider fault truncated (``search_fault`` is then true and the coverage status is
    ``incomplete``). The named errors (``DependencyAuthFailed`` included) leave as exceptions
    after the run row is finished. ``spend_used`` is readable on the result's coverage.
    """

    run_id: str
    exit_code: int
    status: RunStatus
    result: MasterResultV2
    master_hash: str
    result_json: str
    nominated: tuple[str, ...]
    search_fault: bool


@dataclass(slots=True)
class MeteredSearch:
    """The S-93 search client wrapped by the run's spend meter (S-96's per-request unit).

    One dispatched request bills exactly once at list price, whether it succeeds, fails or is
    rate-limited (D15 §4 counts conservatively; no free credit is netted). A ``429`` is retried
    within the bounded backoff; the final ``DependencyRateLimited`` and every other
    ``DependencyError`` (a ``DependencyUnavailable``: 5xx, timeout, connection failure; a
    ``DependencyAuthFailed``: a refused credential) propagate unchanged to the caller. An auth
    failure is not a search fault: the run fails loudly (exit 3). Successful results' title and
    snippet texts are appended to the in-memory pointer list — run state only,
    held for the brief's verbatim-pointer refusal check, never persisted.
    """

    braves: BraveSearchClient
    meter: SpendMeter
    pointer_texts: list[str] = field(default_factory=list)
    spent: float = 0.0
    retries: int = SEARCH_RETRIES
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep

    async def search(self, query: HelperQuery, *, count: int, offset: int = 0) -> SearchResults:
        attempt = 0
        while True:
            self.meter.check_request()
            try:
                with _stage("spend_search"):
                    results = await self.braves.search(query, count=count, offset=offset)
            except DependencyRateLimited:
                self._bill_request()
                if attempt < self.retries and attempt < len(SEARCH_BACKOFF_SECONDS):
                    await self.sleep(SEARCH_BACKOFF_SECONDS[attempt])
                    attempt += 1
                    continue
                raise
            except DependencyError:
                self._bill_request()
                raise
            self._bill_request()
            for result in results.results:
                if result.title is not None:
                    self.pointer_texts.append(str(result.title))
                if result.snippet is not None:
                    self.pointer_texts.append(str(result.snippet))
            return results

    def _bill_request(self) -> None:
        """Bill one dispatched request and add exactly its cost to the search component.

        ``meter.used`` is the run total — tokens and search requests share one meter — while
        ``spent`` is this wrapper's own component of it. What belongs in ``spent`` is therefore
        the meter's delta around the add, never the add's return value, which is the total
        (S-99c F6: a run that also billed tokens reported its whole spend as search).
        """
        before = self.meter.used
        self.meter.add_request()
        self.spent += self.meter.used - before


@dataclass
class _Run:
    """One research run's mutable state: the spend meter, the configured caps, prompt versions,
    the nomination list and the run's two fault marks. The run's search-request units are
    billed on the same meter as the token spend, so ``meter.used`` is the run total and the
    split is carried here."""

    settings: TriageSettings
    meter: SpendMeter
    search_max_queries: int
    search_max_pages: int
    search_max_results: int
    search: MeteredSearch | None = None
    search_fault: bool = False
    nominated: list[str] = field(default_factory=list)
    # One terminal disposition per acquired DOI, recorded incrementally so a run that fails
    # mid-acquisition can still persist what it disposed before it raised (S6 failure path).
    dispositions: list[tuple[str, TerminalState]] = field(default_factory=list)
    prompts: dict[str, PromptVersion] = field(default_factory=dict)

    def record_call(self, result: Any) -> None:
        """One remote call's billed tokens and its prompt version."""
        self.meter.add(result.model_tag, result.input_tokens, result.output_tokens)
        self.prompts[result.prompt_id] = PromptVersion(
            id=result.prompt_id, version=result.prompt_version, sha256=result.prompt_sha256
        )

    def record_child(self, model: ChildModel, usage_tokens: tuple[int, int]) -> None:
        """One helper child's billed tokens: the model's own tag at the meter's list price."""
        self.meter.add(model.binding.tag or "", usage_tokens[0], usage_tokens[1])
        prompt = model.prompt
        self.prompts[prompt.prompt_id] = PromptVersion(
            id=prompt.prompt_id, version=prompt.version, sha256=prompt.sha256
        )

    def settle_child(self, model: ChildModel, fallback: tuple[int, int] | None = None) -> None:
        """Bill a child's own summed usage exactly once, at its boundary.

        The production child (``_LedgeredChild`` over ``LedgeredModel``) sums its successful
        requests and settles idempotently: a child that raises before its caller would have
        read ``result.usage`` still bills, and a child that raises *after* it was billed
        settles to ``None`` and is not double-billed (FU-M2-23). A child seam that does not
        sum its own usage falls back to the run total the harness reported.
        """
        usage = model.settle_usage() if isinstance(model, _SettlingChildModel) else fallback
        if usage is None:
            return
        self.record_child(model, usage)


@dataclass(frozen=True)
class _LedgeredChild:
    """The daemon's model for one child, with the prompt it was bound to (C-06's seam)."""

    ledgered: LedgeredModel
    prompt: PromptTemplate
    binding: RoleBinding
    output_mode: OutputMode

    @property
    def model(self) -> Model:
        return self.ledgered

    def settle_usage(self) -> tuple[int, int] | None:
        """The child's summed usage, once: the wrapped model's own idempotent settlement."""
        return self.ledgered.settle_usage()


def _utc_timestamp() -> str:
    """The brief row's timestamp: ``UtcTimestamp`` is seconds precision (``...:SSZ``)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _digest_of(value: str | None) -> str:
    normal = normalize_digest(value) if value is not None else None
    return normal if normal is not None else "unknown"


@contextmanager
def _stage(
    event: str,
    *,
    stage: str | None = None,
    reason_pair: Callable[[BaseException], tuple[str, str]] | None = None,
) -> Iterator[None]:
    """One stage (the S-87/M1 registries): the event's span and its ok/failed line and counter.

    The line carries the duration and, on a failure, the closed reason code and error type the
    stage's failure is named with; nothing else. ``reason_pair`` overrides the default
    ``failure_of`` naming for a stage whose failures have a narrower closed vocabulary (the
    helper calls' own).
    """
    started = time.monotonic()
    name = stage if stage is not None else event
    try:
        with stage_context(name), span(event, stage=name):
            yield
    except BaseException as error:
        if reason_pair is None:
            failure = failure_of(error)
            reason_code, error_type = failure.reason_code, failure.error_type
        else:
            reason_code, error_type = reason_pair(error)
        duration = round((time.monotonic() - started) * 1000.0, 3)
        counter(f"{event}_count").add(outcome="failed", reason_code=reason_code)
        _log.error(event, duration_ms=duration, reason_code=reason_code, error_type=error_type)
        raise
    counter(f"{event}_count").add(outcome="ok")
    _log.info(event, duration_ms=round((time.monotonic() - started) * 1000.0, 3))


def _daemon_child_model(daemon: ResearchDaemon, template: RegisteredTemplate) -> ChildModel:
    """The production child seam: C-06's checked, ledgered model for the template's prompt.

    The prompt's registry role is ``research``; the remote role it rides is ``helpers`` (the
    research class's own). C-06 currently refuses the pair (``_prompt_for`` compares the roles
    strictly); see the module docstring's first disclosed seam.
    """
    ledgered = daemon.remote_model(HELPERS_ROLE, template.prompt_id)
    return _LedgeredChild(
        ledgered=ledgered,
        prompt=ledgered.prompt,
        binding=ledgered.binding,
        output_mode=ledgered.output_mode,
    )


def _eligibility(spec: QuerySpec) -> list[dict[str, str]]:
    """The properties the research plan may name: the query's own properties, with their units.

    The order is first use — property ranges, then preferences, then fuzzy defaults — and each
    property appears once. A request that names no property plans nothing: the research arm is
    skipped rather than given an empty plan the contract would refuse.
    """
    registry = package_registry()
    ids: list[str] = []
    for hard_filter in spec.hard_filters:
        if hard_filter.kind == "property_range" and hard_filter.property not in ids:
            ids.append(hard_filter.property)
    for preference in spec.preferences:
        if preference.property not in ids:
            ids.append(preference.property)
    for fuzzy_default in spec.fuzzy_defaults:
        if fuzzy_default.property not in ids:
            ids.append(fuzzy_default.property)
    eligibility: list[dict[str, str]] = []
    for pid in ids:
        registered = registry.get_property(pid)
        if registered is None:  # unreachable: the contract's PropertyId checks membership
            raise TypedOutputFailed("research_plan", "property_unknown")
        eligibility.append({"id": pid, "unit": registered.unit})
    return eligibility


def _formulas(spec: QuerySpec) -> frozenset[str]:
    return frozenset(entry.formula for entry in spec.hard_filters if entry.kind == "formula")


def _element_symbols(spec: QuerySpec, formulas: frozenset[str]) -> frozenset[str]:
    symbols = {entry.symbol for entry in spec.hard_filters if entry.kind == "element"}
    for formula in formulas:
        symbols.update(_FORMULA_ELEMENT.findall(formula))
    return frozenset(symbols)


def _plan_document(spec: QuerySpec, templates: Sequence[RegisteredTemplate]) -> str:
    """The research-plan prompt's input document (``martes.prompt_input.research_plan/0``)."""
    return json.dumps(
        {
            "input": RESEARCH_PLAN_INPUT,
            "eligibility": _eligibility(spec),
            "templates": list(plan_templates(tuple(templates))),
        },
        separators=(",", ":"),
    )


def _angle_document(
    *,
    property_id: str,
    unit: str,
    template: RegisteredTemplate,
    state: HelperRunState,
    snapshot: EvidenceSnapshot,
) -> str:
    """The angle prompt's input document (``martes.prompt_input.research_angle/0``).

    The run vocabulary and the property are martes-written. ``pages`` and ``scholarly`` render
    the pages and scholarly records **earlier** children of this run have already collected:
    the document is built before this child runs, so this child's own records arrive later
    through its tool returns. ``pointers`` stays empty — run state holds the search results'
    titles and snippets as a flat pointer list, not the ``{ordinal, url, host, title, snippet}``
    objects this input documents, and the child's own ``web_search`` return is the live pointer
    list. ``evidence_ids`` are the run's database evidence ids: the only citable ids a brief's
    ``summary_text`` may rely on.
    """
    evidence_ids = sorted({slot.record.evidence_id for slot in snapshot.records})
    return json.dumps(
        {
            "input": RESEARCH_ANGLE_INPUT,
            "property": {"property": property_id, "unit": unit},
            "angle": template.angle,
            "formulas": sorted(state.formulas),
            "terms": sorted(state.vocabulary_for(template).admitted),
            "pointers": [],
            "pages": [{"page_id": page_id, "text": text} for page_id, text in state.pages],
            "scholarly": [
                {"doi": record.doi, "title": record.title} for record in state.scholarly_records
            ],
            "evidence_ids": evidence_ids[:_EVIDENCE_IDS_MAX],
        },
        separators=(",", ":"),
    )


async def _run_child(
    spec: ChildSpec,
    state: HelperRunState,
    child: ChildModel,
    document: str,
    gate_pass: GatePass,
) -> tuple[Brief, tuple[int, int]]:
    """One harness child over its model seam: the real Agent, the three tools, the caps.

    Returns the typed brief and the child's ``(input_tokens, output_tokens)``; the caller bills
    them. A refused or over-limit child raises (the caller decides whether the run continues).
    """
    tools = list(build_child_tools(template=spec.template, budget=spec.budget, state=state))
    agent: Agent[None, Any] = Agent(
        child.model,
        output_type=output_spec(child.prompt.contract, child.output_mode),
        instructions=child.prompt.text,
        tools=tools,
        retries=OUTPUT_RETRIES,
        model_settings={"max_retries": 0},
        capabilities=[Instrumentation(settings=InstrumentationSettings(include_content=False))],
    )
    limits = UsageLimits(
        request_limit=spec.limits.request_limit,
        tool_calls_limit=spec.limits.tool_calls_limit,
    )
    with pass_scope(gate_pass):
        try:
            result = await agent.run(document, usage_limits=limits)
        except UsageLimitExceeded:
            raise TypedOutputFailed("brief", "request_limit_reached") from None
        except UnexpectedModelBehavior:
            raise TypedOutputFailed("brief", "typed_output_failed") from None
    output = result.output
    if not isinstance(output, Brief):
        raise TypedOutputFailed("brief", "typed_output_wrong_contract")
    usage = result.usage
    return output, (usage.input_tokens, usage.output_tokens)


_DEFINITION_FIXTURE_PREFIX: Final = "contracts.research.tool_definition."
_RETURN_SHAPE_FIXTURE_PREFIX: Final = "contracts.research.tool_return."


def _pass_fixtures() -> tuple[ShippedFixture, ...]:
    """The six fixtures a child's pass carries: each helper tool's shipped definition and its
    shipped return shape.

    The binding admits a remote call's function tools only as shipped definitions carried in
    its pass (FU-M0-24), and a helper's return only as a bounded JSON value of a shipped return
    shape carried there too (F3, S-99y), so a child's pass carries both families beside the
    angle document; the payload is never either. One name source: the registry's helper set, so
    a fourth helper tool without its shipped fixtures fails loudly here instead of drifting.
    """
    manifest = package_fixture_manifest()
    return tuple(
        manifest.load(f"{prefix}{name}")
        for name in HELPER_TOOL_NAMES
        for prefix in (_DEFINITION_FIXTURE_PREFIX, _RETURN_SHAPE_FIXTURE_PREFIX)
    )


async def _interpret(
    request: RequestDerived, run: _Run, daemon: ResearchDaemon, gate_pass: GatePass
) -> QuerySpec:
    with _stage("triage_interpret", stage="interpret"):
        run.meter.check()
        document = interpret_input(request, package_registry(), mode="triage")
        result = await daemon.chat(MARTES_ROLE, INTERPRET_PROMPT, gate_pass.carrying(document))
        run.record_call(result)
        output = result.output
        if not isinstance(output, QuerySpec):
            raise TypedOutputFailed("interpret", "query_spec_wrong_contract")
        try:
            spec = QuerySpec.from_untrusted(output.model_dump())
        except ContractInvalid:
            raise TypedOutputFailed("interpret", "query_spec_invalid") from None
        if spec.mode != "triage":
            raise TypedOutputFailed("interpret", "query_spec_mode_mismatch")
        return spec


async def _plan(
    run: _Run,
    daemon: ResearchDaemon,
    gate_pass: GatePass,
    spec: QuerySpec,
    templates: tuple[RegisteredTemplate, ...],
) -> ResearchPlan | None:
    """The research plan, cross-checked against the registered templates and the eligibility.

    ``None`` when the request names no property: the research arm is skipped (the run still
    completes, with an empty nominated set and a complete coverage).
    """
    eligibility = _eligibility(spec)
    if not eligibility:
        return None
    with _stage("research_plan"):
        run.meter.check()
        document = _plan_document(spec, templates)
        result = await daemon.chat(HELPERS_ROLE, RESEARCH_PLAN_PROMPT, gate_pass.carrying(document))
        run.record_call(result)
        output = result.output
        if not isinstance(output, ResearchPlan):
            raise TypedOutputFailed("research_plan", "research_plan_wrong_contract")
        try:
            plan = ResearchPlan.from_untrusted(output.model_dump())
        except ContractInvalid:
            raise TypedOutputFailed("research_plan", "research_plan_invalid") from None
        eligible = {entry["id"] for entry in eligibility}
        if any(planned.property not in eligible for planned in plan.properties):
            raise TypedOutputFailed("research_plan", "research_property_not_eligible")
        return plan


def _record_child_outcome(
    services: ResearchServices,
    run_id: str,
    template: RegisteredTemplate,
    *,
    outcome: Literal["ok", "dropped", "failed"],
    error: BaseException | None,
) -> None:
    """One durable outcome row per child attempt, whatever the child's exit.

    The reason pair is the one the ``brief`` stage line already names (``failure_reason_of``):
    the closed codes — a ``MintingRefused`` records its admitted ``brief_*`` code, or
    ``validation_failed`` for a code the vocabulary does not admit. A clean exit records ``ok``
    and no error type. This row is the durable sink a stage line cannot be: the counter is
    in-process and the console stream can truncate.
    """
    if error is None:
        reason_code, error_type = "ok", None
    else:
        reason_code, error_type = failure_reason_of(error)
    write_brief_outcome(
        services.database,
        run_id=run_id,
        angle_id=template.angle,
        outcome=outcome,
        reason_code=reason_code,
        error_type=error_type,
        created_at=_utc_timestamp(),
    )


async def _child_brief(
    run: _Run,
    services: ResearchServices,
    daemon: ResearchDaemon,
    gate_pass: GatePass,
    spec: ChildSpec,
    state: HelperRunState,
    snapshot: EvidenceSnapshot,
    run_id: str,
) -> Brief | None:
    """One child's brief, or ``None`` when its call was dropped (a normal, exit-0 outcome).

    A web-zone refusal, an unusable page, a refused query or a brief the acceptance check
    discards ends the child without a brief; the run continues. A search fault ends the helper
    arm (the run's mark, exit 0); an auth failure and a scholarly-service fault are loud.

    Every child attempt leaves exactly one durable outcome row (:func:`_record_child_outcome`),
    and the child's billed usage is settled exactly once at the boundary
    (:meth:`_Run.settle_child`) — including a child that raises before its caller would have
    read the run's usage. The swallowed classes above are unchanged; a third clause records
    and re-raises everything else, so an uncaught failure is not an unrecorded one.
    """
    template = spec.template
    registered = package_registry().get_property(spec.property_id)
    if registered is None:  # unreachable: the plan contract's PropertyId checks membership
        raise MintingRefused("property_unknown")
    document = _angle_document(
        property_id=spec.property_id,
        unit=registered.unit,
        template=template,
        state=state,
        snapshot=snapshot,
    )
    child: ChildModel | None = None
    try:
        child = services.child_model(daemon, template)
        with _stage("brief", reason_pair=failure_reason_of):
            run.meter.check()
            brief, usage = await _run_child(
                spec,
                state,
                child,
                document,
                gate_pass.carrying(document, fixtures=_pass_fixtures()),
            )
            run.settle_child(child, usage)
            accept_brief(
                services.database,
                brief=brief,
                run_id=run_id,
                template=template,
                page_texts=tuple(text for _page_id, text in state.pages),
                record_dois=frozenset(record.doi for record in state.scholarly_records),
                pointer_texts=tuple(run.search.pointer_texts) if run.search is not None else (),
                created_at=_utc_timestamp(),
            )
        _record_child_outcome(services, run_id, template, outcome="ok", error=None)
        return brief
    except (DependencyRateLimited, DependencyUnavailable) as error:
        if getattr(error, "service", "") == "search":
            run.search_fault = True
            _record_child_outcome(services, run_id, template, outcome="dropped", error=error)
            return None
        if getattr(error, "service", "") == "web":
            # An unusable page: the child ends, the run continues (the URL was dropped).
            _record_child_outcome(services, run_id, template, outcome="dropped", error=error)
            return None
        _record_child_outcome(services, run_id, template, outcome="failed", error=error)
        raise
    except (EgressRefused, HelperRefused, MintingRefused) as error:
        # A web-zone refusal (dropped URL), a refused query or a discarded brief: no brief, and
        # the run continues. The zone has already written its own audit row.
        _record_child_outcome(services, run_id, template, outcome="dropped", error=error)
        return None
    except BaseException as error:  # noqa: BLE001 - recorded, then re-raised unchanged
        # Every other exit still leaves its durable reason before it propagates; the classes
        # that continue the run are exactly the ones above.
        _record_child_outcome(services, run_id, template, outcome="failed", error=error)
        raise
    finally:
        if child is not None:
            run.settle_child(child)


def _versions(run: _Run, daemon: ResearchDaemon) -> Versions:
    """The versions of what this run used: the classifier, martes and helpers roles, and the
    prompts (the plan's and every child's)."""
    registry = package_registry()
    reported = {r.role: r.digest for r in daemon.startup.local_roles}
    models: list[ModelVersion] = []
    for role in ("classifier", MARTES_ROLE, HELPERS_ROLE):
        binding = daemon.registry.binding(role)
        if binding.tag is None:
            continue
        local = binding.spec.locality == "local"
        models.append(
            ModelVersion(
                role=role,
                tag=binding.tag,
                path="daemon_local" if local else "daemon_remote",
                kind="local" if local else "remote",
                remote_model=None,
                digest_or_unknown=(
                    _digest_of(reported.get(role) or binding.digest_pin) if local else "unknown"
                ),
            )
        )
    return Versions(
        package=package_version(),
        registry=registry_tree_sha256(),
        registry_version=registry.registry_version,
        ontology="absent",
        prompts=[run.prompts[key] for key in sorted(run.prompts)],
        daemon_version=daemon.startup.version.reported,
        models=models,
    )


def _sources(fetched: FetchOutcome) -> list[SourceRef]:
    """The database sources the run read, with their release when a source reported one."""
    sources = [
        SourceRef(provider=source.provider, database_version=source.database_version)
        for source in fetched.sources
        if source.status == "ok"
    ]
    if sources:
        return sources
    return [
        SourceRef(provider=source.provider, database_version=source.database_version)
        for source in fetched.sources
    ]


async def _acquire_all(
    run: _Run, services: ResearchServices, run_id: str
) -> list[tuple[str, TerminalState]]:
    """One terminal disposition per nominated DOI, in nomination order.

    A refused DOI -- every location refused by policy, or no returned location a PDF -- is a
    recorded gap disposition (the run exits 0); an acquisition resolution
    fault propagates as the run's failure (exit 3), exactly as the S-95 seam says.

    Dispositions are appended to the run's own list as each DOI is disposed, so the failure path
    can persist the dispositions recorded before a resolution fault raises (S6).
    """
    dispositions = run.dispositions
    for doi in run.nominated:
        run.meter.check()
        try:
            row = await services.acquire.acquire(doi, run_id=run_id)
        except AcquireRefused:
            dispositions.append((doi, POLICY_REFUSED_GAP))
            continue
        except AcquireResolutionError as error:
            # The S-95 seam's mapping: a resolution fault is the run's dependency failure,
            # exit 3. The run row is finished by ``finish_failed`` on the way out.
            raise DependencyUnavailable("acquire", error.reason_code) from None
        dispositions.append((doi, row.state))
    return dispositions


def _spend_used(run: _Run, services: ResearchServices) -> SpendUsed:
    """The run's disaggregated spend (D5): cloud helper tokens, search requests, OpenAlex.

    ``run.meter.used`` is the run total, tokens and search requests on one meter; the search
    component is subtracted back out so each unit is reported once (the S-99c F6 split).
    """
    search_usd = run.search.spent if run.search is not None else 0.0
    return build_spend_used(
        cloud_helpers_usd=run.meter.used - search_usd,
        search_requests_usd=search_usd,
        openalex_usd=services.acquire.openalex_usd,
    )


async def _execute(
    request: RequestDerived,
    run: _Run,
    services: ResearchServices,
    run_id: str,
    probe: StartupProbeSettings,
) -> ResearchOutcome:
    bind_result = await check_daemon_bind(
        run.settings.profile, run.settings.bind_port, services.observe_listeners
    )
    set_daemon_bind_check(services.database, run_id, bind_result)
    bind_failure = bind_error(bind_result)
    if bind_failure is not None:
        raise bind_failure
    daemon = await services.open_daemon()
    try:
        await run_startup_probe(daemon, probe, run_id=run_id)
        gate = PolicyGate(
            client=daemon,
            audit=services.audit,
            key=services.key,
            run_id=run_id,
            data=services.policy_data,
        )
        gate_pass = await gate.gate(request)
        services.audit.append(
            "config_snapshot", run_id=run_id, config_hash=run.settings.config_hash
        )
        spec = await _interpret(request, run, daemon, gate_pass)
        set_query_spec(services.database, run_id, spec)
        registry = package_registry()
        preset_id = resolve_preset(spec, run.settings.preset, registry)
        with _stage("triage_fetch", stage="fetch"):
            # The preset's required elements, exactly as triage hands them over (S-99x F1):
            # without them the fetch refuses a query whose required set lives in the preset.
            preset = None if preset_id is None else registry.get_preset(preset_id)
            fetched = await services.fetcher.fetch(
                spec,
                run_id=run_id,
                database=services.database,
                preset_required_elements=() if preset is None else tuple(preset.required_elements),
            )
            snapshot = freeze_snapshot(services.database, run_id=run_id)
        templates = registered_templates()
        plan = await _plan(run, daemon, gate_pass, spec, templates)
        if plan is not None:
            await _nominate(
                run, services, daemon, gate_pass, plan, templates, spec, snapshot, run_id
            )
        dispositions = await _acquire_all(run, services, run_id)
        coverage = build_coverage(
            dispositions=dispositions,
            status="incomplete" if run.search_fault else "complete",
            spend_used=_spend_used(run, services),
            run_gap_kinds=("search_provider_unavailable",) if run.search_fault else (),
        )
        document = build_master_result_v2(
            run_id=run_id,
            mode="triage",
            sources=_sources(fetched),
            versions=_versions(run, daemon),
            coverage=coverage,
            candidates=[],
            acquisition_rows=None,
        )
    finally:
        await daemon.aclose()
    return ResearchOutcome(
        run_id=run_id,
        exit_code=0,
        # The run row is ``complete`` (exit 0); a truncated nomination is told by the result's
        # ``coverage.status`` (``incomplete``), never by a non-zero exit (D2).
        status="complete",
        result=document,
        master_hash=master_result_hash(document),
        result_json=master_result_json(document),
        nominated=tuple(run.nominated),
        search_fault=run.search_fault,
    )


def _helper_state(
    run: _Run, services: ResearchServices, spec: QuerySpec, run_id: str
) -> HelperRunState:
    """The run's one helper-side state: the metered search, the shared vocabulary, the caps."""
    search = MeteredSearch(braves=services.braves, meter=run.meter)
    run.search = search
    formulas = _formulas(spec)
    return HelperRunState(
        run_id=run_id,
        policy=services.policy,
        audit=services.audit,
        robots=services.robots,
        braves=cast(BraveSearchClient, search),
        scholarly=services.scholarly,
        shared_terms=package_registry().helper_vocabulary(),
        formulas=formulas,
        element_symbols=_element_symbols(spec, formulas),
        search_count=run.search_max_results,
    )


async def _nominate(
    run: _Run,
    services: ResearchServices,
    daemon: ResearchDaemon,
    gate_pass: GatePass,
    plan: ResearchPlan,
    templates: tuple[RegisteredTemplate, ...],
    spec: QuerySpec,
    snapshot: EvidenceSnapshot,
    run_id: str,
) -> None:
    """Mint the children, run them, and collect the nominated DOI set in first-seen order."""
    limits = ChildLimits.the_design_shape(
        max_queries=run.search_max_queries, max_pages=run.search_max_pages
    )
    minted = mint_children(plan, templates=templates, limits=limits)
    state = _helper_state(run, services, spec, run_id)
    try:
        for property_children in minted:
            for child_spec in property_children:
                if run.search_fault:
                    return
                brief = await _child_brief(
                    run, services, daemon, gate_pass, child_spec, state, snapshot, run_id
                )
                if brief is None:
                    continue
                for doi in brief.nominated_dois:
                    if doi not in run.nominated:
                        run.nominated.append(doi)
    finally:
        await state.aclose()


def _terminal_counts(
    dispositions: Sequence[tuple[str, TerminalState]],
) -> dict[str, int]:
    """The five per-terminal-state counts, every state present (the closed set's zeros shown)."""
    counts = {state: 0 for state in TERMINAL_STATES}
    for _doi, state in dispositions:
        counts[state] += 1
    return counts


def _digest_versions(versions: Versions) -> dict[str, object]:
    """The versions the digest keeps: package, registry sha256, prompt ids+sha256, role+tag.

    Deliberately narrower than ``Versions``: the digest names the prompt identities and the
    model roles/tags and nothing else (the frozen field set).
    """
    return {
        "package": versions.package,
        "registry_sha256": versions.registry,
        "prompts": [{"id": prompt.id, "sha256": prompt.sha256} for prompt in versions.prompts],
        "models": [{"role": model.role, "tag": model.tag} for model in versions.models],
    }


def _result_digest(outcome: ResearchOutcome) -> dict[str, object]:
    """The success-path digest: the frozen field subset of the run's master result (D3).

    Built from the validated ``martes.result/2`` value, never from ``outcome.result_json``
    wholesale; the byte length is the master-result file's UTF-8 length.
    """
    coverage = outcome.result.coverage
    return {
        "run_id": outcome.run_id,
        "contract_id": MasterResultV2.contract_id,
        "mode": "triage",
        "master_result_sha256": outcome.master_hash,
        "master_result_byte_length": len(outcome.result_json.encode("utf-8")),
        "coverage": {
            "status": coverage.status,
            "terminal_states": _terminal_counts(
                [(entry.doi, entry.state) for entry in coverage.pending_dois]
            ),
            "gaps": [{"kind": gap.kind, "count": gap.count} for gap in coverage.gaps],
        },
        "spend_used": coverage.spend_used.model_dump(mode="json"),
        "versions": _digest_versions(outcome.result.versions),
        "dispositions": [
            {"doi": entry.doi, "state": entry.state} for entry in coverage.pending_dois
        ],
    }


def _failure_digest(run: _Run, services: ResearchServices, run_id: str) -> dict[str, object]:
    """The failure-path digest: what the run can honestly supply before it raises (A2).

    There is no master result on this path, so the hash, byte length, gaps and versions are
    absent (the allowlist permits absence). ``status`` is ``incomplete`` — a failed run did not
    reach a complete coverage report — and the dispositions are exactly those recorded before
    the raise. No exception text and no request text ever enters this document.
    """
    return {
        "run_id": run_id,
        "contract_id": MasterResultV2.contract_id,
        "mode": "triage",
        "coverage": {
            "status": "incomplete",
            "terminal_states": _terminal_counts(run.dispositions),
        },
        "spend_used": _spend_used(run, services).model_dump(mode="json"),
        "dispositions": [{"doi": doi, "state": state} for doi, state in run.dispositions],
    }


def _persist_failure_digest(
    config: LoadedConfig, run: _Run, services: ResearchServices, run_id: str
) -> None:
    """Write the failure-path digest without masking the exception the run is raising (C4).

    A write failure is logged and swallowed: the run's own exception must propagate unchanged,
    and the run's exit status must not become a write error's. Nothing here echoes a value.
    """
    try:
        write_result_digest(config.data_dir, run_id, _failure_digest(run, services, run_id))
    except Exception:
        _log.warning("result_digest_write_failed", reason_code="result_digest_write_failed")


async def run_research(
    request: str,
    *,
    config: LoadedConfig,
    services: ResearchServices,
    run_id: str | None = None,
) -> ResearchOutcome:
    """Run the M2 research stage for ``request`` and return its outcome, or raise the named
    error (exit 3 for a dependency fault, exit 7 for the spend cap).

    The run row is ``triage`` mode (the plan's reading: the research stage runs inside the
    triage mode's state machine); nothing here reads a clock — the wait semantics end when the
    nomination set is disposed, and the spend cap is the only default stop.

    D3: the run persists its own result digest at ``<data_dir>/reports/<run_id>/result.json``;
    the caller cannot forget it, because the write lives here rather than in a command. A failed
    run persists the digest of what it disposed before the raise, and still raises unchanged.
    """
    if type(request) is not str:
        raise TypeError("a research request is text")
    settings = TriageSettings.from_config(config, None)
    snapshot = config.snapshot
    wrapped = RequestDerived(request)
    chosen_id = run_id if run_id is not None else secrets.token_hex(8)
    meter = SpendMeter(settings.spend_cap, settings.prices)
    run = _Run(
        settings=settings,
        meter=meter,
        search_max_queries=int(snapshot.number("search.max_queries_per_child")),
        search_max_pages=int(snapshot.number("search.max_pages_per_child")),
        search_max_results=int(snapshot.number("search.max_results")),
    )
    database = services.database
    ensure_runs(database)
    ensure_evidence_schema(database)
    ensure_brief_schema(database)
    ensure_brief_outcome_schema(database)
    ensure_inbox_schema(database)
    with run_scope(chosen_id):
        digest = services.key.keyed_hash(wrapped.reveal().encode("utf-8", "surrogatepass"))
        start_run(
            database,
            RunStart(
                run_id=chosen_id,
                mode="triage",
                started_at=format_ts(time.time()),
                request_byte_length=wrapped.byte_length,
                request_keyed_hash=digest,
                key_id=services.key.key_id,
            ),
        )
        try:
            outcome = await _execute(
                wrapped,
                run,
                services,
                chosen_id,
                probe_settings_of(config.snapshot, config.data_dir),
            )
        except BaseException as exc:
            # D3: persist a digest of what the run disposed before the failure, then let the
            # run's own exception propagate unchanged (C4 — the write cannot change the exit).
            _persist_failure_digest(config, run, services, chosen_id)
            finish_failed(database, chosen_id, exc)
            raise
        finish_run(database, chosen_id, status=outcome.status, exit_code=outcome.exit_code)
        # D3: the run persists its own result digest before it returns (one write per run).
        write_result_digest(config.data_dir, chosen_id, _result_digest(outcome))
        return outcome


@asynccontextmanager
async def open_research_services(config: LoadedConfig) -> AsyncIterator[ResearchServices]:
    """The production ``ResearchServices``; the store, lock and key are released on exit.

    The egress policy, the robots decision, the three helper clients and the acquisition engine
    are built here from the loaded configuration (the composition C-25 keeps unchanged). No
    credential is read beyond the four the M2 sources need, and none enters a value this
    function yields.
    """
    # Deferred: ``martes.cli`` imports this package, so a module-level import would close the
    # two packages' cycle (``martes/orchestrate/compose.py`` does the same for the policy).
    from martes.audit import provision_key
    from martes.cli.compose import effective_egress_policy
    from martes.egress.errors import EgressPolicyInvalid
    from martes.llm import DaemonClient
    from martes.orchestrate.compose import ProductionFetcher
    from martes.state import acquire_engine_lock, prepare_data_directory

    policy = effective_egress_policy(config)
    contact = contact_address(config)
    search_key = config.credentials.get("MARTES_SEARCH_KEY")
    if search_key is None:
        raise DependencyAuthFailed("search", "credential_absent")
    with ExitStack() as stack:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory, wait_seconds=None))
        database = Database.open(directory)
        stack.callback(database.close)
        key = provision_key(Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir)
        audit = AuditWriter(database, key)
        robots, engine, clients = build_acquisition(
            config=config,
            policy=policy,
            audit=audit,
            database=database,
            directory=directory,
        )
        try:
            braves = BraveSearchClient(policy=policy, audit=audit, api_key=search_key.strip())
        except EgressPolicyInvalid:
            raise DependencyAuthFailed("search", "search_key_invalid") from None
        clients.append(braves)
        try:
            scholarly = ScholarlyWorksClient(policy=policy, audit=audit, contact=contact)
            clients.append(scholarly)

            async def open_daemon() -> ResearchDaemon:
                return await DaemonClient.start(
                    config, policy=policy, audit=audit, database=database
                )

            yield ResearchServices(
                database=database,
                audit=audit,
                key=key,
                fetcher=ProductionFetcher(config, policy, audit),
                open_daemon=open_daemon,
                braves=braves,
                scholarly=scholarly,
                acquire=engine,
                policy=policy,
                robots=robots,
                child_model=_daemon_child_model,
            )
        finally:
            for client in clients:
                await client.aclose()


async def research_from_config(request: str, config: LoadedConfig) -> ResearchOutcome:
    """Open the production services and run one research stage."""
    async with open_research_services(config) as services:
        return await run_research(request, config=config, services=services)

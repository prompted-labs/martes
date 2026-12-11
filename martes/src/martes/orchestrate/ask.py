"""C-19 ``ask``: the answer lane's state machine (``des`` §4.12–§4.13 option A).

One run is, in order::

    run row (mode=ask) -> bind check -> daemon client -> GATE (2 / 3)
      -> config snapshot row -> interpret (QuerySpec/2, invalid -> 4)
      -> fetch (the targets' elements) -> published set -> paper reads -> identity join to the
         targets -> snapshot (database rows + paper members + published-set id) -> evidence set
         empty     -> refusal.insufficient_evidence, zero answer calls, exit 0
         otherwise -> answer call (tool-less, schema-constrained) -> C-17 ask rules
                        sufficiency=insufficient -> the fixed text, exit 0
                        valid                    -> answer.status=validated, exit 0
                        invalid after N attempts -> withheld(validation), exit 4
      -> coverage -> ``martes.result/3`` -> both renders (scientist and audit) -> finish run row

**The answer prompt carries no question (option A, O-SEC1-1).** The document the answer call
receives is :class:`AnswerInput`: the run's typed ``QuerySpec/2`` (no free-text field)
and the evidence set as :class:`AnswerEvidence` items. The request text reaches only the
interpret prompt; every paid call is carried by the run's ``GatePass``. No field of the input
type can hold the question, so no output-producing call can echo it — the property is
structural, not an output filter.

**Prompt-injection containment (`des` §4.13).** The answer call is made in ``prompted`` output
mode, so the request body carries a schema-constrained output instruction and no ``tools``
field. The evidence array is one ``json.dumps(..., ensure_ascii=True)`` document with no
hand-made delimiters. Each ``statement`` is NFKC-normalised, passed through the public finalizer
(``render.engine.finalize_terminal_text``, R16) and capped at ``statement_max_chars`` at a word
boundary; a cut is counted on the outcome and the item stays citable by id. Blast radius is
bounded by C-17 after the call: a sentence must cite in-set ids, match numbers and bind names
(``validate.answer``).

**Metering.** Every paid call site — interpret and answer, every answer
attempt — calls ``Meter.check`` before the call and exactly one of ``add`` after it, on the
injected nine-member ``m4_ports.Meter``. A call the meter refuses is never sent.

**Services (A-TD).** ``AskServices`` holds only ``m4_ports`` collaborators. The real bindings
(compose/wiring) are BW-2's; the CLI module is :mod:`martes.cli.ask`; registering it in
``martes.cli`` is BW-2's edit too. The startup probe is the classifier lane's (``triage``) and is
not part of the ``m4_ports.AskDaemon`` port, so this lane binds and gates without it.

**Paper evidence.** When the services carry :class:`PaperStores`, the run reads the published
papers' values and claims for the targets' properties (``fusion.paper_evidence``), keeps the items
that join to an ask target on both material and property, and freezes them into the snapshot with
the published-set id. The validator's index is built over the snapshot's database rows and the
snapshot's paper members, so a cited ``clm_``/``val_`` id validates only when the snapshot holds
it. A claim's statement comes back beside its item and goes into the answer prompt only, through
the same finaliser and cap as every other statement; it is never part of a snapshot, the result,
a log line or a counter label. Without ``PaperStores`` the run reads no paper, says so in its
coverage (the graph and claims sources are unavailable cells) and records no template version.

**The result.** Every run that reaches an answer outcome builds and validates a
``martes.result/3`` document (``mode="ask"``) and renders it in both styles. ``AskOutcome``
carries the result, its hash and JSON, and the rendered text keyed by style (``pi`` and
``audit``), at the configured format and verbosity. There is no research lifecycle on this path:
coverage records ``rounds=0`` and no DOI, and with ``research.enabled`` false the gap cells of the
window carry ``research_disabled``. This module does not read ``research.enabled`` to refuse; the
command line owns that refusal.

The request is wrapped as ``RequestDerived`` at the boundary and never put on a line, in a
field, a log or an error. ``run_ask`` returns its outcome or raises the T-4 named errors, with
the run row finished to match before the error leaves.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import unicodedata
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from importlib.resources import files
from typing import Final

from pydantic import ValidationError

from martes.audit import AuditKey, AuditWriter
from martes.config import ConfigInvalid, LoadedConfig
from martes.contracts import ContractInvalid, ContractModel, RequestDerived
from martes.contracts.answer import Answer
from martes.contracts.coverage import (
    Coverage,
    CoverageCell,
    CoverageCounts,
    CoverageGap,
    CoverageReason,
    CoverageState,
    CoverageWindow,
    SpendUsed,
)
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.query_spec import AskTarget, QuerySpecV2
from martes.contracts.result import ModelVersion, PromptVersion, SourceRef
from martes.contracts.result_v3 import (
    AnswerOutcome,
    MasterResultV3,
    RenderOptions,
    TemplateVersion,
    VersionsV3,
)
from martes.evidence import EvidenceSnapshot, freeze_snapshot
from martes.evidence.normalize import MP_PROVIDER
from martes.evidence.snapshot import load_snapshot
from martes.fusion.claims_read import DEFAULT_SEARCH_LIMIT, QueryEmbedder
from martes.fusion.coverage import CandidateCoverage, build_coverage
from martes.fusion.graph_read import CLAIM_BY_ID, CLAIMS_BY_PROPERTY, VALUES_BY_PROPERTY
from martes.fusion.paper_evidence import PaperEvidenceRead, read_paper_evidence
from martes.fusion.provenance import PROVENANCE_CHAIN
from martes.fusion.published_set import PublishedSet, resolve_published_set
from martes.graph.store import GraphStore, load_template
from martes.llm import ChatResult, GatePass, TypedOutputFailed
from martes.llm.listen import read_listen_addresses
from martes.obs import get_logger, run_scope, stage
from martes.obs.records import format_ts
from martes.orchestrate.assemble import interpret_input
from martes.orchestrate.bind import ListenObserver, bind_error, check_daemon_bind
from martes.orchestrate.m4_ports import AskDaemon, Fetcher, Meter
from martes.orchestrate.run_support import finish_failed, package_version
from martes.orchestrate.settings import DEFAULT_PORT
from martes.policy import PolicyData, PolicyGate, load_policy_data
from martes.registry import package_registry, registry_tree_sha256
from martes.render.assemble import master_result_hash, master_result_json
from martes.render.engine import STYLES, RenderSettings, finalize_terminal_text, render
from martes.render.errors import RenderInvalid
from martes.state import (
    Database,
    RunStart,
    ensure_evidence_schema,
    ensure_runs,
    finish_run,
    set_daemon_bind_check,
    set_query_spec,
    start_run,
)
from martes.state.evidence_schema import read_evidence_for_run
from martes.state.fusion_schema import ensure_fusion_schema
from martes.state.retraction_schema import ensure_retraction_schema, retracted_publication_ids
from martes.state.runs import RunStatus
from martes.validate.answer import AnswerVerdict, validate_answer
from martes.validate.binding_matcher import BINDING_MATCHER_VERSION
from martes.validate.context import evidence_index
from martes.validate.paper_index import (
    PaperIndex,
    identity_for_formula,
    reduced_formula,
    reduced_key,
    symbols_of_key,
)
from martes.validate.splitter import SPLITTER_VERSION
from martes.vector.store import VectorStore

__all__ = [
    "ANSWER_INPUT",
    "ANSWER_PROMPT",
    "DEFAULT_ATTEMPTS",
    "INSUFFICIENT_REFUSAL",
    "INTERPRET_PROMPT",
    "MARTES_ROLE",
    "STATEMENT_MAX_CHARS",
    "AnswerEvidence",
    "AnswerEvidenceSource",
    "AnswerInput",
    "AskOptions",
    "AskOutcome",
    "AskServices",
    "PaperStores",
    "answer_evidence_of_snapshot",
    "build_answer_input",
    "finalize_statement",
    "run_ask",
]

MARTES_ROLE: Final = "martes"
INTERPRET_PROMPT: Final = "martes.prompt.query_spec"
ANSWER_PROMPT: Final = "martes.prompt.answer"
ANSWER_INPUT: Final = "martes.prompt_input.answer/0"
INSUFFICIENT_REFUSAL: Final = "refusal.insufficient_evidence"
# The design defaults (§4.12–§4.13). Both become configuration keys with B0S; until then the
# lane's caller may override them through ``AskOptions``.
DEFAULT_ATTEMPTS: Final = 2
STATEMENT_MAX_CHARS: Final = 600
_WITHHELD: Final = "validation"

_log = get_logger("martes.orchestrate")


@dataclass(frozen=True, slots=True)
class AnswerEvidence:
    """One evidence item as the answer prompt receives it (``des`` §4.13).

    ``statement`` is the item's public source sentence, when the caller has one (a paper claim),
    or a sentence composed from the record's typed fields. It is paper/database content, never
    request text, and it is finalised and capped before it reaches the prompt.
    """

    evidence_id: str
    material: str
    property_id: str
    value: float | None
    unit: str | None
    statement: str


@dataclass(frozen=True, slots=True)
class AnswerInput:
    """The answer prompt's typed input: the QuerySpec/2 and the evidence set. No question field.

    The type is the structural control of option A: ``query_spec`` is a ``QuerySpec/2`` (every
    field is an identifier, formula, unit or closed enum) and ``evidence`` is typed
    evidence items. ``truncated`` counts capped statements and is not part of the document.
    """

    query_spec: QuerySpecV2
    evidence: tuple[AnswerEvidence, ...]
    truncated: int = 0

    def document(self) -> str:
        """The one JSON document the answer call receives (``ensure_ascii``; sorted keys)."""
        return json.dumps(
            {
                "input": ANSWER_INPUT,
                "query_spec": self.query_spec.model_dump(mode="json"),
                "evidence": [
                    {
                        "evidence_id": item.evidence_id,
                        "material": item.material,
                        "property": item.property_id,
                        "value": item.value,
                        "unit": item.unit,
                        "statement": item.statement,
                    }
                    for item in self.evidence
                ],
            },
            sort_keys=True,
            ensure_ascii=True,
            separators=(",", ":"),
        )


# What turns a frozen snapshot (or a paper-evidence view) into the answer's evidence items.
AnswerEvidenceSource = Callable[[EvidenceSnapshot], Sequence[AnswerEvidence]]


def finalize_statement(text: str, max_chars: int = STATEMENT_MAX_CHARS) -> tuple[str, bool]:
    """``text`` as the answer prompt may carry it: NFKC, control characters stripped, capped.

    The finalizer is the public one the terminal renderer uses (``finalize_terminal_text``), so
    an escape sequence or a format character in a paper statement never reaches the model.
    A cut lands at the last word boundary inside the cap and is reported (``True``); the item
    stays citable by its id whatever the cut.
    """
    clean = finalize_terminal_text(unicodedata.normalize("NFKC", text))
    if len(clean) <= max_chars:
        return clean, False
    cut = clean[:max_chars]
    boundary = cut.rfind(" ")
    if boundary > 0:
        cut = cut[:boundary]
    return cut, True


def answer_evidence_of_snapshot(snapshot: EvidenceSnapshot) -> tuple[AnswerEvidence, ...]:
    """The answer's evidence items from the run's database rows.

    A composition row carries no value to answer with and is not offered. The statement is
    composed from the record's own typed fields, so no free text enters it. Paper evidence
    (graph/claims, BW-1/BLA) reaches the prompt through the injected ``AnswerEvidenceSource``
    with its own public statement.
    """
    items: list[AnswerEvidence] = []
    for stored in snapshot.records:
        record = stored.record
        if record.kind != "property" or record.property is None:
            continue
        items.append(
            AnswerEvidence(
                evidence_id=record.evidence_id,
                material=record.formula,
                property_id=record.property,
                value=record.value,
                unit=record.unit,
                statement=f"{record.formula} {record.property} is {record.value} {record.unit}.",
            )
        )
    return tuple(items)


def build_answer_input(
    specification: QuerySpecV2,
    evidence: Sequence[AnswerEvidence],
    *,
    max_chars: int = STATEMENT_MAX_CHARS,
) -> AnswerInput:
    """Finalise and cap every statement, and assemble the typed input."""
    capped: list[AnswerEvidence] = []
    truncated = 0
    for item in evidence:
        statement, cut = finalize_statement(item.statement, max_chars)
        truncated += 1 if cut else 0
        capped.append(
            AnswerEvidence(
                evidence_id=item.evidence_id,
                material=item.material,
                property_id=item.property_id,
                value=item.value,
                unit=item.unit,
                statement=statement,
            )
        )
    return AnswerInput(query_spec=specification, evidence=tuple(capped), truncated=truncated)


@dataclass(frozen=True)
class AskOptions:
    """The per-query flags of ``martes ask`` that C-19 acts on.

    ``budget_minutes`` bounds the whole run including the research wait (§4.9); the wait lane
    consumes it, and this lane records it. ``answer_on_spend_cap`` is the same flag ``triage``
    takes. ``max_attempts`` and ``statement_max_chars`` carry the design defaults until their
    configuration keys land (B0S).
    """

    budget_minutes: float | None = None
    answer_on_spend_cap: bool = False
    max_attempts: int = DEFAULT_ATTEMPTS
    statement_max_chars: int = STATEMENT_MAX_CHARS

    def check(self) -> None:
        budget = self.budget_minutes
        if budget is not None and (isinstance(budget, bool) or budget <= 0):
            raise ConfigInvalid(
                "cli.budget_minutes", layer="per_query", reason_code="value_invalid"
            )
        if isinstance(self.max_attempts, bool) or not 1 <= self.max_attempts <= 8:
            raise ConfigInvalid("cli.arguments", layer="per_query", reason_code="value_invalid")
        if not 1 <= self.statement_max_chars <= 4000:
            raise ConfigInvalid("cli.arguments", layer="per_query", reason_code="value_invalid")


@dataclass(frozen=True)
class AskSettings:
    """What an ask run reads from configuration, resolved before the run row or any call."""

    config_hash: str
    profile: str
    bind_port: int
    options: AskOptions
    render: RenderSettings
    research_disabled: bool

    @classmethod
    def from_config(cls, config: LoadedConfig, options: AskOptions | None = None) -> AskSettings:
        chosen = options if options is not None else AskOptions()
        chosen.check()
        port = config.endpoint.port
        return cls(
            config_hash=config.snapshot.config_hash,
            profile=config.profile,
            bind_port=DEFAULT_PORT if port is None else port,
            options=chosen,
            render=RenderSettings.from_snapshot(config.snapshot),
            # Only coverage reads this: it words the window's gap cells. The command line decides
            # what a run with research enabled does; this module never refuses on it.
            research_disabled=config.snapshot.value("research.enabled") is False,
        )


@dataclass(frozen=True)
class PaperStores:
    """The stores and the embedding boundary the paper reads need.

    ``embedder_for`` is called once per run with the daemon the run opened and returns the
    boundary that embeds a vocabulary query (a ``DaemonClient`` is one). It is a function of the
    daemon because the daemon is opened after the bind check, so no embedder can exist before it.
    """

    graph: GraphStore
    vectors: VectorStore
    embedder_for: Callable[[AskDaemon], QueryEmbedder]
    search_limit: int = DEFAULT_SEARCH_LIMIT


@dataclass(frozen=True)
class AskServices:
    """The collaborators of an ask run, built by the caller (BW-2 binds the real set).

    ``meter`` is the run's nine-member ``m4_ports.Meter``; ``open_daemon`` is called after the
    bind check, so a refused bind opens nothing; ``answer_evidence`` supplies the database rows'
    evidence items and defaults to the frozen snapshot's database rows. ``paper`` carries the
    graph and claims stores: without it the run reads no paper evidence.
    """

    database: Database
    audit: AuditWriter
    key: AuditKey
    meter: Meter
    fetcher: Fetcher
    open_daemon: Callable[[], Awaitable[AskDaemon]]
    observe_listeners: ListenObserver = read_listen_addresses
    policy_data: PolicyData | None = None
    answer_evidence: AnswerEvidenceSource = answer_evidence_of_snapshot
    paper: PaperStores | None = None


@dataclass(frozen=True)
class AskOutcome:
    """A finished ask run: its typed answer outcome, the evidence offered and its exit.

    ``text`` is the answer the run produced (the fixed insufficient-evidence text, or the
    validated sentences); it is not yet finalised for a sink — every sink finalises it
    (``martes.cli.ask`` for the terminal, the renderer for a report). ``failure_codes`` names
    the C-17 codes a withheld answer failed on, never a sentence or a value.

    ``result`` is the validated ``martes.result/3`` document of the run, ``master_hash`` its
    hash and ``result_json`` its file text. ``rendered`` holds the result rendered at the
    configured format and verbosity in **both** styles, keyed ``pi`` (scientist) and ``audit``;
    the configured style, format and verbosity are ``result.render_options``.
    """

    run_id: str
    exit_code: int
    status: RunStatus
    answer: AnswerOutcome
    evidence_ids: tuple[str, ...]
    text: str
    result: MasterResultV3
    master_hash: str
    result_json: str
    rendered: Mapping[str, str]
    failure_codes: tuple[str, ...] = ()
    truncated_statements: int = 0
    gaps: tuple[str, ...] = ()
    spend_used: float = 0.0


def _refusal_text(services: AskServices) -> str:
    data = services.policy_data if services.policy_data is not None else load_policy_data()
    return data.refusal(INSUFFICIENT_REFUSAL).text


def _ask_spec(output: object) -> QuerySpecV2:
    """The interpreted ``QuerySpec/2``, or a fixed-code ``TypedOutputFailed`` (exit 4).

    SEC-C3: the check reads the model's typed output and raises fixed codes only — no dump, no
    pydantic error and no request text is kept as cause or context, so a validation failure
    cannot echo the question.
    """
    if not isinstance(output, ContractModel):
        raise TypedOutputFailed("ask_interpret", "query_spec_wrong_contract")
    try:
        specification = QuerySpecV2.from_untrusted(output.model_dump())
    except ContractInvalid:
        raise TypedOutputFailed("ask_interpret", "query_spec_invalid") from None
    if specification.mode != "ask":
        raise TypedOutputFailed("ask_interpret", "query_spec_mode_mismatch")
    return specification


@dataclass
class _Run:
    """What one run accumulates for its result: stage timings, prompts used and models seen."""

    timings: dict[str, float] = field(default_factory=dict)
    prompts: dict[str, PromptVersion] = field(default_factory=dict)
    models: dict[tuple[str, str], ModelVersion] = field(default_factory=dict)

    @contextmanager
    def stage(self, name: str) -> Iterator[None]:
        """A stage span whose elapsed seconds are added to the run's timings."""
        started = time.monotonic()
        try:
            with stage(name):
                yield
        finally:
            elapsed = time.monotonic() - started
            self.timings[name] = round(self.timings.get(name, 0.0) + elapsed, 3)

    def note(self, result: ChatResult) -> None:
        """Record the prompt and the remote model of one paid call."""
        self.prompts[result.prompt_id] = PromptVersion(
            id=result.prompt_id, version=result.prompt_version, sha256=result.prompt_sha256
        )
        # The chat port serves remote roles only; its result carries no digest, and a remote
        # model has none the daemon can report, so the digest is the contract's "unknown".
        self.models[(result.role, result.model_tag)] = ModelVersion(
            role=result.role,
            tag=result.model_tag,
            path="daemon_remote",
            kind="remote",
            remote_model=None,
            digest_or_unknown="unknown",
        )


async def _interpret(
    request: RequestDerived,
    services: AskServices,
    daemon: AskDaemon,
    gate_pass: GatePass,
    run: _Run,
) -> QuerySpecV2:
    """The interpret call: metered check-before / add-after; the spec is re-validated."""
    with run.stage("interpret"):
        services.meter.check()
        document = interpret_input(request, package_registry(), mode="ask")
        result = await daemon.chat(MARTES_ROLE, INTERPRET_PROMPT, gate_pass.carrying(document))
        services.meter.add(result.model_tag, result.input_tokens, result.output_tokens)
        run.note(result)
        return _ask_spec(result.output)


@dataclass(frozen=True)
class _Answered:
    """The answer stage's result, before the run's coverage and result document exist."""

    exit_code: int
    status: RunStatus
    answer: AnswerOutcome
    evidence_ids: tuple[str, ...]
    text: str
    failure_codes: tuple[str, ...] = ()
    truncated_statements: int = 0
    gaps: tuple[str, ...] = ()
    splitter_version: str = SPLITTER_VERSION
    binding_matcher_version: str = BINDING_MATCHER_VERSION


async def _answer(
    services: AskServices,
    daemon: AskDaemon,
    gate_pass: GatePass,
    specification: QuerySpecV2,
    index: PaperIndex,
    evidence: Sequence[AnswerEvidence],
    *,
    run: _Run,
    options: AskOptions,
) -> _Answered:
    """The evidence-set decision and the answer call loop (``des`` §4.12).

    ``validate_answer`` returns an ``AnswerVerdict``; the ``result/3`` ``AnswerOutcome`` is
    built here, and the mapping is deliberate rather than a rename:

    * ``verdict.validated`` and the model's own ``sufficient`` -> ``validated`` with the
      verdict's sentences (exit 0);
    * ``verdict.validated`` and the model's ``insufficient``, or an empty evidence set ->
      ``insufficient_evidence`` with the protected text and **no** sentences: §4.12 reports the
      evidence gap in place of an answer, so the model's partial sentences are not carried (exit
      0);
    * not validated after the bounded attempts -> ``withheld`` with reason ``validation`` and no
      sentences (exit 4). ``AnswerOutcome`` has no field for the verdict's failure codes, so
      they travel on ``AskOutcome.failure_codes`` for the record; the answer block itself stays
      a closed three-state shape.
    """
    refusal = _refusal_text(services)
    ids = tuple(item.evidence_id for item in evidence)
    if not evidence:
        # The zero-call exit: the protected text, an insufficient verdict, exit 0.
        return _Answered(
            exit_code=0,
            status="complete",
            answer=AnswerOutcome(status="insufficient_evidence", sufficiency="insufficient"),
            evidence_ids=(),
            text=refusal,
        )
    document = build_answer_input(specification, evidence, max_chars=options.statement_max_chars)
    targets: Sequence[AskTarget] = specification.ask_targets or ()
    verdict: AnswerVerdict | None = None
    for _ in range(options.max_attempts):
        with run.stage("answer"):
            services.meter.check()
            result = await daemon.chat(
                MARTES_ROLE,
                ANSWER_PROMPT,
                gate_pass.carrying(document.document()),
                output_mode="prompted",
            )
            services.meter.add(result.model_tag, result.input_tokens, result.output_tokens)
            run.note(result)
        if not isinstance(result.output, Answer):
            continue
        verdict = validate_answer(result.output, index=index, targets=targets)
        if verdict.validated:
            break
    gaps: tuple[str, ...] = ("statement_truncated",) if document.truncated else ()
    # The validators' versions come from the verdict that ran; a run whose answer never reached
    # C-17 (every reply of the wrong type) names the shipped versions it would have used.
    splitter = SPLITTER_VERSION if verdict is None else verdict.splitter_version
    matcher = BINDING_MATCHER_VERSION if verdict is None else verdict.binding_matcher_version
    if verdict is None or not verdict.validated:
        return _Answered(
            exit_code=4,
            status="failed",
            answer=AnswerOutcome(status="withheld", reason=_WITHHELD, sufficiency="insufficient"),
            evidence_ids=ids,
            text="",
            failure_codes=() if verdict is None else verdict.codes,
            truncated_statements=document.truncated,
            gaps=gaps,
            splitter_version=splitter,
            binding_matcher_version=matcher,
        )
    if verdict.sufficiency == "insufficient":
        return _Answered(
            exit_code=0,
            status="complete",
            answer=AnswerOutcome(status="insufficient_evidence", sufficiency="insufficient"),
            evidence_ids=ids,
            text=refusal,
            truncated_statements=document.truncated,
            gaps=gaps,
            splitter_version=splitter,
            binding_matcher_version=matcher,
        )
    outcome = AnswerOutcome(
        status="validated", sentences=list(verdict.sentences), sufficiency="sufficient"
    )
    return _Answered(
        exit_code=0,
        status="complete",
        answer=outcome,
        evidence_ids=ids,
        text="\n".join(sentence.text for sentence in verdict.sentences),
        truncated_statements=document.truncated,
        gaps=gaps,
        splitter_version=splitter,
        binding_matcher_version=matcher,
    )


# ------------------------------------------------------------------ targets and the paper join


@dataclass(frozen=True, slots=True)
class _Scope:
    """One ask target as the joins read it: its property, and the materials it names.

    A formula target names one reduced composition (``identity``); an element-set target names
    every composition that holds all its elements. ``elements`` is the element set of either.
    """

    index: int
    property_id: str
    identity: str | None
    elements: frozenset[str]

    @property
    def key(self) -> str:
        return f"target:{self.index}"

    def covers(self, identity: str) -> bool:
        """Whether a material identity (a reduced composition key) is one this target names."""
        if self.identity is not None:
            return identity == self.identity
        return self.elements <= symbols_of_key(identity)


def _scopes(specification: QuerySpecV2) -> tuple[_Scope, ...]:
    scopes: list[_Scope] = []
    for index, target in enumerate(specification.ask_targets or ()):
        selector = target.selector
        if selector.kind == "formula":
            identity = identity_for_formula(selector.formula)[0]
            scopes.append(_Scope(index, target.property_id, identity, symbols_of_key(identity)))
        else:
            scopes.append(_Scope(index, target.property_id, None, frozenset(selector.elements)))
    return tuple(scopes)


def _fetch_elements(scopes: Sequence[_Scope]) -> tuple[str, ...]:
    """The elements every target's materials share, which one fetch may require of its results.

    A fetch takes one required-element set, so with several targets it is their intersection: a
    superset of every target, never a set that excludes one. Targets sharing no element give an
    empty set, and the fetch plan then refuses the question as underspecified rather than ask a
    source for everything.
    """
    shared: frozenset[str] | None = None
    for scope in scopes:
        shared = scope.elements if shared is None else shared & scope.elements
    return tuple(sorted(shared or ()))


def _join_keys(scopes: Sequence[_Scope], records: Sequence[EvidenceRecord]) -> list[str]:
    """The compositions paper items are matched to: the targets', and for an element-set target
    the compositions the structure database returned for it. One entry per composition, because a
    target names a composition and not a structure, so two polymorphs never make it ambiguous.
    """
    keys = {scope.identity for scope in scopes if scope.identity is not None}
    open_scopes = [scope for scope in scopes if scope.identity is None]
    if open_scopes:
        for record in records:
            identity = identity_for_formula(record.formula)[0]
            if any(scope.covers(identity) for scope in open_scopes):
                keys.add(identity)
    return sorted(keys)


async def _read_papers(
    stores: PaperStores,
    daemon: AskDaemon,
    published: PublishedSet,
    scopes: Sequence[_Scope],
    records: Sequence[EvidenceRecord],
) -> PaperEvidenceRead:
    return await read_paper_evidence(
        graph=stores.graph,
        vectors=stores.vectors,
        embedder=stores.embedder_for(daemon),
        published=published.publication_ids,
        property_ids=sorted({scope.property_id for scope in scopes}),
        provider_records=records,
        candidate_formulas=_join_keys(scopes, records),
        search_limit=stores.search_limit,
    )


def _joined(items: Sequence[PaperEvidence], scopes: Sequence[_Scope]) -> tuple[PaperEvidence, ...]:
    """The items an ask target asked about: its material **and** its property.

    The similarity search returns the nearest claims whatever property they state, and the graph
    reads return every published material that has the property. The answer is about the typed
    targets, so an item that joins to none of them is left out of the snapshot and the prompt.
    """
    return tuple(
        item
        for item in items
        if any(
            scope.property_id == item.property_id and scope.covers(reduced_key(item.reduced_key))
            for scope in scopes
        )
    )


def _formula_labels(
    specification: QuerySpecV2, records: Sequence[EvidenceRecord]
) -> dict[str, str]:
    """Material identity -> a formula to show for it: a target's own spelling, else a record's."""
    labels: dict[str, str] = {}
    for target in specification.ask_targets or ():
        selector = target.selector
        if selector.kind == "formula":
            labels.setdefault(identity_for_formula(selector.formula)[0], selector.formula)
    for record in sorted(records, key=lambda r: r.evidence_id):
        labels.setdefault(identity_for_formula(record.formula)[0], record.formula)
    return labels


def _label_of_key(key: str) -> str:
    """A formula for a composition key no target or record spells, in the validator's own form."""
    return reduced_formula("".join(key.split("|")))


def _paper_answer_evidence(
    items: Sequence[PaperEvidence],
    statements: Mapping[str, str],
    labels: Mapping[str, str],
) -> tuple[AnswerEvidence, ...]:
    """The answer prompt's items for paper evidence.

    A claim's statement is the claim's own text from the provenance read; ``build_answer_input``
    then finalises and caps it like every statement. A value item, and a claim with no text on
    record, gets a sentence composed from its typed fields.
    """
    offered: list[AnswerEvidence] = []
    for item in items:
        identity = reduced_key(item.reduced_key)
        material = labels.get(identity) or _label_of_key(item.reduced_key)
        if item.value is None:
            typed = f"{material} {item.property_id}."
        else:
            typed = f"{material} {item.property_id} is {item.value} {item.unit}."
        offered.append(
            AnswerEvidence(
                evidence_id=item.evidence_id,
                material=material,
                property_id=item.property_id,
                value=item.value,
                unit=item.unit,
                statement=statements.get(item.evidence_id, typed),
            )
        )
    return tuple(offered)


# ------------------------------------------------------------------------------------ coverage


def _cell_states(
    scope: _Scope,
    database_rows: Sequence[tuple[bool, str, str]],
    items: Sequence[PaperEvidence],
    provenance_dropped: int,
) -> dict[tuple[str, str], tuple[CoverageState, CoverageReason | None]]:
    """The explicit cells of one target: a covered cell where the source holds a matching item.

    A source's cell is covered when it holds an item for the target's material and property. The
    graph source is the typed values; the claims source is the claim items, whichever channel
    found them. A graph or claims cell with nothing for the target is a gap, and says
    ``provenance_unresolved`` when a paper item was dropped for it (the dropped item may have
    been the missing value); every other empty cell is left to the matrix's default.
    """
    property_id = scope.property_id
    held = {
        "mp": any(
            is_mp and prop == property_id and scope.covers(ident)
            for is_mp, prop, ident in database_rows
        ),
        "optimade": any(
            not is_mp and prop == property_id and scope.covers(ident)
            for is_mp, prop, ident in database_rows
        ),
        "graph": any(
            item.kind != "claim"
            and item.property_id == property_id
            and scope.covers(reduced_key(item.reduced_key))
            for item in items
        ),
        "claims": any(
            item.kind == "claim"
            and item.property_id == property_id
            and scope.covers(reduced_key(item.reduced_key))
            for item in items
        ),
    }
    cells: dict[tuple[str, str], tuple[CoverageState, CoverageReason | None]] = {}
    for source, present in held.items():
        if present:
            cells[(property_id, source)] = ("covered", None)
        elif source in {"graph", "claims"} and provenance_dropped:
            cells[(property_id, source)] = ("gap", "provenance_unresolved")
    return cells


def _coverage(
    run_id: str,
    scopes: Sequence[_Scope],
    records: Sequence[EvidenceRecord],
    items: Sequence[PaperEvidence],
    *,
    unavailable: Sequence[str],
    optimade_down: Sequence[str],
    provenance_dropped: int,
    research_disabled: bool,
    spend_used: float,
) -> tuple[Coverage, list[CoverageCell]]:
    """Coverage over the targets, each one's property and the four sources, and its cells.

    A target is a window subject, so the matrix is built once per requested property over the
    targets that asked for it: a cell exists for the properties a target asked about and for no
    other. The results are joined: the window is every target, the counts are per property and
    source, and the status is ``complete`` only if every property's matrix is. No research ran
    (``rounds`` 0, no DOI): with ``research_disabled`` the window's empty cells say so, and the
    gaps keep the run ``incomplete``. The result carries counts; the cells, with their reason
    codes, are returned for the run's ``coverage_cell`` rows.
    """
    rows = [
        (record.provider == MP_PROVIDER, record.property, identity_for_formula(record.formula)[0])
        for record in records
        if record.kind == "property" and record.property is not None
    ]
    groups: dict[str, list[_Scope]] = {}
    for scope in scopes:
        groups.setdefault(scope.property_id, []).append(scope)
    counts: list[CoverageCounts] = []
    cells: list[CoverageCell] = []
    members: list[str] = []
    complete = True
    gaps: dict[tuple[str, str, str | None], CoverageGap] = {}
    try:
        for property_id in sorted(groups):
            group = groups[property_id]
            matrix = build_coverage(
                run_id,
                [
                    CandidateCoverage(
                        candidate_key=scope.key,
                        formula=scope.key,
                        database_rank=scope.index,
                        returned_by_store=False,
                        cells=_cell_states(scope, rows, items, provenance_dropped),
                    )
                    for scope in group
                ],
                [property_id],
                window_size=len(group),
                unavailable_sources=unavailable,
                research_disabled=research_disabled,
            )
            counts.extend(matrix.per_property_summary)
            cells.extend(matrix.cells)
            members.extend(matrix.window.members)
            complete = complete and matrix.status == "complete"
            for gap in matrix.gaps:
                if not (gap.source == "optimade" and optimade_down):
                    gaps[(gap.kind, gap.source, gap.provider_id)] = gap
        for provider in sorted(set(optimade_down)):
            gaps[("source_unavailable", "optimade", provider)] = CoverageGap(
                kind="source_unavailable", source="optimade", provider_id=provider
            )
        coverage = Coverage(
            status="complete" if complete else "incomplete",
            window=CoverageWindow(size=len(members), members=members),
            rounds=0,
            per_property_summary=counts,
            gaps=[gaps[key] for key in sorted(gaps, key=lambda k: (k[1], k[2] or ""))],
            dois=[],
            # Every paid call of an ask run is a ``martes``-role call: there is no helper, search
            # or ingestion spend on this path.
            spend_used=SpendUsed(
                martes_usd=spend_used,
                helpers_usd=0.0,
                ingestion_usd=0.0,
                search_usd=0.0,
                openalex_usd=0.0,
                total_usd=spend_used,
            ),
        )
    except ValidationError:
        raise RenderInvalid("result_invalid") from None
    return coverage, cells


_CELL_INSERT: Final = (
    "INSERT INTO coverage_cell (run_id, candidate_key, property_id, source, state, reason_code)"
    " VALUES (?, ?, ?, ?, ?, ?)"
)


def _store_cells(database: Database, cells: Sequence[CoverageCell]) -> None:
    """Write the run's coverage cells: ids, closed states and closed reason codes only."""
    ensure_fusion_schema(database)
    with database.transaction() as connection:
        for cell in cells:
            connection.execute(
                _CELL_INSERT,
                (
                    cell.run_id,
                    cell.candidate_key,
                    cell.property_id,
                    cell.source,
                    cell.state,
                    cell.reason_code,
                ),
            )


# ------------------------------------------------------------------------------------- result

_PAPER_TEMPLATES: Final = (VALUES_BY_PROPERTY, CLAIMS_BY_PROPERTY, CLAIM_BY_ID, PROVENANCE_CHAIN)


def _fusion_policy_sha() -> str:
    raw = files("martes.fusion").joinpath("fusion_policy.json").read_bytes()
    return hashlib.sha256(raw).hexdigest()


def _versions(run: _Run, answered: _Answered, *, read_papers: bool) -> VersionsV3:
    """The versions of what this run used, taken from the shipped assets and the calls made.

    ``templates`` lists the query templates the paper reads are pinned to (their loader verifies
    each against the manifest's sha) and is empty when the run read no paper. ``models`` holds
    the remote model of each paid call; the classifier, the embedding model and the daemon
    version are not reachable through the ask daemon port, so they are not recorded here.
    """
    registry = package_registry()
    return VersionsV3(
        package=package_version(),
        registry=registry_tree_sha256(),
        registry_version=registry.registry_version,
        ontology="absent",
        prompts=[run.prompts[key] for key in sorted(run.prompts)],
        daemon_version=None,
        models=[run.models[key] for key in sorted(run.models)],
        profiles=[],
        fusion_policy_sha=_fusion_policy_sha(),
        splitter=answered.splitter_version,
        binding_matcher=answered.binding_matcher_version,
        templates=[
            TemplateVersion(template_id=name, sha256=load_template(name).sha256)
            for name in _PAPER_TEMPLATES
        ]
        if read_papers
        else [],
    )


def _render_options(settings: RenderSettings) -> RenderOptions:
    terminology = settings.terminology
    return RenderOptions.model_validate(
        {
            "style": settings.style,
            "format": settings.format,
            "verbosity": settings.verbosity,
            "terminology": {
                "source": terminology.source,
                "name": terminology.name,
                "sha256": terminology.sha256,
            },
        }
    )


def _build_result(
    *,
    run_id: str,
    specification: QuerySpecV2,
    settings: AskSettings,
    snapshot: EvidenceSnapshot,
    published: PublishedSet,
    sources: Sequence[SourceRef],
    answered: _Answered,
    coverage: Coverage,
    versions: VersionsV3,
    timings: Mapping[str, float],
) -> MasterResultV3:
    try:
        return MasterResultV3(
            run_id=run_id,
            mode="ask",
            query_spec=specification,
            effective_config_hash=settings.config_hash,
            evidence_snapshot_id=snapshot.snapshot_id,
            published_set_id=published.published_set_id,
            sources=list(sources),
            exclusions=[],
            sensitivity=[],
            answer=answered.answer,
            coverage=coverage,
            render_options=_render_options(settings.render),
            versions=versions,
            timings=dict(timings),
        )
    except ValidationError:
        raise RenderInvalid("result_invalid") from None


async def _stages(
    request: RequestDerived,
    services: AskServices,
    daemon: AskDaemon,
    gate_pass: GatePass,
    *,
    run_id: str,
    settings: AskSettings,
) -> AskOutcome:
    database = services.database
    run = _Run()
    specification = await _interpret(request, services, daemon, gate_pass, run)
    set_query_spec(database, run_id, specification)
    scopes = _scopes(specification)
    with run.stage("fetch"):
        fetched = await services.fetcher.fetch(
            specification,
            run_id=run_id,
            database=database,
            preset_required_elements=_fetch_elements(scopes),
        )
    records = [stored.record for stored in read_evidence_for_run(database, run_id)]
    with run.stage("papers"):
        published = resolve_published_set(database)
        read = (
            None
            if services.paper is None
            else await _read_papers(services.paper, daemon, published, scopes, records)
        )
        items = () if read is None else _joined(read.items, scopes)
        frozen = freeze_snapshot(
            database,
            run_id=run_id,
            paper_items=items,
            published_set_id=published.published_set_id,
        )
        # The snapshot the run goes on with is the stored one, re-derived: its members must hash
        # back to its id under this published set.
        snapshot = load_snapshot(
            database, frozen.snapshot_id, published_set_id=published.published_set_id
        )
    held_hashes = {member.evidence_id: member.content_hash for member in snapshot.paper_members}
    held = tuple(item for item in items if held_hashes.get(item.evidence_id) == item.content_hash)
    index = PaperIndex.build([*(stored.record for stored in snapshot.records), *held])
    statements: Mapping[str, str] = {} if read is None else read.statements
    evidence = (
        *services.answer_evidence(snapshot),
        *_paper_answer_evidence(held, statements, _formula_labels(specification, records)),
    )
    answered = await _answer(
        services,
        daemon,
        gate_pass,
        specification,
        index,
        evidence,
        run=run,
        options=settings.options,
    )
    unavailable: set[str] = set()
    optimade_down: list[str] = []
    for source in fetched.sources:
        if source.status == "ok":
            continue
        if source.provider == MP_PROVIDER:
            unavailable.add("mp")
        else:
            unavailable.add("optimade")
            optimade_down.append(source.provider)
    if services.paper is None:
        unavailable.update(("graph", "claims"))
    with run.stage("coverage"):
        coverage, cells = _coverage(
            run_id,
            scopes,
            records,
            held,
            unavailable=sorted(unavailable),
            optimade_down=optimade_down,
            provenance_dropped=0 if read is None else read.provenance_unresolved,
            research_disabled=settings.research_disabled,
            spend_used=services.meter.used,
        )
        _store_cells(database, cells)
    with run.stage("render"):
        result = _build_result(
            run_id=run_id,
            specification=specification,
            settings=settings,
            snapshot=snapshot,
            published=published,
            sources=[
                SourceRef(provider=s.provider, database_version=s.database_version)
                for s in fetched.sources
                if s.status == "ok"
            ],
            answered=answered,
            coverage=coverage,
            versions=_versions(run, answered, read_papers=services.paper is not None),
            timings=run.timings,
        )
        shown: dict[str, EvidenceRecord | PaperEvidence] = {**evidence_index(snapshot)}
        shown.update({item.evidence_id: item for item in held})
        # The retraction set is read now, not carried from the published-set read: a publication
        # retracted while the run was answering is flagged on the report.
        retracted = retracted_publication_ids(database)
        rendered = {
            style: render(
                result, replace(settings.render, style=style), evidence=shown, retracted=retracted
            )
            for style in STYLES
        }
        document = master_result_json(result)
        digest = master_result_hash(result)
    gaps = (
        answered.gaps
        + tuple(f"unavailable_{s.provider}" for s in fetched.sources if s.status != "ok")
        + tuple(f"truncated_{s.provider}" for s in fetched.sources if s.truncated)
    )
    return AskOutcome(
        run_id=run_id,
        exit_code=answered.exit_code,
        status=answered.status,
        answer=answered.answer,
        evidence_ids=answered.evidence_ids,
        text=answered.text,
        result=result,
        master_hash=digest,
        result_json=document,
        rendered=rendered,
        failure_codes=answered.failure_codes,
        truncated_statements=answered.truncated_statements,
        gaps=gaps,
        spend_used=services.meter.used,
    )


async def _bind(services: AskServices, settings: AskSettings, run_id: str) -> None:
    """The A9 bind check: record the result, refuse a bad bind with nothing sent."""
    result = await check_daemon_bind(
        settings.profile, settings.bind_port, services.observe_listeners
    )
    set_daemon_bind_check(services.database, run_id, result)
    error = bind_error(result)
    if error is not None:
        raise error


async def _execute(
    request: RequestDerived,
    services: AskServices,
    settings: AskSettings,
    run_id: str,
) -> AskOutcome:
    await _bind(services, settings, run_id)
    daemon = await services.open_daemon()
    try:
        gate = PolicyGate(
            client=daemon,
            audit=services.audit,
            key=services.key,
            run_id=run_id,
            data=services.policy_data,
        )
        gate_pass = await gate.gate(request)
        services.audit.append("config_snapshot", run_id=run_id, config_hash=settings.config_hash)
        return await _stages(
            request,
            services,
            daemon,
            gate_pass,
            run_id=run_id,
            settings=settings,
        )
    finally:
        await daemon.aclose()


async def run_ask(
    request: str,
    *,
    config: LoadedConfig,
    services: AskServices,
    options: AskOptions | None = None,
    run_id: str | None = None,
) -> AskOutcome:
    """Run ``martes ask`` for ``request`` and return its outcome, or raise a named error.

    The request is wrapped at the boundary. The run row is written first and finished with the
    outcome's status or, on an error, with the named error's status and exit before the error
    leaves. ``run_id`` is the caller's for the CLI's alert observation.
    """
    if type(request) is not str:
        raise TypeError("an ask request is text")
    settings = AskSettings.from_config(config, options)
    wrapped = RequestDerived(request)
    chosen_id = run_id if run_id is not None else secrets.token_hex(8)
    database = services.database
    ensure_runs(database)
    ensure_evidence_schema(database)
    ensure_retraction_schema(database)
    with run_scope(chosen_id):
        digest = services.key.keyed_hash(wrapped.reveal().encode("utf-8", "surrogatepass"))
        start_run(
            database,
            RunStart(
                run_id=chosen_id,
                mode="ask",
                started_at=format_ts(time.time()),
                request_byte_length=wrapped.byte_length,
                request_keyed_hash=digest,
                key_id=services.key.key_id,
            ),
        )
        try:
            outcome = await _execute(wrapped, services, settings, chosen_id)
        except BaseException as exc:
            finish_failed(database, chosen_id, exc)
            raise
        finish_run(database, chosen_id, status=outcome.status, exit_code=outcome.exit_code)
        return outcome

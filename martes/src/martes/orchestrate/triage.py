"""C-19 ``triage``: the database-only state machine for ``martes triage`` (design C-19).

One run is, in order::

    run row -> bind check -> daemon client -> GATE (C-02) -> config snapshot row
            -> interpret -> fetch -> dossier -> rank -> write-up -> validate -> render -> finish

* **The startup probe precedes the gate** (S-83): inside the run scope, after the run row and
  after the daemon client is opened, the classifier's ordered boot probe runs over the same seam
  -- version floor, tag and digest, the three malformed-shape validations, one positive
  known-polarity noul inference -- and any failure is ``ConfigLocked("models.classifier")``
  (exit 6) after the closed-key artifact is written (``martes.obs.startup_probe``). The run row
  finishes ``failed``.
* **The gate comes first.** The request is wrapped as ``RequestDerived`` at the boundary and
  judged by ``PolicyGate`` before any remote-role call: ``policy.classified`` is emitted inside the
  gate, and the run's ``GatePass`` exists only after a two-layer pass. A refusal is
  ``PolicyRefusal`` (fixed text, exit 2; exit 3 for ``classifier_unavailable``) after the gate's
  own single ``request_refused`` row. Every remote step (interpret and write-up) is carried by that
  pass (``GatePass.carrying``), so none can run without it.
* **The bind check precedes the daemon client** (``martes.orchestrate.bind``): a non-loopback or
  absent listener is exit 6 with nothing sent to the configured port; the container profile
  records ``not_observed_by_engine``. The result is on the run row.
* **Interpret** (C-06, prompt ``martes.prompt.query_spec``) returns a ``QuerySpec``, re-validated
  with ``QuerySpec.from_untrusted`` (hide-input): a bad output is ``TypedOutputFailed`` (exit 4)
  with a fixed code and no value. The spec is the only thing the later stages read of the request.
* **Fetch** hands the preset's ``required_elements`` to the fetcher, freezes the evidence
  snapshot, and carries ``FetchOutcome.space_groups`` and each ``SourceStatus.truncated`` forward.
* **Dossier and rank.** Dossiers are built over ``required_properties`` (the spec's filters and
  every criterion of the preset), the hazard list and mode, and ``rank_outcome`` ranks them.
  ``DossierBuild.skipped`` and ``candidate_set_complete`` become coverage gaps; nothing is dropped
  silently.
* **Write-up, validate, render.** The write-up prompt is assembled from the ranking, dossiers and
  evidence only (``martes.orchestrate.assemble``), validated by C-17, and the master result is
  rendered with the run's evidence index so citations link to their sources. A write-up that is
  withheld (typed output failed, a validation failure, a spend or time stop, nothing ranked) still
  renders, from stored values. A validator rejection is the ``triage_validate`` stage's named
  outcome ``validation_failed`` (the alertable count); the run goes on and exits 0.
* **Spend and time.** The cap (``spend.cap_per_run``) is checked before each remote call; reaching
  it is ``SpendCapReached`` (exit 7), or with ``--answer-on-spend-cap`` the ranking is returned
  with the write-up skipped (exit 1). ``--budget-minutes`` is the only clock: it bounds the
  optional write-up, never the ranking, and a stop there is exit 1.
* **Records.** ``start_run`` and ``finish_run`` frame the run row (no text column: the request's
  byte length and keyed hash only). One ``config_snapshot`` audit row is written for a run the
  gate admitted (a refused run's one audit row is the refusal). A run that ends outside the T-4
  exit table (exit 70) is left ``running``, as a crash leaves it: the row's exit code cannot
  hold 70.
* **Logging.** Each stage emits one registry line (``triage_<stage>``: ``duration_ms``, and
  ``reason_code`` and ``error_type`` when failed, from the closed vocabularies in
  ``martes.orchestrate.failure``), one span, and the registry counter. No line, span, row or
  error holds request text. Progress reports go to the result channel on an interval.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

from martes.audit import AuditKey, AuditWriter
from martes.config import LoadedConfig
from martes.contracts import ContractInvalid, RequestDerived
from martes.contracts.query_spec import QuerySpec
from martes.contracts.result import (
    MasterResult,
    ModelVersion,
    PromptVersion,
    SourceRef,
    Versions,
)
from martes.contracts.write_up import WriteUp
from martes.dossier import DossierBuild, build_dossiers
from martes.evidence import EvidenceSnapshot, FetchOutcome, freeze_snapshot
from martes.llm import (
    ChatResult,
    DaemonStartup,
    GatePass,
    OutputMode,
    RoleRegistry,
    TypedOutputFailed,
    ValidationFailed,
)
from martes.llm.classifier import ClassifierReply
from martes.llm.identity import TagEntry
from martes.llm.listen import read_listen_addresses
from martes.llm.roles import normalize_digest
from martes.obs import get_logger, run_scope, span
from martes.obs.context import stage_context
from martes.obs.counters import m1_counter
from martes.obs.records import format_ts
from martes.obs.startup_probe import StartupProbeSettings, probe_settings_of, run_startup_probe
from martes.orchestrate.assemble import interpret_input, write_up_input
from martes.orchestrate.bind import BindResult, ListenObserver, bind_error, check_daemon_bind
from martes.orchestrate.errors import SpendCapReached
from martes.orchestrate.failure import Failure, failure_of
from martes.orchestrate.progress import ProgressReport, ProgressSink, ProgressTracker, emit_progress
from martes.orchestrate.run_support import finish_failed, package_version
from martes.orchestrate.settings import TriageOptions, TriageSettings, resolve_preset
from martes.orchestrate.spend import SpendMeter
from martes.policy import PolicyData, PolicyGate
from martes.rank import RankOutcome, RankSettings, rank_outcome, required_properties
from martes.registry import package_registry, registry_tree_sha256
from martes.render import (
    build_master_result,
    master_result_hash,
    master_result_json,
    render,
)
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
from martes.state.retraction_schema import (
    ensure_retraction_schema,
    retracted_publication_ids,
)
from martes.state.runs import RunStatus
from martes.validate import (
    PARSE_CODE,
    SentenceFailure,
    ValidationContext,
    WriteUpVerdict,
    evidence_index,
    validate_writeup,
)

__all__ = [
    "INTERPRET_PROMPT",
    "MARTES_ROLE",
    "WRITEUP_PROMPT",
    "Fetcher",
    "TriageDaemon",
    "TriageOutcome",
    "TriageServices",
    "run_triage",
]

INTERPRET_PROMPT: Final = "martes.prompt.query_spec"
WRITEUP_PROMPT: Final = "martes.prompt.write_up"
MARTES_ROLE: Final = "martes"
CLASSIFIER_ROLE: Final = "classifier"
NO_CANDIDATES: Final = "no_candidates"
TIME_BUDGET: Final = "time_budget"
SPEND_CAP: Final = "spend_cap"
_VALIDATION_FAILED: Final = Failure("validation_failed", "ValidationFailed", 4)
_log = get_logger("martes.orchestrate")


class TriageDaemon(Protocol):
    """What a run needs of C-06 (``martes.llm.DaemonClient`` satisfies it)."""

    @property
    def registry(self) -> RoleRegistry: ...

    @property
    def startup(self) -> DaemonStartup: ...

    async def classify(self, request: RequestDerived) -> ClassifierReply: ...

    async def classify_fixed(
        self,
        state: str | Mapping[str, Any],
        questions: Mapping[str, Any],
        *,
        step: str,
        reason_override: str | None = None,
        timeout: float | None = None,
    ) -> ClassifierReply: ...

    async def read_tags(self) -> tuple[TagEntry, ...]: ...

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: GatePass,
        *,
        output_mode: OutputMode | None = None,
    ) -> ChatResult: ...

    async def aclose(self) -> None: ...


class Fetcher(Protocol):
    """What a run needs of C-07's fetch (``martes.evidence.EvidenceFetcher`` satisfies it)."""

    async def fetch(
        self,
        spec: QuerySpec,
        *,
        run_id: str,
        database: Database,
        preset_required_elements: Sequence[str] = (),
        clock: float | None = None,
    ) -> FetchOutcome: ...


@dataclass(frozen=True)
class TriageServices:
    """The collaborators of a run, built by the caller (``martes.orchestrate.compose`` builds the
    production set; a test builds its own offline set).

    ``open_daemon`` is called after the bind check, so a refused bind opens nothing.
    ``observe_listeners`` reads the listeners on the daemon's port (bare host only).
    ``policy_data`` is the gate's data tree: ``None`` loads the package's own.
    """

    database: Database
    audit: AuditWriter
    key: AuditKey
    fetcher: Fetcher
    open_daemon: Callable[[], Awaitable[TriageDaemon]]
    observe_listeners: ListenObserver = read_listen_addresses
    policy_data: PolicyData | None = None


@dataclass(frozen=True)
class TriageOutcome:
    """A finished run that gave an answer: complete (exit 0) or partial (exit 1).

    ``rendered`` is the master result in the configured style and format; ``result_json`` is the
    master-result file's text. Both print the one ``master_hash``.
    """

    run_id: str
    exit_code: int
    status: RunStatus
    result: MasterResult
    master_hash: str
    rendered: str
    result_json: str
    partial_reasons: tuple[str, ...] = ()


class _StageOutcome:
    """What a stage reports when it ends without raising: a soft failure, if it names one."""

    def __init__(self) -> None:
        self.failure: Failure | None = None


@dataclass
class _Run:
    """The mutable state of one run: its meters, timings, gaps and what it used."""

    settings: TriageSettings
    spend: SpendMeter
    tracker: ProgressTracker
    deadline: float | None
    timings: dict[str, float] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    partial: list[str] = field(default_factory=list)
    prompts: dict[str, PromptVersion] = field(default_factory=dict)

    @contextmanager
    def stage(self, name: str) -> Iterator[_StageOutcome]:
        """One stage: a span, the bound stage name and its registry line and counter."""
        event = f"triage_{name}"
        outcome = _StageOutcome()
        self.tracker.enter(name)
        started = time.monotonic()
        with stage_context(name), span(event, stage=name):
            try:
                yield outcome
            except Exception as exc:
                self._close(event, name, started, failure_of(exc))
                raise
            self._close(event, name, started, outcome.failure)

    def _close(self, event: str, name: str, started: float, failure: Failure | None) -> None:
        elapsed = time.monotonic() - started
        self.timings[name] = round(elapsed, 3)
        millis = round(elapsed * 1000.0, 3)
        if failure is None:
            _log.info(event, duration_ms=millis)
            m1_counter(f"{event}_count").add(outcome="ok")
        else:
            _log.error(
                event,
                duration_ms=millis,
                reason_code=failure.reason_code,
                error_type=failure.error_type,
            )
            m1_counter(f"{event}_count").add(outcome="failed", reason_code=failure.reason_code)
        self.tracker.note(f"{event}_{'ok' if failure is None else 'failed'}")

    def record(self, result: ChatResult) -> None:
        """Count a remote call's tokens and note the prompt it used."""
        self.spend.add(result.model_tag, result.input_tokens, result.output_tokens)
        self.prompts[result.prompt_id] = PromptVersion(
            id=result.prompt_id, version=result.prompt_version, sha256=result.prompt_sha256
        )

    def time_left(self) -> float | None:
        return None if self.deadline is None else self.deadline - time.monotonic()

    def skip_writeup(self, reason: str, gap: str) -> WriteUpVerdict:
        """The write-up is skipped on purpose (a spend or time stop): partial, and said so."""
        self.partial.append(reason)
        self.gaps.append(gap)
        return WriteUpVerdict(sentences=(), failures=(), reason=reason)


def _digest_of(value: str | None) -> str:
    normal = normalize_digest(value) if value is not None else None
    return normal if normal is not None else "unknown"


def _versions(run: _Run, daemon: TriageDaemon) -> Versions:
    """The versions of what this run used: the classifier and martes roles, and the prompts."""
    registry = package_registry()
    reported = {r.role: r.digest for r in daemon.startup.local_roles}
    models: list[ModelVersion] = []
    for role in (CLASSIFIER_ROLE, MARTES_ROLE):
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


def _no_progress(_report: ProgressReport) -> None:
    return None


async def run_triage(
    request: str,
    *,
    config: LoadedConfig,
    services: TriageServices,
    options: TriageOptions | None = None,
    run_id: str | None = None,
    progress: ProgressSink | None = emit_progress,
    progress_interval: float | None = None,
) -> TriageOutcome:
    """Run ``martes triage`` for ``request`` and return its outcome, or raise the named error.

    The errors are the T-4 named errors (``PolicyRefusal`` exit 2, ``DependencyUnavailable`` 3,
    ``TypedOutputFailed`` 4, ``ConfigInvalid`` 6, ``SpendCapReached`` 7 ...); the run row is
    finished with the matching status and exit code before the error leaves. ``progress`` is the
    sink of the interval reports (``None`` reports nothing); ``progress_interval`` overrides
    ``progress.interval_seconds`` (tests only).
    """
    if type(request) is not str:
        raise TypeError("a triage request is text")
    settings = TriageSettings.from_config(config, options)
    wrapped = RequestDerived(request)
    chosen_id = run_id if run_id is not None else secrets.token_hex(8)
    budget = settings.options.budget_minutes
    spend = SpendMeter(settings.spend_cap, settings.prices)
    run = _Run(
        settings=settings,
        spend=spend,
        tracker=ProgressTracker(lambda: spend.used),
        deadline=None if budget is None else time.monotonic() + budget * 60.0,
    )
    database = services.database
    interval = progress_interval if progress_interval is not None else settings.progress_interval
    ensure_runs(database)
    ensure_evidence_schema(database)
    ensure_retraction_schema(database)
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
            async with run.tracker.ticking(interval, progress or _no_progress):
                outcome = await _execute(
                    wrapped,
                    run,
                    services,
                    chosen_id,
                    probe_settings_of(config.snapshot, config.data_dir),
                )
        except BaseException as exc:
            finish_failed(database, chosen_id, exc)
            raise
        finish_run(database, chosen_id, status=outcome.status, exit_code=outcome.exit_code)
        return outcome


async def _bind(run: _Run, services: TriageServices, run_id: str) -> None:
    """The A9 bind check: record the result, refuse a bad bind with nothing sent."""
    run.tracker.enter("bind")
    settings = run.settings
    result: BindResult = await check_daemon_bind(
        settings.profile, settings.bind_port, services.observe_listeners
    )
    set_daemon_bind_check(services.database, run_id, result)
    m1_counter("daemon_bind_check_count").add(profile=settings.profile, result=result)
    error = bind_error(result)
    if error is None:
        _log.info("daemon_bind_check")
        return
    _log.error("daemon_bind_check", reason_code="configuration_error", error_type="ConfigInvalid")
    raise error


async def _execute(
    request: RequestDerived,
    run: _Run,
    services: TriageServices,
    run_id: str,
    probe: StartupProbeSettings,
) -> TriageOutcome:
    await _bind(run, services, run_id)
    run.tracker.enter("daemon")
    daemon = await services.open_daemon()
    try:
        # The classifier's ordered boot probe (S-83): inside the run scope, after the run row
        # and after the client is opened, before the gate and its first remote call. A failure
        # raises ``ConfigLocked`` (exit 6) after the probe artifact is written.
        await run_startup_probe(daemon, probe, run_id=run_id)
        run.tracker.enter("gate")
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
        return await _stages(request, run, services, daemon, gate_pass, run_id)
    finally:
        await daemon.aclose()


async def _interpret(
    request: RequestDerived, run: _Run, daemon: TriageDaemon, gate_pass: GatePass
) -> QuerySpec:
    with run.stage("interpret"):
        run.spend.check()
        document = interpret_input(request, package_registry(), mode="triage")
        result = await daemon.chat(MARTES_ROLE, INTERPRET_PROMPT, gate_pass.carrying(document))
        run.record(result)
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


async def _stages(
    request: RequestDerived,
    run: _Run,
    services: TriageServices,
    daemon: TriageDaemon,
    gate_pass: GatePass,
    run_id: str,
) -> TriageOutcome:
    database = services.database
    registry = package_registry()
    settings = run.settings
    spec = await _interpret(request, run, daemon, gate_pass)
    set_query_spec(database, run_id, spec)
    preset_id = resolve_preset(spec, settings.preset, registry)

    with run.stage("fetch"):
        if run.spend.reached and not settings.options.answer_on_spend_cap:
            raise SpendCapReached
        preset = None if preset_id is None else registry.get_preset(preset_id)
        fetched = await services.fetcher.fetch(
            spec,
            run_id=run_id,
            database=database,
            preset_required_elements=() if preset is None else tuple(preset.required_elements),
        )
        snapshot = freeze_snapshot(database, run_id=run_id)
    sources = [
        SourceRef(provider=s.provider, database_version=s.database_version)
        for s in fetched.sources
        if s.status == "ok"
    ]
    run.gaps.extend(f"unavailable_{s.provider}" for s in fetched.sources if s.status != "ok")

    rank_settings = RankSettings(
        preset=preset_id,
        weights=settings.weights,
        missing_rules=settings.missing_rules,
        truncated_providers=tuple(sorted(s.provider for s in fetched.sources if s.truncated)),
    )
    with run.stage("dossier"):
        built = build_dossiers(
            snapshot,
            properties=required_properties(spec, rank_settings, registry),
            hazards=settings.hazards,
            mode=settings.hazard_mode(preset_id),
            space_groups=fetched.space_groups,
        )
    skipped: dict[str, int] = {}
    for _candidate, reason in built.skipped:
        skipped[reason] = skipped.get(reason, 0) + 1
    run.gaps.extend(f"dossier_skipped_{reason}" for reason in sorted(skipped))

    with run.stage("rank"):
        ranked = rank_outcome(spec, snapshot, built.dossiers, rank_settings)
    if not ranked.candidate_set_complete:
        run.gaps.append("candidate_set_incomplete")

    verdict = await _write_up(run, daemon, gate_pass, spec, ranked, built, snapshot)
    return _render(run, spec, snapshot, ranked, built, verdict, sources, daemon, run_id, database)


async def _chat_within(
    run: _Run, daemon: TriageDaemon, gate_pass: GatePass, document: str
) -> ChatResult | None:
    """The write-up call, bounded by the time budget; ``None`` if the budget ended it."""
    budget = asyncio.timeout(run.time_left())
    try:
        async with budget:
            return await daemon.chat(MARTES_ROLE, WRITEUP_PROMPT, gate_pass.carrying(document))
    except TimeoutError:
        if budget.expired():
            return None
        raise  # the daemon's own timeout is its error, not the budget's end


async def _write_up(
    run: _Run,
    daemon: TriageDaemon,
    gate_pass: GatePass,
    spec: QuerySpec,
    ranked: RankOutcome,
    built: DossierBuild,
    snapshot: EvidenceSnapshot,
) -> WriteUpVerdict:
    """The write-up and its validation; any way it ends without sentences is a withheld verdict."""
    ranking = ranked.result
    if not ranking.ranked:
        return WriteUpVerdict(sentences=(), failures=(), reason=NO_CANDIDATES)
    if run.spend.reached:
        # Reachable only with ``--answer-on-spend-cap``: the fetch stage refuses otherwise.
        return run.skip_writeup(SPEND_CAP, "spend_cap_reached")
    left = run.time_left()
    if left is not None and left <= 0:
        return run.skip_writeup(TIME_BUDGET, "time_budget_reached")
    output: WriteUp | None = None
    timed_out = False
    with run.stage("writeup"):
        document = write_up_input(spec, ranking, built.dossiers, snapshot)
        try:
            result = await _chat_within(run, daemon, gate_pass, document)
        except (TypedOutputFailed, ValidationFailed):
            # The write-up alone degrades: ranking and citations stand (design T-6, B-3).
            result = None
        else:
            timed_out = result is None
        if result is not None:
            run.record(result)
            if isinstance(result.output, WriteUp):
                output = result.output
    if timed_out:
        return run.skip_writeup(TIME_BUDGET, "time_budget_reached")
    if output is None:
        return WriteUpVerdict.withheld(SentenceFailure(None, PARSE_CODE))
    with run.stage("validate") as checked:
        verdict = validate_writeup(
            output, ValidationContext.build(snapshot, ranking, built.dossiers)
        )
        if not verdict.validated:
            checked.failure = _VALIDATION_FAILED
    return verdict


def _render(
    run: _Run,
    spec: QuerySpec,
    snapshot: EvidenceSnapshot,
    ranked: RankOutcome,
    built: DossierBuild,
    verdict: WriteUpVerdict,
    sources: Sequence[SourceRef],
    daemon: TriageDaemon,
    run_id: str,
    database: Database,
) -> TriageOutcome:
    settings = run.settings
    with run.stage("render"):
        result = build_master_result(
            run_id=run_id,
            query_spec=spec,
            effective_config_hash=settings.config_hash,
            outcome=ranked,
            dossiers=built.dossiers,
            verdict=verdict,
            sources=sources,
            versions=_versions(run, daemon),
            timings=run.timings,
            spend_used=run.spend.used,
            gaps=run.gaps,
        )
        rendered = render(
            result,
            settings.render,
            evidence=evidence_index(snapshot),
            retracted=retracted_publication_ids(database),
        )
        result_json = master_result_json(result)
    partial = bool(run.partial)
    return TriageOutcome(
        run_id=run_id,
        exit_code=1 if partial else 0,
        status="partial" if partial else "complete",
        result=result,
        master_hash=master_result_hash(result),
        rendered=rendered,
        result_json=result_json,
        partial_reasons=tuple(run.partial),
    )

"""The C-06 daemon client: the only product object that sends to the daemon (design T-3 C-06).

``DaemonClient.start`` runs the single-daemon floor checks C-06 owns, in this order, and refuses
to start on any failure:

* **check 2, endpoint locality** -- ``MARTES_OLLAMA_URL`` (already shape-checked by C-01) is
  resolved once and pinned by C-04 (``pin_daemon_endpoint``). A refusal is
  ``ConfigLocked("daemon.endpoint")`` (exit 6), raised before any client exists, so no byte
  leaves. It proves the endpoint is on this host, not which model answers;
* **bare-host profile only: the listen check** (``martes.llm.listen``). Any
  non-loopback listener on the daemon's port is ``ConfigLocked("daemon.endpoint")``. A listing
  that shows no listener is checked against the daemon itself: an unreachable daemon is
  ``DependencyUnavailable`` (exit 3); a daemon that answers while invisible to the listing is
  refused (``daemon_listen_unverified``);
* **check 3, explicit provider arguments** -- the provider always gets ``base_url``, a fixed
  non-secret ``api_key`` literal (martes holds no key; the ``daemon`` zone strips the header
  anyway) and C-04's client as ``http_client``, so no SDK falls back to ambient variables;
* **check 9, the version record** -- ``GET /api/version``; a change from
  ``daemon.expected_version`` logs ``daemon_version_changed`` (a warning: a record, not an
  identity check);
* **check 4, the startup role-class check** for every configured local role, with no chat or
  embed request sent (``martes.llm.identity``): ``ConfigLocked("models.<role>")`` on failure.

Calls:

* ``chat`` -- a remote-role chat. It needs a ``StructuredInputPass`` or a pass minted for this
  run (``GatePass``, ``RenderPass`` or ``DocumentPass``, ``martes.llm.gate``), checked in code
  before the provider is invoked
  (``GatePassMissing`` otherwise); the user message is built from the pass's fixtures (or, for a
  ``GatePass``, ``RenderPass`` or ``DocumentPass``, its payload / document / payload) and nothing
  else; one ledger row per request (``martes.llm.model``);
* ``remote_model`` -- the same checked, ledgered model, for agents the engine composes itself
  (harness children; PT-6);
* ``classify`` -- the classifier role on the decision route ``/v1/systemone``
  (``martes.llm.classifier``): the request is a ``RequestDerived``, the call is
  tainted, and the same **check 7 before/after check** runs around it. There is no pass: the
  classifier runs before the gate by design, and its protection is the role-class check and this
  identity check. One request is in flight at a time and the call has a hard timeout (the pinned
  60 s, ``daemon.classifier_timeout_seconds``). The body carries exactly the four keys
  ``{model, state, questions, keep_alive}`` and never ``images``, ``options``, ``stream``,
  ``format`` or ``think``. ``DaemonClient`` returns the sealed record of the validated answers
  (``ClassifierReply``); C-02 composes from it. The identity check raises **before** any
  ``GatePass`` can be issued: the issuer takes the reply this call returns, and this call raises
  instead of returning it when the check fails.
* ``classify_fixed`` -- the same transport, zone, lock, ledger, counters and seal, for call
  bodies whose ``state``/``questions`` are the caller's package-fixed values rather than a
  ``RequestDerived`` request round-trip: the startup probe's entry point (the design
  record). It runs **no** identity check of its own (the probe checks tag and
  digest itself, before its first POST) and never validates the questions it sends (its
  deliberately-malformed payloads are its purpose); a route status of 400/422 raises
  ``ValidationFailed(step, "classifier_response_invalid")`` as the shape refusal, everything
  else non-200 raises ``DependencyUnavailable`` as at the product path. The ledger row is the
  probe's: every non-pass outcome -- a status outside
  ``{200, 400, 422}``, a transport failure or the budget cap -- rows ``probe_daemon_error``;
  the refused shape rows ``reason_override`` (``probe_shape_refused``, a ledger reason only)
  and a 2xx rows ``ok``. The intrinsic C-06 reason survives on the raised error; the product
  call's row keeps its intrinsic reasons.
* ``embed`` -- the embedding role on ``/api/embed``, with **check 7, the before/after check**:
  the role's ``/api/tags`` entry is read immediately before and after the call. A failure before
  the call refuses it with ``possible_disclosure: false``; a change or failure after it discards
  the result with ``possible_disclosure: true``, because the request may already have reached
  the daemon's cloud and martes cannot see whether it did. Either way: ``ModelIdentityChanged``
  (exit 6), the ``model_identity_changed`` event at ``error`` and a C-22 audit row with
  ``possible_disclosure`` and ``payload_class``.

* **The meter site (design §B.9.5).** ``chat`` bills one settle per call in a
  ``finally`` around its ``agent.run``, from ``LedgeredModel.settle_usage()``: every successful
  HTTP response is billed even when the call then fails typed output or exhausts its retries,
  and a settle of ``(0, 0)`` (no successful response) writes no entry. The embedding path bills
  at its own call site. A client that carries a run's ``SpendMeter`` is therefore billed at
  ``chat()``/``embed()``; a client without a meter (a harness child's) is billed by its caller.
  The stage is read from the bound ``stage_context``, so a call inside a ``martes.stage/1`` stage
  bills that stage and a call outside one bills nothing. The wire pass supplies a sink that
  writes the ``stage_spend`` row from the returned entry, so the table cannot drift from the
  meter.

* **The pre-dispatch check.** The two billing sites are also the two check sites:
  ``chat`` checks the meter before dispatch and the embedding path checks it before its request,
  under the **same** guard as the billing site (``_check_spend``: no meter, or no stage in
  ``STAGE_ORDER``, means no check). ``classify`` is never a check site -- it is not a billing
  site. The rule is stage-gated, not price-gated, so an ``embed`` at a reached cap is refused by
  design although it bills ``$0``. **The residual:** one ``chat()`` is up to
  ``1 + OUTPUT_RETRIES`` = three requests billed as one summed entry, so a call admitted just
  below the cap can bill past it by up to two further requests; the cap stops the *next* call,
  never one in flight.

Shipped content is the package's only (S28-14): ``start`` accepts ``prompts`` and ``fixtures``
only when they are the package's own registry and manifest and refuses any other; ``chat``'s
fixture lane is exactly a ``StructuredInputPass`` (no subclass), beside the two minted kinds it
also admits (``GatePass`` and ``RenderPass``); ``embed`` reads only parts that
``package_content`` verifies against the package manifest, and embeds their verified bytes.

Every agent runs with ``InstrumentationSettings(include_content=False)``. No product code here
reads the daemon's files.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import TYPE_CHECKING, Any, Final, NoReturn, cast

from pydantic_ai import Agent
from pydantic_ai.capabilities import Instrumentation
from pydantic_ai.exceptions import UnexpectedModelBehavior, UsageLimitExceeded
from pydantic_ai.messages import BinaryContent, UserContent
from pydantic_ai.models.instrumented import InstrumentationSettings
from pydantic_ai.models.ollama import OllamaModel
from pydantic_ai.providers.ollama import OllamaProvider
from pydantic_ai.usage import UsageLimits

from martes.audit import AuditError, AuditWriter
from martes.config import ConfigInvalid, ConfigLocked, LoadedConfig
from martes.contracts import ContractModel, RequestDerived
from martes.contracts.stage import STAGE_ORDER, StageName
from martes.contracts.vocabulary_query import VocabularyQuery
from martes.egress import (
    DaemonEndpoint,
    DaemonProfile,
    DaemonZone,
    DependencyError,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    GatePassMissing,
    egress_client,
    pass_scope,
    pin_daemon_endpoint,
)
from martes.fixtures.loader import (
    FixtureManifest,
    PersistText,
    ShippedFixture,
    package_content,
    package_text,
)
from martes.llm.classifier import (
    CLASSIFIER_PROMPT_ID,
    CLASSIFIER_STEP,
    PINNED_QUESTIONS,
    ClassifierReply,
    build_body,
    build_probe_body,
    load_wrapper,
    mint_reply,
    parse_answers,
    parse_envelope,
    wrapper_for_pin,
)
from martes.llm.embeddings import EmbeddingResult, embed_body, parse_embeddings
from martes.llm.errors import (
    DocumentPassRefused,
    LlmPathRefused,
    ModelIdentityChanged,
    ModelUnavailable,
    TypedOutputFailed,
    ValidationFailed,
)
from martes.llm.gate import (
    DOCUMENT_PASS_MODEL_ROLE,
    DocumentPass,
    GatePass,
    RenderPass,
    document_pass_admitted,
    gate_pass_admitted,
    render_pass_admitted,
)
from martes.llm.identity import (
    TagEntry,
    TagsUnreadable,
    check_local_entry,
    find_entry,
    identity_change,
    parse_tags,
)
from martes.llm.ledger import CallLedger, CallTimer, require_run
from martes.llm.listen import ListenReport, read_listen_addresses
from martes.llm.model import (
    CONTRACT_OUTPUT_MODES,
    DAEMON_SERVICE,
    LedgeredModel,
    OutputMode,
    output_spec,
)
from martes.llm.passes import (
    PayloadClass,
    StructuredInputPass,
    refuse_request_derived,
    request_derived_refused,
)
from martes.llm.prompts import (
    PromptRegistry,
    PromptTemplate,
    package_prompt_registry,
    package_template,
)
from martes.llm.roles import (
    EMBED_PATH,
    PROMPT_ROLE_BINDINGS,
    SYSTEMONE_PATH,
    RoleBinding,
    RoleRegistry,
    build_registry,
)
from martes.obs import counter, get_logger, span
from martes.obs.context import current_stage
from martes.obs.counters import m1_counter
from martes.state import Database, ensure_ledger

if TYPE_CHECKING:
    import httpx2

    from martes.orchestrate.spend import CallKind, SpendEntry, SpendMeter

__all__ = [
    "CLASSIFIER_TIMEOUT_SECONDS",
    "NO_KEY",
    "OUTPUT_RETRIES",
    "TAGS_PATH",
    "VERSION_PATH",
    "ChatResult",
    "DaemonClient",
    "DaemonStartup",
    "DaemonVersion",
    "RoleReport",
]

TAGS_PATH: Final = "/api/tags"
VERSION_PATH: Final = "/api/version"
OPENAI_ROOT: Final = "/v1"
# The SDK requires a non-empty key. martes holds none (a recorded decision): this fixed literal is not a
# secret, and the daemon zone strips the Authorization header before any byte leaves.
NO_KEY: Final = "martes-holds-no-key"
OUTPUT_RETRIES: Final = 2
_VERSION: Final = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}")
_ENDPOINT_KEY: Final = "daemon.endpoint"
# The classifier timeout is pinned at 60 s and never loosened; a key only tightens it.
CLASSIFIER_TIMEOUT_SECONDS: Final = 60
DEFAULT_KEEP_ALIVE: Final = "5m"

_log = get_logger("martes.llm")


@dataclass(frozen=True)
class DaemonVersion:
    """The daemon's reported version, and the site's expected version (design T-4 check 9)."""

    reported: str
    expected: str | None

    @property
    def changed(self) -> bool:
        return self.expected is not None and self.reported != self.expected


@dataclass(frozen=True)
class RoleReport:
    """One role as the daemon lists it (``doctor``: per-role tag, remote fields and digest)."""

    role: str
    locality: str
    status: str
    tag: str | None
    listed: bool
    remote_model: str | None
    remote_host: str | None
    digest: str | None
    digest_pin: str | None


@dataclass(frozen=True)
class DaemonStartup:
    """What one engine start checked and recorded."""

    endpoint: DaemonEndpoint
    profile: DaemonProfile
    version: DaemonVersion
    listen: ListenReport | None
    local_roles: tuple[RoleReport, ...]


@dataclass(frozen=True)
class ChatResult:
    """A remote-role chat's typed output and its record. No text is kept for the ledger.

    ``persist_text`` is the pass's rule: with ``never`` the caller keeps no text of this call.
    """

    output: ContractModel
    role: str
    model_tag: str
    prompt_id: str
    prompt_version: str
    prompt_sha256: str
    output_mode: OutputMode
    requests: int
    input_tokens: int
    output_tokens: int
    call_ids: tuple[int, ...]
    persist_text: PersistText


def _container(profile: str) -> DaemonProfile:
    return "container_profile" if profile == "container" else "bare_host"


def _instrumentation() -> Instrumentation:
    return Instrumentation(settings=InstrumentationSettings(include_content=False))


def _locked(reason_code: str) -> ConfigLocked:
    return ConfigLocked(_ENDPOINT_KEY, layer="environment", reason_code=reason_code)


def _user_content(
    granted: StructuredInputPass | GatePass | RenderPass | DocumentPass,
) -> list[UserContent]:
    content: list[UserContent] = []
    if type(granted) is GatePass:
        # A gate pass's user content is its payload; its fixtures only carry tool definitions.
        for value in granted.payload:
            content.append(value.reveal() if isinstance(value, RequestDerived) else value)
        if not content:
            raise LlmPathRefused("gate_pass_without_payload")
        return content
    if type(granted) is DocumentPass:
        # A document pass's user content is its ``str`` payload; it carries no fixtures and no
        # binaries, so an image can never ride it (the binding refuses one that is not bound).
        content.extend(granted.payload)
        return content
    if type(granted) is RenderPass:
        # A render pass's user content is its transcription document and its one page image
        # (F65-B, F91): the image rides no other pass kind.
        content.append(granted.prompt_input)
        content.append(BinaryContent(data=granted.image, media_type="image/png"))
        return content
    for part in granted.parts:
        verified = package_content(part)
        if verified is None:
            raise TypeError("a pass part is not a fixture of the package manifest")
        fixture, data = verified
        text = package_text(part)
        if text is not None:
            content.append(text)
        else:
            content.append(BinaryContent(data=data, media_type=fixture.media_type))
    return content


class DaemonClient:
    """See the module docstring. Build with ``DaemonClient.start``; close with ``aclose``."""

    def __init__(
        self,
        *,
        registry: RoleRegistry,
        endpoint: DaemonEndpoint,
        profile: DaemonProfile,
        http: httpx2.AsyncClient,
        provider: OllamaProvider,
        audit: AuditWriter,
        ledger: CallLedger,
        prompts: PromptRegistry,
        keep_alive: str = DEFAULT_KEEP_ALIVE,
        classifier_timeout: float = CLASSIFIER_TIMEOUT_SECONDS,
        meter: SpendMeter | None = None,
        spend_sink: Callable[[SpendEntry], None] | None = None,
    ) -> None:
        self._registry = registry
        self._endpoint = endpoint
        self._profile: DaemonProfile = profile
        self._http = http
        self._provider = provider
        self._audit = audit
        self._ledger = ledger
        self._prompts = prompts
        self._keep_alive = keep_alive
        self._classifier_timeout = min(float(classifier_timeout), float(CLASSIFIER_TIMEOUT_SECONDS))
        self._classify_lock = asyncio.Lock()
        self._startup: DaemonStartup | None = None
        self._meter = meter
        self._spend_sink = spend_sink

    # ------------------------------------------------------------------ lifecycle

    @classmethod
    async def start(
        cls,
        config: LoadedConfig,
        *,
        policy: EgressPolicy,
        audit: AuditWriter,
        database: Database,
        prompts: PromptRegistry | None = None,
        fixtures: FixtureManifest | None = None,
        meter: SpendMeter | None = None,
        spend_sink: Callable[[SpendEntry], None] | None = None,
    ) -> DaemonClient:
        """Run the startup checks and return a ready client (see the module docstring).

        ``prompts`` and ``fixtures`` are accepted only as the package's own registry and manifest
        (``TypeError`` otherwise): what is shipped is never the caller's to supply.
        """
        if prompts is not None and not (
            type(prompts) is PromptRegistry and prompts.is_package is True
        ):
            raise TypeError("DaemonClient uses the package prompt registry only")
        if fixtures is not None and not (
            type(fixtures) is FixtureManifest and fixtures.is_package is True
        ):
            raise TypeError("DaemonClient uses the package fixture manifest only")
        registry = build_registry(config.snapshot)
        profile = _container(config.profile)
        gateway = config.snapshot.value("daemon.gateway_address")
        try:
            endpoint = await pin_daemon_endpoint(
                config.endpoint.base_url,
                profile=profile,
                refused=policy.refused,
                gateway_address=gateway if isinstance(gateway, str) else None,
            )
        except EgressRefused as refusal:
            raise _locked(refusal.reason_code) from None
        ensure_ledger(database)
        transport = EgressTransport(
            policy=policy, zone=DaemonZone(endpoint, registry.zone_role_tags()), audit=audit
        )
        http = egress_client(transport, base_url=endpoint.origin)
        provider = OllamaProvider(
            base_url=endpoint.origin + OPENAI_ROOT, api_key=NO_KEY, http_client=http
        )
        keep_alive = config.snapshot.value("daemon.keep_alive")
        timeout = config.snapshot.value("daemon.classifier_timeout_seconds")
        client = cls(
            registry=registry,
            endpoint=endpoint,
            profile=profile,
            http=http,
            provider=provider,
            audit=audit,
            ledger=CallLedger(database),
            prompts=package_prompt_registry(),
            keep_alive=keep_alive if isinstance(keep_alive, str) else DEFAULT_KEEP_ALIVE,
            classifier_timeout=(
                timeout
                if isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0
                else CLASSIFIER_TIMEOUT_SECONDS
            ),
            meter=meter,
            spend_sink=spend_sink,
        )
        try:
            with span("llm_daemon_startup", endpoint_id=endpoint.endpoint_id):
                listen = await client._check_listen() if profile == "bare_host" else None
                expected = config.snapshot.value("daemon.expected_version")
                version = await client._read_version(
                    expected if isinstance(expected, str) else None
                )
                local = await client._startup_role_check()
        except BaseException:
            await client.aclose()
            raise
        client._startup = DaemonStartup(endpoint, profile, version, listen, local)
        _log.info("llm_daemon_ready", endpoint_id=endpoint.endpoint_id)
        return client

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> DaemonClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    @property
    def registry(self) -> RoleRegistry:
        return self._registry

    @property
    def endpoint(self) -> DaemonEndpoint:
        return self._endpoint

    @property
    def startup(self) -> DaemonStartup:
        if self._startup is None:
            raise LlmPathRefused("daemon_client_not_started")
        return self._startup

    # ------------------------------------------------------------------ daemon reads

    async def _get(self, path: str) -> bytes:
        response = await self._http.get(path)
        if response.status_code != 200:
            raise DependencyUnavailable(DAEMON_SERVICE, "daemon_read_failed")
        return bytes(response.content)

    async def read_tags(self) -> tuple[TagEntry, ...]:
        """The daemon's model list (``GET /api/tags``)."""
        body = await self._get(TAGS_PATH)
        try:
            return parse_tags(body)
        except TagsUnreadable as problem:
            raise DependencyUnavailable(DAEMON_SERVICE, problem.reason_code) from None

    async def _read_version(self, expected: str | None) -> DaemonVersion:
        body = await self._get(VERSION_PATH)
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise DependencyUnavailable(DAEMON_SERVICE, "daemon_version_unreadable") from None
        reported = document.get("version") if isinstance(document, dict) else None
        if not isinstance(reported, str) or _VERSION.fullmatch(reported) is None:
            raise DependencyUnavailable(DAEMON_SERVICE, "daemon_version_unreadable")
        version = DaemonVersion(reported=reported, expected=expected)
        if version.changed:
            counter("daemon_version_changed_count").add()
            _log.warning("daemon_version_changed", endpoint_id=self._endpoint.endpoint_id)
        return version

    async def _check_listen(self) -> ListenReport | None:
        report = await read_listen_addresses(self._endpoint.port)
        if report is None or not report.addresses:
            await self._get(VERSION_PATH)
            self._listen_refused("daemon_listen_unverified")
        if report.non_loopback:
            self._listen_refused("daemon_listen_not_loopback")
        return report

    def _listen_refused(self, reason_code: str) -> NoReturn:
        refusal = _locked(reason_code)
        counter("llm_listen_refused_count").add(reason_code=reason_code)
        _log.exception_event(
            "daemon_listen_refused",
            refusal,
            reason_code=reason_code,
            endpoint_id=self._endpoint.endpoint_id,
        )
        raise refusal

    async def _startup_role_check(self) -> tuple[RoleReport, ...]:
        local = self._registry.configured("local")
        if not local:
            return ()
        entries = await self.read_tags()
        reports: list[RoleReport] = []
        for binding in local:
            entry = find_entry(entries, binding.tag or "")
            problem = check_local_entry(binding, entry, self._registry.remote_name_suffixes)
            if problem is not None:
                refusal = ConfigLocked(
                    f"models.{binding.role}", layer=binding.layer, reason_code=problem
                )
                counter("llm_role_class_refused_count").add(role=binding.role, reason_code=problem)
                _log.exception_event(
                    "role_class_refused",
                    refusal,
                    reason_code=problem,
                    role=binding.role,
                    model_tag=binding.tag,
                )
                raise refusal
            reports.append(_report(binding, entry))
        return tuple(reports)

    async def role_report(self) -> tuple[RoleReport, ...]:
        """Every role as the daemon lists it now (for ``doctor``). Reads ``/api/tags`` once."""
        entries = await self.read_tags()
        return tuple(
            _report(b, find_entry(entries, b.tag) if b.tag else None)
            for b in self._registry.bindings.values()
        )

    # ------------------------------------------------------------------ remote-role chat

    def _remote_binding(self, role: str) -> RoleBinding:
        binding = self._registry.binding(role)
        if binding.spec.locality != "remote":
            raise LlmPathRefused("role_not_remote")
        if binding.tag is None:
            raise ConfigInvalid(
                f"models.{role}.tag", layer=binding.layer, reason_code="role_tag_unset"
            )
        return binding

    def _prompt_for(self, binding: RoleBinding, prompt_id: str) -> PromptTemplate:
        prompt = self._prompts.get(prompt_id)
        if PROMPT_ROLE_BINDINGS.get(prompt.role, prompt.role) != binding.role:
            raise LlmPathRefused("prompt_role_mismatch")
        return prompt

    def remote_model(
        self, role: str, prompt_id: str, *, output_mode: OutputMode | None = None
    ) -> LedgeredModel:
        """The checked, ledgered model for a remote role and prompt (see the module docstring)."""
        binding = self._remote_binding(role)
        prompt = self._prompt_for(binding, prompt_id)
        mode = CONTRACT_OUTPUT_MODES[prompt.contract_id] if output_mode is None else output_mode
        tag = binding.tag or ""
        inner = OllamaModel(tag, provider=self._provider, settings={"max_retries": 0})
        return LedgeredModel(
            inner, binding=binding, prompt=prompt, output_mode=mode, ledger=self._ledger
        )

    def _metered_call(self) -> tuple[SpendMeter, StageName] | None:
        """The meter and stage a metered call belongs to, or ``None`` when it is not metered.

        This is the one guard both the check site (``_check_spend``) and the billing site
        (``_record_spend``) use, so the two cannot drift: a client without a meter, or a call
        outside a ``martes.stage/1`` stage, is neither checked nor billed. The stage is read from
        the bound ``stage_context`` (design §B.9.5); a call made outside one (a startup probe, a
        M1/M2 stage that is not a ``martes.stage/1`` stage) is unbilled.
        """
        if self._meter is None:
            return None
        stage = current_stage()
        if stage is None or stage not in STAGE_ORDER:
            return None
        return self._meter, cast(StageName, stage)

    def _check_spend(self) -> None:
        """Refuse the next metered call before it is dispatched, under the billing site's guard.

        The check-site set is exactly the ``_record_spend`` call-site set -- ``chat`` and the
        embedding path, never ``classify`` (F27). The guard is ``_metered_call``: no meter, or no
        stage in ``STAGE_ORDER``, means no check. The rule is **stage-gated**, not price-gated,
        so an ``embed`` at a reached cap is refused by design even though it bills ``$0``.

        The residual is unchanged by the check: one ``chat()`` is up to ``1 + OUTPUT_RETRIES`` =
        three requests billed as one summed entry, so a cap that is not yet reached admits a call
        that can bill past it by up to two further requests.
        """
        metered = self._metered_call()
        if metered is None:
            return
        meter, stage = metered
        meter.check(stage=stage)

    def _record_spend(
        self,
        tag: str,
        input_tokens: int,
        output_tokens: int,
        *,
        call_kind: CallKind,
        model_tag: str | None = None,
    ) -> None:
        """Bill one metered call at its billing site, if this client carries a run's meter.

        ``chat`` calls this once from its ``finally`` (the model's settled usage, whichever way
        the call ended); the embedding path calls it at its own call site. The stage is read by
        ``_metered_call``, the same guard the pre-dispatch check uses, so a checked call and a
        billed call agree on their stage. The optional sink is the wire pass's: it turns the
        returned entry into the ``stage_spend`` row at the same billing site, so the table cannot
        drift from the meter by construction.
        """
        metered = self._metered_call()
        if metered is None:
            return
        meter, stage = metered
        entry = meter.record(
            tag,
            input_tokens,
            output_tokens,
            stage=stage,
            call_kind=call_kind,
            model_tag=model_tag,
        )
        if self._spend_sink is not None:
            self._spend_sink(entry)

    def set_spend_sink(self, sink: Callable[[SpendEntry], None] | None) -> None:
        """Install (or clear) the call-site sink that persists each metered entry.

        The sink belongs to one run, so the wire pass installs it when the run starts and clears
        it in the same run's ``finally``; a client reused for a second run must not carry the
        first run's writer.
        """
        self._spend_sink = sink

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: StructuredInputPass | GatePass | RenderPass | DocumentPass,
        *,
        output_mode: OutputMode | None = None,
    ) -> ChatResult:
        """One remote-role chat over the pass's content, with bounded output retries.

        Under a ``StructuredInputPass`` the user message is the pass's fixtures. Under a
        ``GatePass`` (a minted pass of this run, made to carry one call's payload with
        ``GatePass.carrying``) it is the pass's payload; the pass's fixtures are not user content.
        Under a ``RenderPass`` (a minted page image of this run) it is the pass's transcription
        document and its one page image; the pass binds the role and the prompt, and a mismatch
        refuses with ``LlmPathRefused("render_pass_prompt_mismatch")`` here -- **before**
        ``remote_model`` builds or dispatches anything (F81, IO-R8-E1/E2). Under a ``DocumentPass``
        (a minted pass of this run for one admitted document row) it is the pass's ``str`` payload;
        the pass binds the model role ``DOCUMENT_PASS_MODEL_ROLE``, and any other role refuses
        ``DocumentPassRefused("document_pass_role_mismatch")`` here -- also before ``remote_model``.

        The meter is checked before dispatch, under the same guard as the billing site
        (``_check_spend``): a client carrying a run's meter refuses at a reached cap with
        ``SpendCapReached`` (exit 7) and sends nothing.

        The call is billed once here, in a ``finally`` around ``agent.run`` from the model's
        ``settle_usage()``, so a failed typed output still pays for every response the daemon
        returned. ``ChatResult.persist_text`` is therefore applied **after** the call is billed:
        the returned policy describes a call that has already paid, never one that might not.
        """
        require_run()
        gate = gate_pass_admitted(granted)
        render = render_pass_admitted(granted)
        document = document_pass_admitted(granted)
        if (
            type(granted) is not StructuredInputPass
            and gate is None
            and render is None
            and document is None
        ):
            # A request-derived value is not a pass: recorded, then refused as a missing pass.
            request_derived_refused(granted, site="chat")
            refusal = GatePassMissing()
            counter("llm_pass_refused_count").add(role=role)
            _log.exception_event("llm_pass_refused", refusal, reason_code=refusal.reason_code)
            raise refusal
        if document is not None and role != DOCUMENT_PASS_MODEL_ROLE:
            # The pass binds the one model role the document lane uses (S88). Early and zero-cost,
            # before ``remote_model``: no ledger row, no counter, no event.
            raise DocumentPassRefused("document_pass_role_mismatch")
        if render is not None and (render.role != role or render.prompt_id != prompt_id):
            # The pass binds the role and the prompt it was minted for (F81). This refusal is
            # placed before ``remote_model`` so a mismatched image never dispatches, and it costs
            # nothing: no ledger row, no counter, no event.
            raise LlmPathRefused("render_pass_prompt_mismatch")
        content = _user_content(granted)
        self._check_spend()
        model = self.remote_model(role, prompt_id, output_mode=output_mode)
        prompt = model.prompt
        agent: Agent[None, Any] = Agent(
            model,
            output_type=output_spec(prompt.contract, model.output_mode),
            instructions=prompt.text,
            retries=OUTPUT_RETRIES,
            model_settings={"max_retries": 0},
            capabilities=[_instrumentation()],
        )
        limits = UsageLimits(request_limit=1 + OUTPUT_RETRIES)
        with span("llm_chat", role=role), pass_scope(granted):
            try:
                result = await agent.run(content, usage_limits=limits)
            except UsageLimitExceeded:
                raise self._typed_failure(prompt, "request_limit_reached") from None
            except UnexpectedModelBehavior:
                raise self._typed_failure(prompt, "typed_output_failed") from None
            finally:
                settled = model.settle_usage()
                if settled is not None and settled != (0, 0):
                    self._record_spend(
                        model.binding.tag or "",
                        settled[0],
                        settled[1],
                        call_kind="chat",
                        model_tag=model.binding.tag,
                    )
        output = result.output
        if not isinstance(output, prompt.contract):
            raise self._typed_failure(prompt, "typed_output_wrong_contract")
        usage = result.usage
        return ChatResult(
            output=output,
            role=role,
            model_tag=model.binding.tag or "",
            prompt_id=prompt.prompt_id,
            prompt_version=prompt.version,
            prompt_sha256=prompt.sha256,
            output_mode=model.output_mode,
            requests=usage.requests,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
            call_ids=model.call_ids,
            persist_text="never"
            if prompt.taint == "tainted" or granted.persist_text == "never"
            else "allowed",
        )

    def _typed_failure(self, prompt: PromptTemplate, reason_code: str) -> TypedOutputFailed:
        error = TypedOutputFailed(prompt.step, reason_code)
        counter("llm_typed_output_failed_count").add(reason_code=reason_code)
        _log.exception_event("typed_output_failed", error, reason_code=reason_code)
        return error

    # ------------------------------------------------------------------ the classifier role

    def _classifier_prompt(self) -> PromptTemplate:
        """The classifier policy template, from the package registry (fail closed if absent)."""
        if CLASSIFIER_PROMPT_ID not in self._prompts:
            raise ConfigInvalid(
                "prompts.index", layer="package", reason_code="classifier_prompt_unregistered"
            )
        prompt = self._prompts.get(CLASSIFIER_PROMPT_ID)
        shipped = package_template(prompt)
        if shipped is None or shipped.role != "classifier":
            raise LlmPathRefused("prompt_not_shipped")
        return shipped

    async def classify(self, request: RequestDerived) -> ClassifierReply:
        """One classifier call over ``request`` on the seam (see the module docstring).

        Returns the sealed record of the validated answers. Raises, with zero request bytes sent
        unless stated: ``ModelUnavailable("classifier")`` for no configured tag, an absent tag or
        a ``404`` (exit 3); ``DependencyUnavailable`` for an unreachable daemon, a daemon error
        status, a route refusal of the request's shape (a 400/422: the validation class
        ``classifier_response_invalid``) or the time cap (exit 3); ``ValidationFailed`` for an
        envelope or an answer set that fails the seam contract (the four numeric reason codes);
        ``ModelIdentityChanged("classifier")`` (exit 6) for a failed role-class rule before the
        call (``possible_disclosure`` false) or a change or an unverifiable after-read
        (``possible_disclosure`` true; the reply is discarded).

        On the exact name miss (``classifier_wrapper_missing``) of a local role that carries a
        digest pin, the wrapper is resolved once by that pin (``RoleBinding.digest_pin``, never
        the requested tag's live digest) against a fresh ``GET /api/tags`` read;
        the resolution read carries the daemon zone's inherited bound, so an availability-shaped
        ``DependencyUnavailable`` can surface from it. Every other load failure propagates
        unchanged.
        """
        run_id = require_run()
        if type(request) is not RequestDerived:
            raise TypeError("the classifier reads a RequestDerived request only")
        binding = self._registry.binding("classifier")
        if binding.tag is None:
            raise ModelUnavailable("classifier", "classifier_not_configured")
        prompt = self._classifier_prompt()
        try:
            wrapper = load_wrapper(binding.tag)
        except ConfigInvalid as missing:
            # The digest-keyed fallback (D-14 MUST-2/3): only the exact name-miss
            # class, and only a pinned local role, resolves the wrapper by the pin. Every other
            # wrapper-load failure propagates unchanged.
            if missing.reason_code != "classifier_wrapper_missing" or binding.digest_pin is None:
                raise
            entries = await self.read_tags()
            wrapper = wrapper_for_pin(binding.digest_pin, entries)
        body = build_body(
            tag=binding.tag,
            wrapper=wrapper,
            policy_text=prompt.text,
            request=request,
            keep_alive=self._keep_alive,
        )
        return await self._classify_decision(
            binding=binding,
            prompt=prompt,
            run_id=run_id,
            body=body,
            questions=PINNED_QUESTIONS,
            step=CLASSIFIER_STEP,
            reason_override=None,
            payload="request_derived",
            timeout=None,
            identity_check=True,
            probe_rows=False,
        )

    async def classify_fixed(
        self,
        state: str | Mapping[str, Any],
        questions: Mapping[str, Any],
        *,
        step: str,
        reason_override: str | None = None,
        timeout: float | None = None,
    ) -> ClassifierReply:
        """One decision call with the caller's package-fixed ``state``/``questions``.

        Shares the lock, the transport, the zone binding, the ledger row, the counters and the
        seal with ``classify``; runs no identity check (the probe checks its tag and digest
        itself) and no validation of the questions it sends. ``timeout`` replaces the product's
        pinned cap when given (the probe's own 90 s budget); the response
        validation is the product path's.

        The ledger row is the probe's (the design record): every non-pass outcome rows
        ``probe_daemon_error`` -- a route status outside ``{200, 400, 422}``, a transport
        failure or the budget cap -- while the refused 400/422 shape rows
        ``reason_override`` (the probe's ``probe_shape_refused``, a ledger reason only) and a
        2xx rows ``ok``. The intrinsic C-06 reason survives on the raised error, so the probe's
        step verdict loses nothing; the product call's row keeps its intrinsic reasons.
        """
        run_id = require_run()
        binding = self._registry.binding("classifier")
        if binding.tag is None:
            raise ModelUnavailable("classifier", "classifier_not_configured")
        prompt = self._classifier_prompt()
        body = build_probe_body(
            model=binding.tag, state=state, questions=questions, keep_alive=self._keep_alive
        )
        return await self._classify_decision(
            binding=binding,
            prompt=prompt,
            run_id=run_id,
            body=body,
            questions=questions,
            step=step,
            reason_override=reason_override,
            payload="fixture",
            timeout=timeout,
            identity_check=False,
            probe_rows=True,
        )

    async def _classify_decision(
        self,
        *,
        binding: RoleBinding,
        prompt: PromptTemplate,
        run_id: str,
        body: bytes,
        questions: Mapping[str, Any],
        step: str,
        reason_override: str | None,
        payload: PayloadClass,
        timeout: float | None,
        identity_check: bool,
        probe_rows: bool,
    ) -> ClassifierReply:
        """The one decision-call body over the transport: identity, row, counters, seal.

        Shared by the product call and ``classify_fixed``: the classifier lock, the one POST on
        the role's bound path, check 7's around-call identity check (product path only), one
        ledger row per attempted call, the response classes and the sealed reply. With
        ``probe_rows`` the failed rows carry the probe's ledger reasons
        (``probe_daemon_error``, or the ``reason_override`` on the 400/422 shape bucket); the
        product path keeps its intrinsic reasons.
        """
        tag = binding.tag
        if tag is None:  # fail-safe: both callers check first; this line narrows the row builder
            raise ModelUnavailable(binding.role, "classifier_not_configured")
        suffixes = self._registry.remote_name_suffixes
        cap = self._classifier_timeout if timeout is None else float(timeout)
        async with self._classify_lock:  # one classifier request in flight
            with span("llm_classify", role=binding.role):
                before: TagEntry | None = None
                if identity_check:
                    before = find_entry(await self.read_tags(), tag)
                    if before is None:
                        # A tag that vanished since startup is unavailable (exit 3), and
                        # nothing was sent.
                        raise ModelUnavailable(binding.role, "tag_absent")
                    problem = check_local_entry(binding, before, suffixes)
                    if problem is not None:
                        self._identity_changed(binding, problem, False, payload)
                timer = CallTimer.start()
                failure: DependencyError | None = None
                answer = b""
                status = 0
                try:
                    async with asyncio.timeout(cap):
                        response = await self._http.post(
                            SYSTEMONE_PATH,
                            content=body,
                            headers={"content-type": "application/json"},
                        )
                    status, answer = response.status_code, bytes(response.content)
                except EgressRefused:
                    raise
                except TimeoutError:
                    failure = DependencyUnavailable(DAEMON_SERVICE, "classifier_timeout")
                except DependencyError as error:
                    failure = error

                def row(reason: str | None, tokens: tuple[int, int | None] | None = None) -> int:
                    return self._classify_row(run_id, binding, prompt, timer, tokens, reason)

                if identity_check:
                    assert before is not None  # noqa: S101 - narrowing: set just above
                    await self._after_check(binding, before, payload, row)
                if failure is not None:
                    row("probe_daemon_error" if probe_rows else failure.reason_code)
                    raise failure
                if status == 404:
                    row("probe_daemon_error" if probe_rows else "model_not_found")
                    raise ModelUnavailable(binding.role, "model_not_found")
                if status in (400, 422):
                    # The route refused the body's shape before any model work (the design
                    # record): the validation class, not a daemon outage; the row carries
                    # the fixed-everything override's reason on a package-fixed call, never
                    # masquerading as an outage, and the product's own code otherwise.
                    invalid = ValidationFailed(step, "classifier_response_invalid")
                    row(reason_override or invalid.reason_code)
                    raise invalid
                if status != 200:
                    # An outage, even on a package-fixed call: on the product path the
                    # intrinsic reason; on the probe path the design's ledger reason (the
                    # raised error keeps the intrinsic reason for the probe's verdict).
                    if probe_rows:
                        row("probe_daemon_error")
                    else:
                        row("daemon_decision_failed")
                    raise DependencyUnavailable(DAEMON_SERVICE, "daemon_decision_failed")
                try:
                    envelope = parse_envelope(answer)
                    answers = parse_answers(envelope.answers, questions)
                except ValidationFailed as invalid:
                    row(invalid.reason_code)
                    if invalid.reason_code == "classifier_envelope_invalid":
                        m1_counter("llm_classifier_envelope_invalid_count").add()
                        _log.exception_event(
                            "classifier_envelope_invalid",
                            invalid,
                            reason_code=invalid.reason_code,
                        )
                    else:
                        # One of the four numeric codes: the registry event and its
                        # ``llm_classifier_response_invalid_count`` counter land with the registry; the
                        # plain counter keeps the operator signal until then.
                        counter("llm_classifier_response_invalid_count").add(
                            reason_code=invalid.reason_code
                        )
                    raise
                call_id = row(None, (envelope.input_tokens, envelope.output_tokens))
        duration_ms = timer.elapsed_ms()  # monotonic, from before the request to the reply row
        # The call counter's ``truncated`` label retires with the field;
        # ``latency_bucket`` is the registry's. ``truncated`` is required never, so the
        # label-free add is registry-clean in the interim.
        m1_counter("llm_classifier_call_count").add()
        _log.info(
            "llm_classifier_call",
            role=binding.role,
            model_tag=tag,
            duration_ms=duration_ms,
        )
        return mint_reply(
            envelope,
            answers,
            run_id=run_id,
            model_tag=tag,
            model_digest=binding.digest_pin or "",
            prompt_id=prompt.prompt_id,
            prompt_version=prompt.version,
            prompt_sha256=prompt.sha256,
            call_id=call_id,
            duration_ms=duration_ms,
        )

    def _classify_row(
        self,
        run_id: str,
        binding: RoleBinding,
        prompt: PromptTemplate,
        timer: CallTimer,
        tokens: tuple[int, int | None] | None,
        reason_code: str | None,
    ) -> int:
        """One ledger row for the classifier call: the template triple and counts, never text.

        The row's ``call_kind``/``output_mode`` stay the v1-compatible pair until the ledger
        v2 lands: ``record`` derives ``chat`` for a prompted call and the v1 CHECKs refuse a
        third kind. The v2 migration makes the row a ``decision`` row from the binding.
        """
        return self._ledger.record(
            run_id=run_id,
            binding=binding,
            timer=timer,
            output_mode="native",
            prompt=prompt,
            input_tokens=None if tokens is None else tokens[0],
            output_tokens=None if tokens is None else tokens[1],
            reason_code=reason_code,
        )

    # ------------------------------------------------------------------ the embedding role

    async def embed(
        self, parts: Sequence[ShippedFixture | VocabularyQuery], *, dimension: int | None = None
    ) -> EmbeddingResult:
        """Embed shipped text fixtures, or vocabulary queries, on the embedding role.

        A batch holds one kind of part: shipped fixtures or ``VocabularyQuery`` values. A
        ``RequestDerived`` part is refused first, alone or among admitted parts, and nothing is
        sent. A ``VocabularyQuery`` is admitted by exact type, and its composed text goes out
        as the embedding input unchanged: **no task prefix is added**. The stored claim
        vectors were made from the bare claim statement (``embed_text(claim.statement)`` in
        the ingest stage), so a query vector made the same way is the matching form.

        The audit payload class of a vocabulary embed is ``fixture``: its text is registry
        names and structure-database formulas, not paper text and not request text. A formula
        is provider text, so a later schema step may want a class of its own for it.
        """
        run_id = require_run()
        binding = self._registry.binding("embedding")
        if binding.tag is None:
            raise ConfigInvalid(
                "models.embedding.tag", layer=binding.layer, reason_code="role_tag_unset"
            )
        if not parts:
            raise LlmPathRefused("embedding_input_empty")
        texts: list[str] = []
        fixture_ids: list[str] = []
        vocabulary_parts = 0
        for part in parts:
            refuse_request_derived(part, site="embed")
            if type(part) is VocabularyQuery:
                vocabulary_parts += 1
                texts.append(part.composed_text())
                continue
            text = package_text(part)
            if text is None:
                raise TypeError(
                    "the embedding role embeds shipped text fixtures or vocabulary queries only"
                )
            texts.append(text)
            # ``package_text`` returned text, so the part is a verified package fixture.
            fixture_ids.append(cast(ShippedFixture, part).fixture_id)
        if vocabulary_parts and vocabulary_parts != len(texts):
            raise TypeError("an embedding batch holds one kind of part")
        return await self._embed_inputs(
            texts,
            run_id=run_id,
            input_count=len(texts),
            payload="fixture",
            fixture_ids=tuple(fixture_ids),
            dimension=dimension,
        )

    async def embed_text(self, text: str, *, dimension: int | None = None) -> EmbeddingResult:
        """Embed one string of pipeline content (a claim) on the embedding role.

        A text batch through ``embed`` carries shipped fixtures only; the M3 pipeline embeds
        claim text that is not shipped, and this is its path. One request, one vector.

        This accepts any plain ``str``, so the type cannot keep request text out of it. The
        production callers are pinned instead: ``tests/unit/llm/test_embed_call_sites.py`` lists
        every one, and a new caller (or a revealed request string passed to it) fails that scan.
        """
        if not isinstance(text, str) or not text:
            raise ValueError("an embedding text input is a non-empty string")
        return await self._embed_inputs(
            [text],
            run_id=require_run(),
            input_count=1,
            payload="paper",
            fixture_ids=(),
            dimension=dimension,
        )

    async def embed_image(
        self, image: bytes, *, text: str | None = None, dimension: int | None = None
    ) -> EmbeddingResult:
        """Embed one image (a crop) on the embedding role, alone or with a caption.

        The body is the single-object form ``{"input": {"text": …, "image": …}}``, the shape the
        S03 probe measured (raw standard base64, no ``data:`` prefix). A text-only tag answers
        HTTP 400 here, which is the loud failure the identity boot assertion relies on.
        """
        if not isinstance(image, bytes) or not image:
            raise ValueError("an embedding image input is non-empty bytes")
        entry: dict[str, str] = {"image": base64.b64encode(image).decode("ascii")}
        if text is not None:
            if not isinstance(text, str) or not text:
                raise ValueError("an embedding caption is a non-empty string")
            entry["text"] = text
        return await self._embed_inputs(
            entry,
            run_id=require_run(),
            input_count=1,
            payload="paper",
            fixture_ids=(),
            dimension=dimension,
        )

    async def _embed_inputs(
        self,
        inputs: Sequence[str] | Mapping[str, str],
        *,
        run_id: str,
        input_count: int,
        payload: PayloadClass,
        fixture_ids: tuple[str, ...],
        dimension: int | None,
    ) -> EmbeddingResult:
        """The embedding request shared by ``embed``, ``embed_text`` and ``embed_image``.

        Check 7's before/after identity check runs around the call (as for every local role); a
        change discards the result with ``possible_disclosure: true``. ``parse_embeddings``
        measures the dimension from the returned vector, never from ``/api/show`` metadata.
        """
        binding = self._registry.binding("embedding")
        if binding.tag is None:
            raise ConfigInvalid(
                "models.embedding.tag", layer=binding.layer, reason_code="role_tag_unset"
            )
        # The pre-dispatch meter check, under the same stage-gated guard as the billing site
        # below (F26/F27): an embed at a reached cap is refused by design, though it bills $0.
        self._check_spend()
        suffixes = self._registry.remote_name_suffixes
        with span("llm_embed", role=binding.role):
            before = find_entry(await self.read_tags(), binding.tag)
            problem = check_local_entry(binding, before, suffixes)
            if problem is not None or before is None:
                self._identity_changed(binding, problem or "tag_absent", False, payload)
            timer = CallTimer.start()
            failure: DependencyError | None = None
            body = b""
            status = 0
            try:
                response = await self._http.post(
                    EMBED_PATH,
                    content=embed_body(binding.tag, inputs),
                    headers={"content-type": "application/json"},
                )
                status, body = response.status_code, bytes(response.content)
            except EgressRefused:
                raise
            except DependencyError as error:
                failure = error
            await self._after_check(
                binding,
                before,
                payload,
                lambda reason: self._embed_row(run_id, binding, timer, None, reason),
            )
            if failure is not None:
                self._embed_row(run_id, binding, timer, None, failure.reason_code)
                raise failure
            if status == 404:
                self._embed_row(run_id, binding, timer, None, "model_not_found")
                raise ModelUnavailable(binding.role, "model_not_found")
            if status != 200:
                self._embed_row(run_id, binding, timer, None, "daemon_embed_failed")
                raise DependencyUnavailable(DAEMON_SERVICE, "daemon_embed_failed")
            try:
                parsed = parse_embeddings(body, inputs=input_count, dimension=dimension)
            except Exception as invalid:
                reason = str(getattr(invalid, "reason_code", "embedding_response_invalid"))
                self._embed_row(run_id, binding, timer, None, reason)
                counter("llm_embedding_invalid_count").add(reason_code=reason)
                _log.exception_event("embedding_invalid", invalid, reason_code=reason)
                raise
            call_id = self._embed_row(run_id, binding, timer, parsed.input_tokens, None)
        self._record_spend(
            binding.tag,
            parsed.input_tokens,
            0,
            call_kind="embed",
            model_tag=binding.tag,
        )
        pin = binding.digest_pin
        if pin is None:
            # ``roles.py`` refuses a missing pin at build for the local embedding role; this is
            # the same refusal at the point of use, so an unpinned embedding never becomes a
            # result. It is never written as ``""``.
            raise ConfigLocked(
                f"models.{binding.role}", layer=binding.layer, reason_code="digest_pin_missing"
            )
        return EmbeddingResult(
            vectors=parsed.vectors,
            dimension=parsed.dimension,
            model_tag=binding.tag,
            model_digest=pin,
            input_tokens=parsed.input_tokens,
            duration_ms=timer.elapsed_ms(),
            call_id=call_id,
            fixture_ids=fixture_ids,
        )

    async def _after_check(
        self,
        binding: RoleBinding,
        before: TagEntry,
        payload: PayloadClass,
        record_failure: Callable[[str], object],
    ) -> None:
        """Check 7's after-read: a change, or no read, discards the result (it may have left)."""
        try:
            after = find_entry(await self.read_tags(), binding.tag or "")
        except (DependencyError, TagsUnreadable):
            record_failure("model_identity_unverified")
            self._identity_changed(binding, "after_check_unavailable", True, payload)
        change = identity_change(before, after) or check_local_entry(
            binding, after, self._registry.remote_name_suffixes
        )
        if change is not None:
            record_failure("model_identity_changed")
            self._identity_changed(binding, change, True, payload)

    def _embed_row(
        self,
        run_id: str,
        binding: RoleBinding,
        timer: CallTimer,
        input_tokens: int | None,
        reason_code: str | None,
    ) -> int:
        return self._ledger.record(
            run_id=run_id,
            binding=binding,
            timer=timer,
            output_mode="embedding",
            prompt=None,
            input_tokens=input_tokens,
            output_tokens=None if reason_code is not None else 0,
            reason_code=reason_code,
        )

    def _identity_changed(
        self,
        binding: RoleBinding,
        reason_code: str,
        possible_disclosure: bool,
        payload_class: PayloadClass,
    ) -> NoReturn:
        error = ModelIdentityChanged(
            binding.role, reason_code, possible_disclosure=possible_disclosure
        )
        counter("model_identity_changed_count").add(role=binding.role, reason_code=reason_code)
        _log.exception_event(
            "model_identity_changed",
            error,
            reason_code=reason_code,
            role=binding.role,
            model_tag=binding.tag,
            possible_disclosure=possible_disclosure,
            payload_class=payload_class,
        )
        try:
            self._audit.append(
                "model_identity_changed",
                role=binding.role,
                model_tag=binding.tag,
                reason_code=reason_code,
                possible_disclosure=possible_disclosure,
                payload_class=payload_class,
            )
        except AuditError as audit_error:
            counter("model_identity_unrecorded_count").add(role=binding.role)
            _log.exception_event(
                "model_identity_unrecorded", audit_error, reason_code=audit_error.reason_code
            )
        raise error


def _report(binding: RoleBinding, entry: TagEntry | None) -> RoleReport:
    return RoleReport(
        role=binding.role,
        locality=binding.spec.locality,
        status=binding.status,
        tag=binding.tag,
        listed=entry is not None,
        remote_model=None if entry is None else entry.remote_model,
        remote_host=None if entry is None else entry.remote_host,
        digest=None if entry is None else entry.digest,
        digest_pin=binding.digest_pin,
    )

"""The remote-role model seam: pass check in code, bounded retries, one ledger row per request.

``LedgeredModel`` wraps the provider's model for one remote role and one prompt template.
Every model request an agent (or a harness child) makes through it:

0. is built only over the package's own prompt template (``package_template``; a template the
   caller built or changed is ``LlmPathRefused("prompt_not_shipped")``; S28-14);
1. is refused **in code**, before the provider is invoked, unless exactly a
   ``StructuredInputPass`` (no subclass; S28-14), a ``GatePass`` that C-02's issuer minted for
   the run in progress, a ``RenderPass`` that C-02's render issuer minted for that run, or a
   ``DocumentPass`` that C-02's document issuer minted for that run under the ``ingestion`` model
   role (``martes.llm.gate``; no subclass) is bound in the call context (design T-4 check 6;
   the in-code limb). A pass presented in another run is refused here too, and only a
   ``GatePass`` admits request-derived content;
1b. is refused **in code**, before the provider is invoked, unless every element of it is bound
   to that pass's content, the bound prompt, this model's own earlier responses or pydantic-ai's
   fixed scaffolding (``martes.llm.binding``; S28-01): ``PassContentRefused``. Both checks
   (1 and 1b) run at the start of **every** attempt, transient retries included, on a private
   copy of that attempt's request, and that same copy is what is sent (S28-15);
2. goes to the provider with the SDK's own retries off (``max_retries`` 0), so that each HTTP
   request is one ledger row and the ledger stays equal to C-04's per-path counters;
3. is retried here, at most ``TRANSIENT_RETRIES`` times with backoff, only for a transient
   failure (daemon 5xx, a burst limit, an unreachable daemon). A C-04 refusal is never retried:
   it is re-raised as soon as it is seen, wherever the SDK put it in the exception chain;
4. writes one ledger row per admitted attempt (``martes.llm.ledger``).

Failures map to the design's named errors (T-4 "External interfaces", cloud roles): unreachable
or 5xx -> ``DependencyUnavailable("ollama-daemon")``; tag absent (404) ->
``ModelUnavailable(role)``; signed out or refused upstream (401, 403) ->
``DependencyAuthFailed("ollama-cloud")``; burst limit (429) -> ``DependencyRateLimited
("ollama-cloud")``; any other rejection -> ``TypedOutputFailed(step)``.

Streaming, token counting, compaction and batches are not offered at M0: each is refused, so no
request can leave by a path that bypasses the checks and the ledger.

``output_spec`` is the output-mode adapter: tool output by default, prompted output for a
contract once PT-1 (b) has measured that tool output misses (``CONTRACT_OUTPUT_MODES``). Native
output is unused (design T-4).
"""

from __future__ import annotations

import asyncio
import copy
from collections.abc import AsyncGenerator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Literal, NoReturn, cast

from pydantic_ai.exceptions import ModelAPIError, ModelHTTPError
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models import Model, ModelRequestContext, ModelRequestParameters, StreamedResponse
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.output import PromptedOutput, ToolOutput
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import RequestUsage

from martes.contracts import CONTRACTS, ContractModel
from martes.egress import (
    DependencyAuthFailed,
    DependencyError,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressRefused,
    GatePassMissing,
    current_pass,
)
from martes.llm.binding import ContentBinding, derive_reference
from martes.llm.debug import extract_debug_path, record_rejected_attempt
from martes.llm.errors import (
    DocumentPassRefused,
    LlmPathRefused,
    ModelUnavailable,
    PassContentRefused,
    TypedOutputFailed,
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
from martes.llm.ledger import CallLedger, CallTimer, require_run
from martes.llm.passes import StructuredInputPass
from martes.llm.prompts import PromptTemplate, package_template
from martes.llm.roles import PROMPT_PINNED_SETTINGS, RoleBinding
from martes.obs import counter, get_logger
from martes.obs.schema import OUTPUT_ATTEMPT_EVENT, output_attempt_level

if TYPE_CHECKING:
    from pydantic_ai._run_context import RunContext

__all__ = [
    "CONTRACT_OUTPUT_MODES",
    "DAEMON_SERVICE",
    "TRANSIENT_RETRIES",
    "UPSTREAM_SERVICE",
    "LedgeredModel",
    "OutputMode",
    "map_model_failure",
    "output_spec",
    "refusal_in",
]

OutputMode = Literal["tool", "prompted"]

DAEMON_SERVICE: Final = "ollama-daemon"
UPSTREAM_SERVICE: Final = "ollama-cloud"
TRANSIENT_RETRIES: Final = 2
BACKOFF_SECONDS: Final = (0.5, 1.0)
_CHAIN_LIMIT: Final = 16

# Per-contract output mode. Every contract starts in tool mode; a contract moves to prompted mode
# only by a reviewed change recording PT-1 (b)'s measurement (design T-4 "Output mode").
CONTRACT_OUTPUT_MODES: Final[Mapping[str, OutputMode]] = MappingProxyType(
    dict.fromkeys(CONTRACTS, "tool")
)

_log = get_logger("martes.llm")


def output_spec(contract: type[ContractModel], mode: OutputMode) -> Any:
    """The pydantic-ai output spec for ``contract`` in ``mode`` (tool or prompted only)."""
    if mode == "tool":
        return ToolOutput(contract)
    if mode == "prompted":
        return PromptedOutput(contract)
    raise LlmPathRefused("output_mode_unsupported")


def _chain(exc: BaseException) -> list[BaseException]:
    seen: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in seen and len(seen) < _CHAIN_LIMIT:
        seen.append(current)
        current = current.__cause__ or current.__context__
    return seen


def refusal_in(exc: BaseException) -> EgressRefused | None:
    """The C-04 refusal in ``exc``'s cause chain, if any (the SDK may wrap it)."""
    for item in _chain(exc):
        if isinstance(item, EgressRefused):
            return item
    return None


@dataclass(frozen=True)
class MappedFailure:
    """A model failure as the named error to raise, and whether it may be retried."""

    error: Exception
    retryable: bool

    @property
    def reason_code(self) -> str:
        return str(getattr(self.error, "reason_code", "model_call_failed"))


def map_model_failure(exc: BaseException, *, role: str, step: str) -> MappedFailure:
    """Map a failed model request to a named error (see the module docstring)."""
    for item in _chain(exc):
        if isinstance(item, DependencyAuthFailed):
            return MappedFailure(item, retryable=False)
        if isinstance(item, DependencyRateLimited | DependencyUnavailable):
            return MappedFailure(item, retryable=True)
        if isinstance(item, DependencyError):
            return MappedFailure(item, retryable=False)
    if isinstance(exc, ModelHTTPError):
        status = exc.status_code
        if status == 404:
            return MappedFailure(ModelUnavailable(role, "model_not_found"), retryable=False)
        if status in (401, 403):
            return MappedFailure(
                DependencyAuthFailed(UPSTREAM_SERVICE, "upstream_auth_failed"), retryable=False
            )
        if status == 429:
            return MappedFailure(
                DependencyRateLimited(UPSTREAM_SERVICE, "upstream_rate_limited"), retryable=True
            )
        if status >= 500:
            return MappedFailure(
                DependencyUnavailable(DAEMON_SERVICE, "daemon_server_error"), retryable=True
            )
        return MappedFailure(TypedOutputFailed(step, "model_request_rejected"), retryable=False)
    if isinstance(exc, ModelAPIError):
        return MappedFailure(
            DependencyUnavailable(DAEMON_SERVICE, "model_connection_failed"), retryable=True
        )
    return MappedFailure(TypedOutputFailed(step, "model_response_unusable"), retryable=False)


def _tokens(usage: RequestUsage | None) -> tuple[int, int]:
    if usage is None:
        return 0, 0
    return max(0, int(usage.input_tokens or 0)), max(0, int(usage.output_tokens or 0))


@dataclass(frozen=True)
class _AttemptMetrics:
    """The producing call's tokens, wall time and finish reason, for the opt-in debug sink."""

    input_tokens: int
    output_tokens: int
    wall_ms: float
    finish_reason: str


class LedgeredModel(WrapperModel):
    """The provider's model for one remote role and one prompt (see the module docstring)."""

    def __init__(
        self,
        wrapped: Model,
        *,
        binding: RoleBinding,
        prompt: PromptTemplate,
        output_mode: OutputMode,
        ledger: CallLedger,
    ) -> None:
        if binding.spec.locality != "remote" or binding.tag is None:
            raise LlmPathRefused("role_not_a_configured_remote_role")
        if output_mode not in ("tool", "prompted"):
            raise LlmPathRefused("output_mode_unsupported")
        shipped = package_template(prompt)
        if shipped is None:
            raise LlmPathRefused("prompt_not_shipped")
        super().__init__(wrapped)
        self._binding = binding
        self._prompt = shipped
        self._mode: OutputMode = output_mode
        self._ledger = ledger
        self._call_ids: list[int] = []
        # The summed usage of every successful request, settled once at the child boundary
        # (FU-M2-23). A child that raises before its caller reads ``result.usage`` still has
        # each request's tokens here, because every admitted request passes through ``_record``.
        self._usage_input = 0
        self._usage_output = 0
        self._usage_settled = False
        # The last response this model returned, kept only for the opt-in debug sink so a rejected
        # attempt records that call's tokens, wall time and finish reason (V14j-I). Cleared on the
        # next output-attempts check; never read on the production path.
        self._pending_call: _AttemptMetrics | None = None
        # The reply-model rule binds to the configured tag (S-19 option B), whatever the inner
        # model.
        # The prompt-scoped pins: a prompt whose document can be an entire
        # long paper fixes its reasoning effort here, and nowhere a caller can reach.
        self._prompt_pins = PROMPT_PINNED_SETTINGS.get(
            (binding.role, shipped.prompt_id), MappingProxyType({})
        )
        self._content = ContentBinding(
            prompt_text=shipped.text,
            contract=shipped.contract,
            tag=binding.tag,
            pins={**binding.pinned_settings, **self._prompt_pins},
        )

    @property
    def call_ids(self) -> tuple[int, ...]:
        """The ledger ids of every row this model wrote, in order."""
        return tuple(self._call_ids)

    def settle_usage(self) -> tuple[int, int] | None:
        """The summed ``(input_tokens, output_tokens)`` of every successful request, once.

        Idempotent: the first call returns the sum and marks the model settled; every later
        call returns ``None``. A caller therefore bills at the child boundary exactly once —
        including for a child that raises before its caller would have read ``result.usage`` —
        and a child that raises *after* it was billed is not double-billed (FU-M2-23).
        """
        if self._usage_settled:
            return None
        self._usage_settled = True
        return (self._usage_input, self._usage_output)

    @property
    def output_mode(self) -> OutputMode:
        return self._mode

    @property
    def binding(self) -> RoleBinding:
        return self._binding

    @property
    def prompt(self) -> PromptTemplate:
        return self._prompt

    def _check_pass(
        self,
    ) -> StructuredInputPass | GatePass | DocumentPass | RenderPass:
        granted = current_pass()
        if type(granted) is StructuredInputPass:
            return granted
        gate = gate_pass_admitted(granted)
        if gate is not None:
            return gate
        document = document_pass_admitted(granted)
        if document is not None:
            # The document pass binds the one model role the lane uses (S88); this is the
            # per-request backstop no call path bypasses.
            if self._binding.role != DOCUMENT_PASS_MODEL_ROLE:
                raise DocumentPassRefused("document_pass_role_mismatch")
            return document
        render = render_pass_admitted(granted)
        if render is None:
            refusal = GatePassMissing()
            counter("llm_pass_refused_count").add(role=self._binding.role)
            _log.exception_event("llm_pass_refused", refusal, reason_code=refusal.reason_code)
            raise refusal
        return render

    async def _checked_snapshot(
        self,
        messages: list[ModelMessage],
        settings: ModelSettings,
        model_request_parameters: ModelRequestParameters,
        *,
        first: bool = True,
    ) -> tuple[list[ModelMessage], ModelSettings, ModelRequestParameters]:
        """The pass and content checks, on a private copy of this attempt's request (S28-15).

        Every attempt copies the request, checks the copy and sends that same copy: no other code
        holds it, so nothing can change what is sent between the check and the send. Nothing here
        awaits between the copy and the check (the one await, deriving the output reference,
        happens once and before the copy).
        """
        granted = self._check_pass()
        if self._content.reference is None:
            self._content.reference = await derive_reference(
                self.wrapped, output_spec(self._prompt.contract, self._mode), self._prompt.text
            )
        try:
            snapshot = copy.deepcopy((messages, settings, model_request_parameters))
        except Exception:
            self._refuse_content("pass_content_request_not_copyable")
        sent_messages, sent_settings, sent_params = snapshot
        reason = self._content.check(granted, sent_messages, sent_settings, sent_params)
        if first:
            self._output_attempts(sent_messages, admitted=reason is None)
        if reason is not None:
            self._refuse_content(reason)
        return sent_messages, sent_settings, sent_params

    def _output_attempts(self, messages: list[ModelMessage], *, admitted: bool) -> None:
        """One ``llm_output_attempt_failed`` line per rejected output.

        On the first check of a request only (never for a transient re-send), after the gate's
        decision: ``warning`` when the retry is admitted and sent, ``info`` when it is refused.
        Fields: reason code, role and the configured model tag; run context adds ``run_id``.

        When ``MARTES_EXTRACT_DEBUG_PATH`` names a file, one text-free JSON line per rejected
        attempt is appended beside that event: the closed cause, retry attempt index, each error's
        closed class (``type`` and top-level ``loc`` only), the producing call's tokens and wall
        time, and its ``finish_reason``. Unset, nothing is written and the event stream is
        unchanged (V14j-I).
        """
        log = {"warning": _log.warning, "info": _log.info}[output_attempt_level(admitted=admitted)]
        metrics = self._pending_call
        self._pending_call = None
        path = extract_debug_path()
        for attempt in self._content.rejected_attempts(messages):
            counter("llm_output_attempt_failed_count").add(
                role=self._binding.role, reason_code=attempt.reason_code, admitted=admitted
            )
            log(
                OUTPUT_ATTEMPT_EVENT,
                reason_code=attempt.reason_code,
                role=self._binding.role,
                model_tag=self._binding.tag,
            )
            if path is not None:
                record_rejected_attempt(
                    path,
                    role=self._binding.role,
                    model_tag=cast(str, self._binding.tag),
                    prompt_id=self._prompt.prompt_id,
                    prompt_version=self._prompt.version,
                    reason_code=attempt.reason_code,
                    attempt=attempt.attempt,
                    errors=[(item.type, item.loc) for item in self._content.error_classes(attempt)],
                    input_tokens=None if metrics is None else metrics.input_tokens,
                    output_tokens=None if metrics is None else metrics.output_tokens,
                    wall_ms=None if metrics is None else metrics.wall_ms,
                    finish_reason="unavailable" if metrics is None else metrics.finish_reason,
                )

    def _refuse_content(self, reason: str) -> NoReturn:
        """Count and log a content refusal: reason code, role and model tag only (never content)."""
        refusal = PassContentRefused(reason)
        counter("llm_pass_content_refused_count").add(role=self._binding.role, reason_code=reason)
        _log.exception_event(
            "pass_content_refused",
            refusal,
            reason_code=reason,
            role=self._binding.role,
            model_tag=self._binding.tag,
        )
        raise refusal

    def merged_settings(self, model_settings: ModelSettings | None) -> dict[str, Any]:
        """The settings one request sends: role pins, the prompt's pins, then the caller's.

        The role's pinned settings ride every request (FU-M0-24) and a prompt may pin more;
        a caller's value for a pinned key wins the merge here so that the content
        check sees it and refuses it, rather than being silently overridden.
        """
        return {
            **self._binding.pinned_settings,
            **self._prompt_pins,
            **(model_settings or {}),
            "max_retries": 0,
        }

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        run_id = require_run()
        settings = cast(ModelSettings, self.merged_settings(model_settings))
        attempt = 0
        while True:
            # Checked at the start of every attempt, on exactly what this attempt sends (S28-15).
            sent = await self._checked_snapshot(
                messages, settings, model_request_parameters, first=attempt == 0
            )
            timer = CallTimer.start()
            try:
                response = await self.wrapped.request(*sent)
            except asyncio.CancelledError:
                self._record(run_id, timer, None, "model_call_cancelled")
                raise
            except Exception as exc:
                refusal = refusal_in(exc)
                if refusal is not None:
                    raise refusal from None
                failure = map_model_failure(exc, role=self._binding.role, step=self._prompt.step)
                self._record(run_id, timer, None, failure.reason_code)
                if failure.retryable and attempt < TRANSIENT_RETRIES:
                    counter("llm_transient_retries_count").add(
                        role=self._binding.role, reason_code=failure.reason_code
                    )
                    _log.warning(
                        "llm_request_retried",
                        reason_code=failure.reason_code,
                        role=self._binding.role,
                    )
                    await asyncio.sleep(BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)])
                    attempt += 1
                    continue
                raise failure.error from None
            self._record(run_id, timer, response.usage, None)
            self._content.record(response)
            input_tokens, output_tokens = _tokens(response.usage)
            self._pending_call = _AttemptMetrics(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                wall_ms=timer.elapsed_ms(),
                finish_reason=response.finish_reason or "unavailable",
            )
            return response

    def _record(
        self, run_id: str, timer: CallTimer, usage: RequestUsage | None, reason: str | None
    ) -> None:
        if reason is None:
            input_tokens, output_tokens = _tokens(usage)
            self._usage_input += input_tokens
            self._usage_output += output_tokens
        else:
            input_tokens, output_tokens = None, None
        self._call_ids.append(
            self._ledger.record(
                run_id=run_id,
                binding=self._binding,
                timer=timer,
                output_mode=self._mode,
                prompt=self._prompt,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                reason_code=reason,
            )
        )

    @asynccontextmanager
    async def request_stream(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
        run_context: RunContext[Any] | None = None,
    ) -> AsyncGenerator[StreamedResponse]:
        raise LlmPathRefused("streaming_not_offered")
        yield  # pragma: no cover - makes this an async generator for the decorator

    async def count_tokens(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> RequestUsage:
        raise LlmPathRefused("token_counting_not_offered")

    async def compact_messages(
        self,
        request_context: ModelRequestContext,
        *,
        instructions: str | None = None,
    ) -> ModelResponse:
        raise LlmPathRefused("compaction_not_offered")

    async def batch_create(self, requests: Sequence[Any]) -> Any:
        raise LlmPathRefused("batches_not_offered")

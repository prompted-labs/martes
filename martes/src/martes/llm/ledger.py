"""Writing LLM-call ledger rows (design C-06).

One row per model request that C-04 admitted, remote or local, chat, embedding or decision,
whether it returned or failed. A request C-04 refused never left the process: it is an
``egress_denied`` audit row instead, and gets no ledger row. That keeps the ledger equal, per
path and model, to the ``daemon``-zone admitted-request counter (PT-1 (c)).

A row carries exactly the documented fields and no text (``martes.state.ledger``): for chat and
decision calls the prompt id, version and sha256; for every call the model id (tag, plus digest
for a local role), the output mode, token counts and duration.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Literal

from martes.llm.errors import LlmPathRefused
from martes.llm.prompts import PromptTemplate
from martes.llm.roles import RoleBinding
from martes.obs import counter, current_run_id
from martes.obs.records import format_ts
from martes.state import Database, LlmCallRecord, record_llm_call

__all__ = ["CallLedger", "CallTimer", "OutputModeName", "require_run"]

OutputModeName = Literal["tool", "prompted", "native", "embedding", "decision"]


def require_run() -> str:
    """The current run id. A model call outside a run is refused before anything is sent."""
    run_id = current_run_id()
    if run_id is None:
        raise LlmPathRefused("model_call_outside_run")
    return run_id


@dataclass(frozen=True)
class CallTimer:
    """When a call started: wall clock for the row, monotonic clock for the duration."""

    wall: float
    mono: float

    @classmethod
    def start(cls) -> CallTimer:
        return cls(wall=time.time(), mono=time.monotonic())

    def elapsed_ms(self) -> float:
        return round(max(0.0, time.monotonic() - self.mono) * 1000.0, 3)


@dataclass(frozen=True)
class CallLedger:
    """Appends ledger rows for one engine's model calls."""

    database: Database

    def record(
        self,
        *,
        run_id: str,
        binding: RoleBinding,
        timer: CallTimer,
        output_mode: OutputModeName,
        prompt: PromptTemplate | None,
        input_tokens: int | None,
        output_tokens: int | None,
        reason_code: str | None,
    ) -> int:
        """Write one row; ``reason_code`` ``None`` means the call returned (``status: ok``)."""
        if binding.tag is None:
            raise LlmPathRefused("role_tag_unset")
        # The binding's kind decides the row (the ledger v2 design): a prompt no longer
        # forces ``chat``, and the decision kind is paired with the decision mode by the v2
        # CHECKs, so the row's mode is the seam's ``decision``, not the caller's pass-through.
        call_kind = binding.spec.call_kind
        if call_kind == "decision":
            output_mode = "decision"
        record = LlmCallRecord(
            started_at=format_ts(timer.wall),
            run_id=run_id,
            role=binding.role,
            call_kind=call_kind,
            model_tag=binding.tag,
            model_digest=binding.digest_pin,
            output_mode=output_mode,
            prompt_id=None if prompt is None else prompt.prompt_id,
            prompt_version=None if prompt is None else prompt.version,
            prompt_sha256=None if prompt is None else prompt.sha256,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            duration_ms=timer.elapsed_ms(),
            status="ok" if reason_code is None else "failed",
            reason_code=reason_code,
        )
        call_id = record_llm_call(self.database, record)
        counter("llm_ledger_rows_count").add(
            role=binding.role, status=record.status, output_mode=output_mode
        )
        return call_id

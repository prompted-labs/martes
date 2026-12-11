"""Opt-in, text-free recorder for rejected typed-output attempts.

``MARTES_EXTRACT_DEBUG_PATH`` names a file. When it is set, the model seam appends one JSON line
per rejected output attempt: the closed cause code pydantic-ai assigned, the retry attempt index,
the closed class of each validation error (its ``type`` and **top-level ``loc`` only**), the
call's in/out token counts, its wall time and its ``finish_reason`` (the closed literal
``unavailable`` when the provider reported none). A repeated validation failure can then be
diagnosed without a second paid run, from the shapes the model actually failed on.

**The dump never carries text.** No ``msg``, ``input``, ``ctx``, ``url``, prompt, reply,
sentence, quote, span or passage string is ever written: the fields are closed codes, a top-level
location element, integers, a duration, a model identifier and a prompt id/version. This is
deliberate — the diagnosis must not put the model's reply, or the paper's text, in front of an
agent (a recorded decision).

When the variable is unset or empty nothing is read, written or changed: the pipeline is
byte-identical, the same counters and log lines are emitted, and the refusal decision is
unchanged. The write is best-effort and path-bounded: the only file touched is exactly the one
the variable names, and an unwritable path is swallowed so enabling the dump can never fail a
request or change its outcome.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

__all__ = [
    "EXTRACT_DEBUG_ENV",
    "extract_debug_path",
    "record_rejected_attempt",
]

# The opt-in switch. Unset or empty means the dump is off.
EXTRACT_DEBUG_ENV: Final = "MARTES_EXTRACT_DEBUG_PATH"

# One rejected attempt's closed error class: the pydantic error ``type`` and, at most, its
# top-level ``loc`` element. Never the message, input, context or URL.
ErrorClass = tuple[str, str | int | None]


def extract_debug_path() -> Path | None:
    """The dump file the environment names, or ``None`` when the dump is off."""
    configured = os.environ.get(EXTRACT_DEBUG_ENV)
    if configured is None or not configured.strip():
        return None
    return Path(configured)


def record_rejected_attempt(
    path: Path | None,
    *,
    role: str,
    model_tag: str,
    prompt_id: str,
    prompt_version: str,
    reason_code: str,
    attempt: int | None,
    errors: Sequence[ErrorClass],
    input_tokens: int | None,
    output_tokens: int | None,
    wall_ms: float | None,
    finish_reason: str,
) -> None:
    """Append one text-free JSON line for a rejected attempt; a no-op when ``path`` is ``None``.

    ``reason_code`` is the closed cause pydantic-ai assigned (``validation_error``,
    ``no_output``, ``unknown_tool`` or ``other``), ``attempt`` its retry index, ``errors`` the
    closed class of every validation error (``type`` plus top-level ``loc`` only), and the
    remaining fields the producing call's tokens, wall time and finish reason. No message, input,
    context, URL or source text is ever written.
    """
    if path is None:
        return
    _append(
        path,
        {
            "record": "extract_output_rejected",
            "role": role,
            "model_tag": model_tag,
            "prompt_id": prompt_id,
            "prompt_version": prompt_version,
            "reason_code": reason_code,
            "attempt": attempt,
            "errors": [{"type": kind, "loc": loc} for kind, loc in errors],
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "wall_ms": wall_ms,
            "finish_reason": finish_reason,
        },
    )


def _append(path: Path, record: Mapping[str, object]) -> None:
    """Append one JSON line; an unwritable path is swallowed (best-effort)."""
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            handle.write("\n")
    except OSError:
        # Best-effort: an unwritable dump path must never fail a request or change its outcome.
        return

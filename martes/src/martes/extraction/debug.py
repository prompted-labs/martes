"""Opt-in, text-free per-item extraction dump (V14r-C).

``MARTES_EXTRACTION_DEBUG_PATH`` names a file. When it is set, the extraction stage appends one
JSON object **per reply item** after that item's final disposition is known (``_reconcile``), so a
table-cell scope can be checked against the shipped derivation without a store that keeps item
mentions (FU-M3-111). The record has exactly ten fields:

``publication_id``, ``value_id``, ``property_id``, ``span_id``, ``sentence_hash``,
``disposition``, ``column_header_sentence_hash``, ``row_label_sentence_hash``, ``header_code``,
``row_code``.

Every value is an id, a 64-hex hash, a closed disposition/code or ``null``. When the variable is
unset or blank nothing is read, written or changed: the pipeline, its record, review rows and the
emitted prompt document are byte-identical.

**The dump never carries source text.** No sentence, quote, passage, value, unit, condition,
material mention, material key, surface form or exception text ever appears.
``row_label_sentence_hash`` is ``null`` on the sentence-side route (3b) and ``row_code`` is ``null``
for both routes — the carrier cannot distinguish them, and must not.

The write is best-effort and path-bounded: the only file touched is exactly the one the variable
names (nothing is derived, joined or relocated), append-only, and an unwritable path is swallowed
so enabling the dump can never fail a run or change its outcome.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Final

__all__ = [
    "EXTRACTION_DEBUG_ENV",
    "extraction_debug_path",
    "record_item_disposition",
]

# The opt-in switch. Unset or empty means the dump is off.
EXTRACTION_DEBUG_ENV: Final = "MARTES_EXTRACTION_DEBUG_PATH"


def extraction_debug_path() -> Path | None:
    """The dump file the environment names, or ``None`` when the dump is off."""
    configured = os.environ.get(EXTRACTION_DEBUG_ENV)
    if configured is None or not configured.strip():
        return None
    return Path(configured)


def record_item_disposition(
    path: Path | None,
    *,
    publication_id: str,
    value_id: str,
    property_id: str,
    span_id: str,
    sentence_hash: str,
    disposition: str,
    column_header_sentence_hash: str | None,
    row_label_sentence_hash: str | None,
    header_code: str | None,
    row_code: str | None,
) -> None:
    """Append one text-free JSON line for one reply item; a no-op when ``path`` is ``None``.

    ``disposition`` is the item's final admitted disposition or the closed drop reason.
    ``column_header_sentence_hash`` / ``row_label_sentence_hash`` are the scoping sentences' 64-hex
    hashes (``None`` when that side did not resolve or the item carries no scope); ``header_code`` /
    ``row_code`` are ``None`` (resolved), a closed fail-closed code, or ``no_scope`` when the span
    does not participate. No source string is written.
    """
    if path is None:
        return
    _append(
        path,
        {
            "publication_id": publication_id,
            "value_id": value_id,
            "property_id": property_id,
            "span_id": span_id,
            "sentence_hash": sentence_hash,
            "disposition": disposition,
            "column_header_sentence_hash": column_header_sentence_hash,
            "row_label_sentence_hash": row_label_sentence_hash,
            "header_code": header_code,
            "row_code": row_code,
        },
    )


def _append(path: Path, record: Mapping[str, object]) -> None:
    """Append one JSON line; an unwritable path is swallowed (best-effort)."""
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            handle.write("\n")
    except OSError:
        # Best-effort: an unwritable dump path must never fail the stage or change its outcome.
        return

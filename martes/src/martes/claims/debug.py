"""Opt-in, text-free claim-lane dump.

``MARTES_CLAIM_DEBUG_PATH`` names a file. When it is set, the claim stage appends JSON objects:

* one **per claim** — its identifiers, value, unit, page, sentence hash, the verification
  outcome and the limb that decided it, plus the table-scope sentence hashes the verifier read
  — so a ``contradicted_claim`` outcome can be diagnosed without a store that keeps
  claim bodies (FU-M3-73);
* one **per claimify run** and one **per-publication summary** — counts and closed codes for
  the selection, disambiguation and decomposition stages, so an empty claim set can be traced to
  the stage that produced it instead of guessed at (paper 2: an empty ``claim_set`` reply).

When the variable is unset or empty nothing is read, written or changed: the pipeline is
byte-identical.

**The dump never carries source text.** No sentence, quote, statement, span or passage string ever
appears: the fields are identifiers, hashes, the numeric value and unit, and closed decision codes.
This is deliberate — the diagnosis must not put the paper's text in front of an agent (a recorded decision).

The write is best-effort and path-bounded: the only file touched is exactly the one the variable
names (nothing is derived, joined or relocated), and an unwritable path is swallowed so enabling
the dump can never fail a run or change its outcome.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

__all__ = [
    "CLAIM_DEBUG_ENV",
    "claim_debug_path",
    "record_claim_debug",
    "record_claimify_run",
    "record_claimify_summary",
]

# The opt-in switch. Unset or empty means the dump is off.
CLAIM_DEBUG_ENV: Final = "MARTES_CLAIM_DEBUG_PATH"


def claim_debug_path() -> Path | None:
    """The dump file the environment names, or ``None`` when the dump is off."""
    configured = os.environ.get(CLAIM_DEBUG_ENV)
    if configured is None or not configured.strip():
        return None
    return Path(configured)


def record_claim_debug(
    path: Path | None,
    *,
    publication_id: str,
    claim_id: str,
    property_id: str,
    material_mention: str,
    value: float | None,
    unit: str | None,
    page: int,
    sentence_hash: str,
    outcome: str,
    reason: str,
    column_header_sentence_hash: str | None = None,
    row_label_sentence_hash: str | None = None,
) -> None:
    """Append one text-free JSON line for a claim; a no-op when ``path`` is ``None``.

    ``outcome`` is the verification result (``verified``/``contradicted``/``unverifiable``) and
    ``reason`` is the closed code of the limb that decided it. ``column_header_sentence_hash`` and
    ``row_label_sentence_hash`` are the table-scope sentences the verifier read, as
    64-hex sentence hashes, or ``None`` where the scope did not resolve. Neither the sentence nor
    any other source string is written.
    """
    if path is None:
        return
    _append(
        path,
        {
            "publication_id": publication_id,
            "claim_id": claim_id,
            "property_id": property_id,
            "material_mention": material_mention,
            "value": value,
            "unit": unit,
            "page": page,
            "sentence_hash": sentence_hash,
            "outcome": outcome,
            "reason": reason,
            "column_header_sentence_hash": column_header_sentence_hash,
            "row_label_sentence_hash": row_label_sentence_hash,
        },
    )


def record_claimify_run(
    path: Path | None,
    *,
    publication_id: str,
    sentences_in_body: int,
    selection_calls: int,
    selected_sentence_hashes: Sequence[str],
    dropped_at_selection: Sequence[tuple[str, str]],
    disambiguation_calls: int,
    dropped_at_disambiguation: Sequence[tuple[str, str]],
    resolved_sentence_hashes: Sequence[str],
    decomposition_input_count: int,
    claims_parsed: int,
    claims_dropped_by_validation: Mapping[str, int],
    claims_reaching_verification: int,
) -> None:
    """Append one text-free JSON line per claimify run; a no-op when ``path`` is ``None``.

    Every field is an id, a hash, a closed reason code or a count. ``dropped_at_selection`` and
    ``dropped_at_disambiguation`` are ``(reason code, sentence hash)`` pairs, and
    ``claims_dropped_by_validation`` maps a closed code to the number of claims it dropped. No
    sentence, quote, span or passage string is ever written.
    """
    if path is None:
        return
    _append(
        path,
        {
            "record": "claimify_run",
            "publication_id": publication_id,
            "sentences_in_body": sentences_in_body,
            "selection_calls": selection_calls,
            "selected_sentence_hashes": list(selected_sentence_hashes),
            "dropped_at_selection": [
                {"reason_code": reason_code, "sentence_hash": sentence_hash}
                for reason_code, sentence_hash in dropped_at_selection
            ],
            "disambiguation_calls": disambiguation_calls,
            "dropped_at_disambiguation": [
                {"reason_code": reason_code, "sentence_hash": sentence_hash}
                for reason_code, sentence_hash in dropped_at_disambiguation
            ],
            "resolved_sentence_hashes": list(resolved_sentence_hashes),
            "decomposition_input_count": decomposition_input_count,
            "claims_parsed": claims_parsed,
            "claims_dropped_by_validation": dict(sorted(claims_dropped_by_validation.items())),
            "claims_reaching_verification": claims_reaching_verification,
        },
    )


def record_claimify_summary(
    path: Path | None,
    *,
    publication_id: str,
    sentences: int,
    selected: int,
    disambiguated: int,
    dropped: int,
    claims: int,
    verified: int,
    contradicted: int,
    unverifiable: int,
) -> None:
    """Append one text-free per-publication summary line; a no-op when ``path`` is ``None``.

    The summary restates the run's :class:`martes.claims.stage.ClaimCounts` — counts and an id
    only — so a diagnosis reads the publication's totals without replaying every per-claim line.
    """
    if path is None:
        return
    _append(
        path,
        {
            "record": "publication_summary",
            "publication_id": publication_id,
            "sentences": sentences,
            "selected": selected,
            "disambiguated": disambiguated,
            "dropped": dropped,
            "claims": claims,
            "verified": verified,
            "contradicted": contradicted,
            "unverifiable": unverifiable,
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

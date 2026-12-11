"""Opt-in, text-free ontology-refusal dump.

``MARTES_ONTOLOGY_DEBUG_PATH`` names a file. When it is set, the ontology stage records one
aggregated JSON line per refused vocabulary: every failing check's closed ``detail`` code, the
collection it belongs to and the reply index that failed, folded into a ``detail -> sorted
indices`` histogram, the reply's counts, and (for coverage failures) each uncovered term's closed
``kind`` keyed by its reply index. A ``paper_vocabulary_refused`` outcome can then be
diagnosed without a second paid run (the ontology model call succeeded, so the refusal is a
grounding/coverage validation failure, and the stage row alone cannot say which check failed).

A repair record additionally carries ``groundings``: one ``{sentence_hash, span_id, page, origin,
hash_known}`` tuple per terms-half ``term_grounding_unmatched`` cause. ``hash_known`` is a boolean
hash membership test -- ``True`` when the submitted ``sentence_hash`` exists in the sentence index
but a field disagrees (a mis-fielded tuple), ``False`` when it is fabricated. It is **not** a
``resolved`` flag: a grounding-unmatched tuple never resolves by definition, so ``resolved`` would
be vacuous. All five fields are identifiers, a closed code, an integer and a boolean.

The persisted reason vocabulary is unchanged: the stage row, the audit chain and the closed
``ReasonCode`` set still carry only ``paper_vocabulary_refused``. The ``detail`` codes live here
and on the in-memory exception, never on a persisted row.

**The dump never carries source text.** No canonical label, surface form, definition, sentence,
quote, span or passage string ever appears: the fields are identifiers, closed codes, integers and
counts. This is deliberate — the diagnosis must not put the paper's text in front of an agent
(a recorded decision).

When the variable is unset or empty nothing is read, written or changed: the pipeline is
byte-identical. The write is best-effort and path-bounded: the only file touched is exactly the
one the variable names, and an unwritable path is swallowed so enabling the dump can never fail a
run or change its outcome.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

__all__ = [
    "ONTOLOGY_DEBUG_ENV",
    "ontology_debug_path",
    "record_ontology_refusal",
    "record_ontology_repair",
]

# The opt-in switch. Unset or empty means the dump is off.
ONTOLOGY_DEBUG_ENV: Final = "MARTES_ONTOLOGY_DEBUG_PATH"

# One collected refusal cause: ``collection``, closed ``detail`` code, reply index (or ``None``).
# The same shape ``ontology.stage.RefusalCause`` carries; declared here so this module needs no
# import from the stage (which imports this module).
RepairCause = tuple[str, str, int | None]

# The persisted reason code every ontology refusal carries, whatever the detail. Fixed here so a
# debug record can never disagree with the stage row it diagnoses.
PERSISTED_REASON_CODE: Final = "paper_vocabulary_refused"


def ontology_debug_path() -> Path | None:
    """The dump file the environment names, or ``None`` when the dump is off."""
    configured = os.environ.get(ONTOLOGY_DEBUG_ENV)
    if configured is None or not configured.strip():
        return None
    return Path(configured)


def record_ontology_refusal(
    path: Path | None,
    *,
    publication_id: str,
    detail: str,
    collection: str,
    index: int | None,
    histogram: Mapping[str, Sequence[int]],
    counts: Mapping[str, int],
    kinds: Mapping[str, str] | None = None,
) -> None:
    """Append one text-free JSON line for a refused vocabulary; a no-op when ``path`` is ``None``.

    ``detail`` is the closed code of the first failing check, ``collection``/``index`` name where
    it failed (``index`` is ``None`` for a set-level or contract check), ``histogram`` maps every
    failing code to its sorted reply indices, ``counts`` restates the reply's totals, and ``kinds``
    maps each ``term_not_covered`` reply term index (as a string) to its closed term ``kind``. No
    canonical label, surface form, definition, sentence or quote is ever written.
    """
    if path is None:
        return
    _append(
        path,
        {
            "record": "ontology_refusal",
            "publication_id": publication_id,
            "reason_code": PERSISTED_REASON_CODE,
            "detail": detail,
            "collection": collection,
            "index": index,
            "histogram": {code: sorted(indices) for code, indices in sorted(histogram.items())},
            "counts": dict(sorted(counts.items())),
            "kinds": dict(sorted((kinds or {}).items())),
        },
    )


def record_ontology_repair(
    path: Path | None,
    *,
    publication_id: str,
    attempt: int,
    causes: Sequence[RepairCause],
    counts: Mapping[str, int],
    groundings: Sequence[Mapping[str, object]] = (),
) -> None:
    """Append one text-free repair record; a no-op when ``path`` is ``None``.

    ``attempt`` is the repair attempt number (``1`` to ``4`` -- at most two repairs per half, so at
    most four across the stage), ``causes`` is the pre-repair failure list (closed
    collection/detail codes and reply indices only) and ``counts`` restates the first reply's
    totals. ``groundings`` carries one ``{sentence_hash, span_id, page, origin, hash_known}`` tuple
    per terms-half ``term_grounding_unmatched`` cause (empty for an assertion-half record, and for
    a terms-half record with no grounding cause); ``hash_known`` is hash membership, never a
    ``resolved`` flag. No canonical label, surface form, definition, sentence, quote, span or
    passage string is ever written -- the same text-free rule ``record_ontology_refusal`` follows.
    ``record_ontology_refusal`` is unchanged.
    """
    if path is None:
        return
    ordered = sorted(causes, key=_cause_order)
    _append(
        path,
        {
            "record": "ontology_repair",
            "publication_id": publication_id,
            "reason_code": PERSISTED_REASON_CODE,
            "attempt": attempt,
            "causes": [
                {"collection": collection, "detail": detail, "index": index}
                for collection, detail, index in ordered
            ],
            "counts": dict(sorted(counts.items())),
            "groundings": [dict(entry) for entry in groundings],
        },
    )


def _cause_order(cause: RepairCause) -> tuple[str, int, str]:
    """Collection, then reply index (a set-level cause first), then closed code."""
    collection, detail, index = cause
    return (collection, -1 if index is None else index, detail)


def _append(path: Path, record: Mapping[str, object]) -> None:
    """Append one JSON line; an unwritable path is swallowed (best-effort)."""
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            handle.write("\n")
    except OSError:
        # Best-effort: an unwritable dump path must never fail the stage or change its outcome.
        return

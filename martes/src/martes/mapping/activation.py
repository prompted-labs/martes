"""The mapping log's effective view and its activation rule (round 1 §2/§4; round 2 §4.1).

The log is append-only, so several entries may name one ``source_term_id``. The **effective view**
is computed per term: a later ``refused`` entry revokes the term (design §6.5), while an inert
``mapped_core`` proposal neither activates nor revokes an earlier active entry.

Activation is exactly:

* ``relation == "exact"``, **and**
* ``status == "exact_label"`` — the deterministic same-kind label fold, active for every paper
  (no judgment is inherited), **or**
* ``status == "review_confirmed"`` and the querying publication is in ``confirmed_for`` — a review
  never leaks to a paper that was not reviewed (S-O1).

``mapped_core`` is model-proposed and **inert**; ``refused`` grants nothing; ``broader``,
``narrower`` and ``related`` are recorded and never active, and are never transitively closed.
Two distinct active targets for one term is ``conflicted`` — unreachable under the append guard,
kept as a fold-integrity net (T7 plants a fold bug to prove it fires).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final

from martes.state.term_mapping_schema import TermMappingRow

__all__ = ["TermView", "active_target", "effective_views"]

_ACTIVE_STATUSES: Final = frozenset({"exact_label", "review_confirmed"})


def active_target(row: TermMappingRow, publication_id: str) -> str | None:
    """The target an entry activates for ``publication_id``, or ``None`` when it is inert."""
    if row.relation != "exact" or row.status not in _ACTIVE_STATUSES:
        return None
    if row.status == "exact_label":
        return row.target_ref
    if publication_id in row.confirmed_for:
        return row.target_ref
    return None


@dataclass(frozen=True)
class TermView:
    """One term's effective state in the log, as seen by one querying publication."""

    source_term_id: str
    latest: TermMappingRow
    active_target: str | None
    active_targets: frozenset[str]
    conflicted: bool
    revoked: bool


def effective_views(rows: Iterable[TermMappingRow], publication_id: str) -> Mapping[str, TermView]:
    """The latest-wins effective view of every term in ``rows`` (append order)."""
    grouped: dict[str, list[TermMappingRow]] = {}
    for row in rows:
        grouped.setdefault(row.source_term_id, []).append(row)

    views: dict[str, TermView] = {}
    for source_term_id, entries in grouped.items():
        latest = entries[-1]
        if latest.status == "refused":
            views[source_term_id] = TermView(
                source_term_id=source_term_id,
                latest=latest,
                active_target=None,
                active_targets=frozenset(),
                conflicted=False,
                revoked=True,
            )
            continue
        targets = frozenset(
            target
            for entry in entries
            if (target := active_target(entry, publication_id)) is not None
        )
        views[source_term_id] = TermView(
            source_term_id=source_term_id,
            latest=latest,
            active_target=next(iter(targets)) if len(targets) == 1 else None,
            active_targets=targets,
            conflicted=len(targets) > 1,
            revoked=False,
        )
    return views

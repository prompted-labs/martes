"""Appending to the ``term_mapping/1`` log: one state row and one keyed audit row (V10).

``term_mappings`` is append-only (V2's DDL refuses ``UPDATE``/``DELETE``); this module owns the
write seam. Each append writes the state row and the matching closed ``term_mapping`` audit row in
**one transaction**, so a refused key rolls the state row back rather than leaving an unaudited
entry. ``mapping_digest`` is that audit row's HMAC ``row_hash`` — the head of the log at append
time (round 2 §4.2; round 3 §6.4).

The append guard keeps the log's activation rule representable: an append that would leave a term
with two different active targets is refused before either row is written. The targets themselves
are validated against the shipped core set, so a paper term can never be a mapping target (no
paper→paper edge).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from martes.audit import AuditKey, AuditWriter, read_rows
from martes.contracts.term_mapping import TermMapping
from martes.mapping.activation import active_target, effective_views
from martes.mapping.core import is_core_target
from martes.mapping.errors import MappingRefused
from martes.state.database import Database
from martes.state.term_mapping_schema import (
    TermMappingRow,
    append_term_mapping,
    read_term_mappings,
)

__all__ = [
    "MappingAppend",
    "append_mapping",
    "created_at_now",
    "mapping_log_head",
    "revoke_mapping",
]

Clock = Callable[[], float]


@dataclass(frozen=True)
class MappingAppend:
    """One appended entry and the ``mapping_digest`` (its audit row's HMAC head)."""

    row: TermMappingRow
    mapping_digest: str


def created_at_now(clock: Clock = time.time) -> str:
    """The 20-character UTC timestamp the state table's CHECK requires."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock()))


def _row_from_entry(entry: TermMapping, created_at: str) -> TermMappingRow:
    return TermMappingRow(
        source_term_id=entry.source_term_id,
        target_kind=entry.target_kind,
        target_ref=entry.target_ref,
        relation=entry.relation,
        status=entry.status,
        evidence_kind=entry.evidence_kind,
        created_at=created_at,
        origin_publication=entry.origin_publication,
        scope=entry.scope,
        confirmed_for=tuple(entry.confirmed_for),
    )


def append_mapping(
    database: Database,
    audit: AuditWriter,
    entry: TermMapping,
    *,
    created_at: str | None = None,
) -> MappingAppend:
    """Append one validated ``term_mapping/1`` entry, atomically with its audit row.

    Raises :class:`MappingRefused` when the target is not a shipped core identity
    (``target_not_core``) or when the entry would leave the term with two active targets
    (``conflicting_active_mapping``). The audit writer fails closed without a key, and its failure
    rolls the state row back.
    """
    if not isinstance(entry, TermMapping):
        raise TypeError("the mapping log appends validated term_mapping/1 entries")
    if not is_core_target(entry.target_kind, entry.target_ref):
        raise MappingRefused("target_not_core")
    stamp = created_at or created_at_now()
    row = _row_from_entry(entry, stamp)
    existing = effective_views(read_term_mappings(database), entry.origin_publication)
    view = existing.get(entry.source_term_id)
    if view is not None and view.active_target is not None:
        new_target = active_target(row, entry.origin_publication)
        if new_target is not None and new_target != view.active_target:
            raise MappingRefused("conflicting_active_mapping")

    with database.transaction():
        stored = append_term_mapping(database, row)
        if stored.entry_seq is None:  # the table assigns it; this is unreachable
            raise MappingRefused("entry_seq_missing")
        audit_row = audit.append(
            "term_mapping",
            term_id=stored.source_term_id,
            target_kind=stored.target_kind,
            target_ref=stored.target_ref,
            relation=stored.relation,
            status=stored.status,
            entry_seq=stored.entry_seq,
        )
    return MappingAppend(row=stored, mapping_digest=audit_row.row_hash)


def revoke_mapping(
    database: Database,
    audit: AuditWriter,
    *,
    source_term_id: str,
    target_kind: str,
    target_ref: str,
    origin_publication: str,
    created_at: str | None = None,
) -> MappingAppend:
    """Revoke a term by appending a superseding ``refused`` entry (design §6.5).

    The entry names the target it revokes; the audit row records the refusal like any other append.
    """
    entry = TermMapping.model_validate(
        {
            "source_term_id": source_term_id,
            "target_kind": target_kind,
            "target_ref": target_ref,
            "relation": "exact",
            "status": "refused",
            "evidence_kind": "review",
            "origin_publication": origin_publication,
            "scope": "global",
            "confirmed_for": [],
        }
    )
    return append_mapping(database, audit, entry, created_at=created_at)


def mapping_log_head(database: Database, key: AuditKey | None) -> str | None:
    """The HMAC ``row_hash`` of the latest ``term_mapping`` row — the log's head, or ``None``.

    The chain is verified under ``key`` first, so a head read from a broken chain raises rather
    than being reported. This is the value the doctor re-reads and compares to the export (S1).
    """
    rows = read_rows(database, key, kind="term_mapping")
    return rows[-1].row_hash if rows else None

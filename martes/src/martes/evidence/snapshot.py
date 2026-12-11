"""The evidence snapshot (design C-07, "Evidence snapshot"; plan S-43).

``snapshot_id = sha256(canonical JSON of the sorted (evidence_id, content_hash) pairs and the
registry version)``, **frozen at rank time**: ``freeze_snapshot`` reads every evidence row the run
fetched, computes the id and stores the snapshot and its member ids once. The ranker (C-16) takes
an ``EvidenceSnapshot`` and nothing else about the world, so "same spec plus same snapshot gives
the same ranking" is the whole determinism claim (the claim does not extend across runs: evidence
ids are run-scoped).

``load_snapshot`` re-derives the id from the stored members and refuses a snapshot whose rows no
longer hash to it (``SnapshotMismatch``): the tables are append-only by trigger, and this check is
the second line for a database edited outside the engine.

``foreign_citations`` is the P-2 predicate as a function: of the evidence ids a result cites, the
ones that are not rows this run fetched.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from martes.evidence.errors import SnapshotMismatch
from martes.obs import counter
from martes.obs.records import format_ts
from martes.registry import package_registry
from martes.state.database import Database
from martes.state.evidence_schema import (
    SnapshotRow,
    StoredEvidence,
    insert_snapshot,
    read_evidence_by_ids,
    read_evidence_for_run,
    read_snapshot_members,
    read_snapshot_row,
)

__all__ = [
    "SNAPSHOT_LABEL",
    "EvidenceSnapshot",
    "compute_snapshot_id",
    "foreign_citations",
    "freeze_snapshot",
    "load_snapshot",
]

SNAPSHOT_LABEL: Final = "martes.evidence_snapshot/1"


@dataclass(frozen=True)
class EvidenceSnapshot:
    """A frozen set of evidence rows, identified by the hash of what is in it."""

    snapshot_id: str
    registry_version: str
    records: tuple[StoredEvidence, ...]

    def pairs(self) -> tuple[tuple[str, str], ...]:
        return tuple((r.record.evidence_id, r.record.content_hash) for r in self.records)


def compute_snapshot_id(pairs: Iterable[tuple[str, str]], registry_version: str) -> str:
    """The snapshot id for ``(evidence_id, content_hash)`` pairs and a registry version."""
    ordered = sorted((str(eid), str(chash)) for eid, chash in pairs)
    if len({eid for eid, _ in ordered}) != len(ordered):
        raise ValueError("an evidence id appears once in a snapshot")
    payload = {
        "label": SNAPSHOT_LABEL,
        "evidence": [[eid, chash] for eid, chash in ordered],
        "registry_version": registry_version,
    }
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def freeze_snapshot(
    database: Database,
    *,
    run_id: str,
    registry_version: str | None = None,
    frozen_at: str | None = None,
) -> EvidenceSnapshot:
    """Freeze every evidence row ``run_id`` fetched into one snapshot and store it."""
    version = registry_version if registry_version is not None else _registry_version()
    records = tuple(read_evidence_for_run(database, run_id))
    snapshot = EvidenceSnapshot(
        snapshot_id=compute_snapshot_id(
            ((r.record.evidence_id, r.record.content_hash) for r in records), version
        ),
        registry_version=version,
        records=records,
    )
    written = insert_snapshot(
        database,
        SnapshotRow(
            snapshot_id=snapshot.snapshot_id,
            registry_version=version,
            frozen_at=frozen_at if frozen_at is not None else format_ts(time.time()),
            member_count=len(records),
        ),
        [r.record.evidence_id for r in records],
    )
    counter("evidence_snapshot_frozen_count").add(1 if written else 0)
    return snapshot


def load_snapshot(database: Database, snapshot_id: str) -> EvidenceSnapshot:
    """The stored snapshot, verified: its members must hash back to its id."""
    row = read_snapshot_row(database, snapshot_id)
    if row is None:
        raise SnapshotMismatch
    member_ids = read_snapshot_members(database, snapshot_id)
    records = tuple(read_evidence_by_ids(database, member_ids))
    snapshot = EvidenceSnapshot(
        snapshot_id=row.snapshot_id, registry_version=row.registry_version, records=records
    )
    if (
        len(member_ids) != row.member_count
        or len(records) != len(member_ids)
        or compute_snapshot_id(snapshot.pairs(), row.registry_version) != row.snapshot_id
    ):
        raise SnapshotMismatch
    return snapshot


def foreign_citations(database: Database, run_id: str, evidence_ids: Sequence[str]) -> list[str]:
    """The cited ids that are not evidence rows ``run_id`` fetched (P-2), sorted, no repeats."""
    found = {
        row.record.evidence_id: row.fetch_run_id
        for row in read_evidence_by_ids(database, evidence_ids)
    }
    return sorted({eid for eid in evidence_ids if found.get(eid) != run_id})


def _registry_version() -> str:
    return package_registry().registry_version

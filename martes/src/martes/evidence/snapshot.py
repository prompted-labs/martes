"""The evidence snapshot (design C-07, "Evidence snapshot").

``snapshot_id = sha256(canonical JSON of the sorted (evidence_id, content_hash) pairs and the
registry version)``, **frozen at rank time**: ``freeze_snapshot`` reads every evidence row the run
fetched, computes the id and stores the snapshot and its member ids once. The ranker (C-16) takes
an ``EvidenceSnapshot`` and nothing else about the world, so "same spec plus same snapshot gives
the same ranking" is the whole determinism claim (the claim does not extend across runs: evidence
ids are run-scoped).

**Paper members.** A snapshot may also freeze paper evidence (``martes.paper_evidence/1`` items,
read from the graph and claims stores). Each one is stored as ``(snapshot_id, evidence_id,
publication_id, content_hash)`` in ``snapshot_paper_member`` — ids and hashes only; the claim
text, a value, a unit, a DOI and a page stay out of the table. Paper items are not
``evidence_record`` rows. When a snapshot has paper members, or was read under a published set,
the id also covers the sorted paper ``(evidence_id, content_hash)`` pairs and the
``published_set_id``, so a retraction (which changes the set id) or a changed claim yields a new
snapshot id. A snapshot with neither keeps the original payload shape, so database-only evidence
hashes by the same rule as before.

``load_snapshot`` re-derives the id from the stored members and refuses a snapshot whose rows no
longer hash to it (``SnapshotMismatch``): the tables are append-only by trigger, and this check is
the second line for a database edited outside the engine. The published-set id is not stored with
the snapshot, so a caller that froze with one passes it back to ``load_snapshot``; a snapshot
loaded without the id it was frozen with fails the hash check.

``foreign_citations`` is the P-2 predicate as a function: of the evidence ids a result cites, the
ones that are not rows this run fetched.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from martes.contracts.paper_evidence import PaperEvidence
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
from martes.state.fusion_schema import ensure_fusion_schema

__all__ = [
    "SNAPSHOT_LABEL",
    "EvidenceSnapshot",
    "PaperMember",
    "compute_snapshot_id",
    "foreign_citations",
    "freeze_snapshot",
    "load_snapshot",
]

# Version 2: the id can cover paper members and the published-set id (see the module docstring).
SNAPSHOT_LABEL: Final = "martes.evidence_snapshot/2"

_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_PAPER_TABLE_EXISTS: Final = (
    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_paper_member'"
)
_PAPER_INSERT: Final = (
    "INSERT INTO snapshot_paper_member (snapshot_id, evidence_id, publication_id, content_hash)"
    " VALUES (?, ?, ?, ?)"
)
_PAPER_SELECT: Final = (
    "SELECT evidence_id, publication_id, content_hash FROM snapshot_paper_member"
    " WHERE snapshot_id = ? ORDER BY evidence_id"
)


@dataclass(frozen=True)
class PaperMember:
    """What a snapshot keeps of one paper item: its id, its publication and its content hash."""

    evidence_id: str
    publication_id: str
    content_hash: str


@dataclass(frozen=True)
class EvidenceSnapshot:
    """A frozen set of evidence rows, identified by the hash of what is in it.

    ``paper_members`` are sorted by evidence id; ``published_set_id`` is the set the paper
    evidence was read under, or ``None`` for a database-only snapshot.
    """

    snapshot_id: str
    registry_version: str
    records: tuple[StoredEvidence, ...]
    paper_members: tuple[PaperMember, ...] = ()
    published_set_id: str | None = None

    def pairs(self) -> tuple[tuple[str, str], ...]:
        return tuple((r.record.evidence_id, r.record.content_hash) for r in self.records)

    def paper_pairs(self) -> tuple[tuple[str, str], ...]:
        return tuple((m.evidence_id, m.content_hash) for m in self.paper_members)


def compute_snapshot_id(
    pairs: Iterable[tuple[str, str]],
    registry_version: str,
    *,
    paper_pairs: Iterable[tuple[str, str]] = (),
    published_set_id: str | None = None,
) -> str:
    """The snapshot id for ``(evidence_id, content_hash)`` pairs and a registry version.

    ``paper_pairs`` and ``published_set_id`` extend the payload only when given, so a
    database-only snapshot hashes the label, the evidence pairs and the registry version.
    """
    ordered = sorted((str(eid), str(chash)) for eid, chash in pairs)
    paper = sorted((str(eid), str(chash)) for eid, chash in paper_pairs)
    ids = [eid for eid, _ in ordered] + [eid for eid, _ in paper]
    if len(set(ids)) != len(ids):
        raise ValueError("an evidence id appears once in a snapshot")
    payload: dict[str, object] = {
        "label": SNAPSHOT_LABEL,
        "evidence": [[eid, chash] for eid, chash in ordered],
        "registry_version": registry_version,
    }
    if paper:
        payload["paper"] = [[eid, chash] for eid, chash in paper]
    if published_set_id is not None:
        payload["published_set_id"] = published_set_id
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def freeze_snapshot(
    database: Database,
    *,
    run_id: str,
    registry_version: str | None = None,
    frozen_at: str | None = None,
    paper_items: Sequence[PaperEvidence] = (),
    published_set_id: str | None = None,
) -> EvidenceSnapshot:
    """Freeze every evidence row ``run_id`` fetched into one snapshot and store it.

    ``paper_items`` are the paper evidence the run read; only each item's id, publication id and
    content hash are stored. They were read under ``published_set_id``, which the caller must
    then name. The snapshot, its database members and its paper members are written in one
    transaction.
    """
    if paper_items and published_set_id is None:
        raise ValueError("paper evidence is frozen under the published set it was read from")
    if published_set_id is not None and not _SHA256.fullmatch(published_set_id):
        raise ValueError("a published-set id is a sha256 hex digest")
    version = registry_version if registry_version is not None else _registry_version()
    records = tuple(read_evidence_for_run(database, run_id))
    members = tuple(
        sorted(
            (PaperMember(i.evidence_id, i.publication_id, i.content_hash) for i in paper_items),
            key=lambda m: m.evidence_id,
        )
    )
    snapshot = EvidenceSnapshot(
        snapshot_id=compute_snapshot_id(
            ((r.record.evidence_id, r.record.content_hash) for r in records),
            version,
            paper_pairs=((m.evidence_id, m.content_hash) for m in members),
            published_set_id=published_set_id,
        ),
        registry_version=version,
        records=records,
        paper_members=members,
        published_set_id=published_set_id,
    )
    if members:
        ensure_fusion_schema(database)
    with database.transaction() as conn:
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
        if written:
            for member in members:
                conn.execute(
                    _PAPER_INSERT,
                    (
                        snapshot.snapshot_id,
                        member.evidence_id,
                        member.publication_id,
                        member.content_hash,
                    ),
                )
    counter("evidence_snapshot_frozen_count").add(1 if written else 0)
    return snapshot


def load_snapshot(
    database: Database, snapshot_id: str, *, published_set_id: str | None = None
) -> EvidenceSnapshot:
    """The stored snapshot, verified: its members must hash back to its id.

    ``published_set_id`` is the set the snapshot was frozen under (``None`` for a database-only
    snapshot); it is part of the hash, so a wrong or missing one is a ``SnapshotMismatch``.
    """
    row = read_snapshot_row(database, snapshot_id)
    if row is None:
        raise SnapshotMismatch
    member_ids = read_snapshot_members(database, snapshot_id)
    records = tuple(read_evidence_by_ids(database, member_ids))
    paper_members = _read_paper_members(database, snapshot_id)
    snapshot = EvidenceSnapshot(
        snapshot_id=row.snapshot_id,
        registry_version=row.registry_version,
        records=records,
        paper_members=paper_members,
        published_set_id=published_set_id,
    )
    if (
        len(member_ids) != row.member_count
        or len(records) != len(member_ids)
        or compute_snapshot_id(
            snapshot.pairs(),
            row.registry_version,
            paper_pairs=snapshot.paper_pairs(),
            published_set_id=published_set_id,
        )
        != row.snapshot_id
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


def _read_paper_members(database: Database, snapshot_id: str) -> tuple[PaperMember, ...]:
    """The snapshot's paper members; a database with no such table has none.

    A missing table cannot hide members: a snapshot frozen with paper members hashes them into
    its id, so the caller's hash check refuses the snapshot when they are not found.
    """
    if not database.query(_PAPER_TABLE_EXISTS):
        return ()
    return tuple(
        PaperMember(str(eid), str(pid), str(chash))
        for eid, pid, chash in database.query(_PAPER_SELECT, (snapshot_id,))
    )


def _registry_version() -> str:
    return package_registry().registry_version

"""The published set: which publications a query-time read may use (§4.1).

A publication is **published** when its ``publications`` row is ``committed`` and no
``retraction`` row names it, whatever state that retraction row is in::

    published = {publication_id : state == 'committed'} - {publication_id : has a retraction row}

A row that is only ``graph_written`` (or ``claims_written``, ``vectors_written``) is not
published, although the graph already holds its triples and the row already carries a
``committed_at`` timestamp: the commit point is the state, not the timestamp. Every reader of the
graph store, the claims store and the provenance resolver takes the set this module returns.

**Fail closed.** Either table that cannot be read raises
:class:`martes.state.errors.StoreUnavailable` (``"publish"`` or ``"retraction"``; exit 3 at the
CLI). A set that could not be computed is never an empty set: an empty set reads as "nothing is
published" and would quietly turn a store outage into a clean, answer-less run. The same holds
for a committed row whose commit facts are missing, since such a row cannot be identified in
``published_set_id``.

**Read order.** The publication table is read first and the retraction table second. A retraction
recorded between the two reads is then subtracted, so a race can only shrink the set; the opposite
order could keep a publication that was retracted a moment earlier.

``published_set_id`` identifies exactly which publications, at which commit and with which graph
content, an evidence snapshot was built from. It changes when a publication is committed, when one
is retracted and when a committed publication's JSON-LD changes.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from martes.state.database import Database
from martes.state.errors import StoreUnavailable
from martes.state.retraction_schema import retracted_publication_ids

__all__ = [
    "PublishedPublication",
    "PublishedSet",
    "compute_published_set_id",
    "resolve_published_set",
]

_PUBLISH_STORE: Final = "publish"
_COMMITTED_SELECT: Final = (
    "SELECT publication_id, committed_at, jsonld_sha256 FROM publications"
    " WHERE state = 'committed' ORDER BY publication_id"
)


@dataclass(frozen=True, order=True)
class PublishedPublication:
    """One published publication, with the commit facts that identify it in the set id."""

    publication_id: str
    committed_at: str
    jsonld_sha256: str


@dataclass(frozen=True)
class PublishedSet:
    """The resolved set: its members, sorted by publication id, and the id of exactly them."""

    members: tuple[PublishedPublication, ...]
    published_set_id: str

    @property
    def publication_ids(self) -> frozenset[str]:
        return frozenset(member.publication_id for member in self.members)


def compute_published_set_id(members: Iterable[PublishedPublication]) -> str:
    """The set id: sha256 of the canonical JSON of the sorted ``(id, committed_at, jsonld)``.

    The result does not depend on the order ``members`` arrives in. A publication id appearing
    twice is refused: the set holds each publication once.
    """
    ordered = sorted(members)
    if len({member.publication_id for member in ordered}) != len(ordered):
        raise ValueError("a publication appears once in a published set")
    triples = [[m.publication_id, m.committed_at, m.jsonld_sha256] for m in ordered]
    text = json.dumps(triples, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def resolve_published_set(database: Database) -> PublishedSet:
    """The publications that are committed and not retracted, with their set id.

    Raises ``StoreUnavailable("publish")`` or ``StoreUnavailable("retraction")`` when the table
    cannot be read; never returns an empty set in place of an unreadable table.
    """
    committed = _read_committed(database)
    retracted = retracted_publication_ids(database)
    members = tuple(m for m in committed if m.publication_id not in retracted)
    return PublishedSet(members=members, published_set_id=compute_published_set_id(members))


def _read_committed(database: Database) -> tuple[PublishedPublication, ...]:
    try:
        rows = database.query(_COMMITTED_SELECT)
    except sqlite3.Error:
        raise StoreUnavailable(_PUBLISH_STORE) from None
    members: list[PublishedPublication] = []
    for publication_id, committed_at, jsonld_sha256 in rows:
        if not all(isinstance(v, str) for v in (publication_id, committed_at, jsonld_sha256)):
            # A committed row without its commit facts breaks the table's own contract.
            raise StoreUnavailable(_PUBLISH_STORE)
        members.append(PublishedPublication(publication_id, committed_at, jsonld_sha256))
    return tuple(members)

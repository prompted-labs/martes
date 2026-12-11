"""The ``term_occurrences`` rows (design round 2 §6.1; Ruling 5 §2; plan V2).

One row per (global ``term_id``, ``publication_id``) pair: the enumeration the cross-paper query
path reads to find the publications carrying a term. A term's identity is publication-independent
(design round 1 §1), so the same term named in two papers has two rows under one ``term_id``.

This is a **new** component at version 1. V2 owns the DDL; the ``ontology`` stage populates it at
V7 and the cross-paper path reads it at V10. The row belongs to a publication, so
``ensure_term_occurrence_schema`` creates ``publications`` first and an unknown publication is
refused by the foreign key.

The table is a projection of the latest vocabulary document for a publication, not an append-only
log: ``write_term_occurrences`` replaces that publication's rows in one transaction, so a re-run
with a different term set leaves no stale enumeration behind.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from martes.state.database import Database
from martes.state.publication_schema import ensure_publication_schema

__all__ = [
    "TERM_OCCURRENCES_COMPONENT",
    "TERM_OCCURRENCES_SCHEMA_VERSION",
    "TERM_OCCURRENCE_COLUMNS",
    "ensure_term_occurrence_schema",
    "read_publications_for_term",
    "write_term_occurrences",
]

TERM_OCCURRENCES_COMPONENT: Final = "term_occurrences"
# New component, version 1 (V2). It has no predecessor, so ``state.migrations`` never rebuilds it.
TERM_OCCURRENCES_SCHEMA_VERSION: Final = 1

TERM_OCCURRENCE_COLUMNS: Final = (
    "term_id",
    "publication_id",
)

_PUBLICATION_CHECK: Final = (
    "length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'"
    " AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'"
)
# ``term_id = "trm_" + sha256(...)[:32]`` (design round 1 §1): a 36-character lowercase hex id.
_TERM_ID_CHECK: Final = (
    "length(term_id) = 36 AND substr(term_id, 1, 4) = 'trm_'"
    " AND substr(term_id, 5) NOT GLOB '*[^0-9a-f]*'"
)

_DDL: Final = (
    f"""
    CREATE TABLE term_occurrences (
        term_id TEXT NOT NULL CHECK ({_TERM_ID_CHECK}),
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK ({_PUBLICATION_CHECK}),
        PRIMARY KEY (term_id, publication_id)
    ) STRICT
    """,
    "CREATE INDEX term_occurrences_publication ON term_occurrences (publication_id, term_id)",
)

_INSERT: Final = "INSERT INTO term_occurrences (term_id, publication_id) VALUES (?, ?)"
_SELECT: Final = "SELECT publication_id FROM term_occurrences WHERE term_id = ?"


def ensure_term_occurrence_schema(database: Database) -> None:
    """Create the occurrence table if this database has none (idempotent).

    The publication table is created first: every occurrence row belongs to a publication.
    """
    ensure_publication_schema(database)
    database.apply_schema(TERM_OCCURRENCES_COMPONENT, TERM_OCCURRENCES_SCHEMA_VERSION, _DDL)


def write_term_occurrences(
    database: Database, publication_id: str, term_ids: Sequence[str]
) -> tuple[str, ...]:
    """Replace one publication's occurrence rows with ``term_ids``; return the terms written.

    The vocabulary document for a publication is the source of truth, so this is a replacement
    (delete that publication's rows, then insert the new set) rather than an append: a re-run that
    names a different term set leaves exactly the new set. Duplicate ids are collapsed; an unknown
    publication is refused by the foreign key.
    """
    terms = tuple(dict.fromkeys(term_ids))
    for term_id in terms:
        if not isinstance(term_id, str):
            raise TypeError("a term occurrence carries a term id string")
    with database.transaction() as conn:
        conn.execute("DELETE FROM term_occurrences WHERE publication_id = ?", (publication_id,))
        conn.executemany(_INSERT, [(term_id, publication_id) for term_id in terms])
    return terms


def read_publications_for_term(database: Database, term_id: str) -> tuple[str, ...]:
    """Every publication that carries ``term_id``, in publication-id order."""
    rows = database.query(_SELECT + " ORDER BY publication_id", (term_id,))
    return tuple(str(row[0]) for row in rows)

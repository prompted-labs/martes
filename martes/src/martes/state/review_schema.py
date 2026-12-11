"""The ``review`` rows: what a drop or a conflict records (design §B.4.3, §B.10.1).

The design names the table in its sink list and pins the conflict-group row's facts —
``(conflict_group_id, publication_id, property_id, member_count, reason_code="conflicting_values")``
— and states the row class: **metadata, never paper text; a closed DDL with no free-text column**
(the design record). This component is a **new** one at version 1; it adds no column
to another component.

Three properties of the shape are load-bearing:

* **Ids and counts only.** The columns are a publication id, a property id, an optional conflict
  group id, a member count and a fixed reason code. There is no field a sentence, a value or a
  material mention could reach, so a review row cannot leak paper text by construction.
* **One row per drop, one per conflict group.** A provenance drop is a single item
  (``member_count = 1``, no group). A conflict group is one row for the whole group, carrying the
  group id and its member count — the design's record, not one row per member.
* **Deterministic identity, so a re-run writes nothing new.** ``review_id`` derives from the
  facts the row records plus a discriminator (the dropped item's ``value_id``, or the conflict
  group's id). ``write_review`` is an insert-if-absent, so re-running extraction over the same
  model output leaves the same rows; the counter counts rows actually inserted.

The row belongs to a publication, so ``ensure_review_schema`` creates ``publications`` first (as
``stage_schema`` does) and a row is refused for an unknown publication.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Final

from martes.state.database import Database
from martes.state.publication_schema import ensure_publication_schema

__all__ = [
    "REVIEW_COLUMNS",
    "REVIEW_COMPONENT",
    "REVIEW_SCHEMA_VERSION",
    "ReviewRow",
    "ensure_review_schema",
    "make_review_row",
    "read_reviews_for_publication",
    "review_columns_of_row",
    "write_review",
]

REVIEW_COMPONENT: Final = "review"
# New component, version 1. A different recorded version raises SchemaMismatch; the state layer
# has no migration path.
REVIEW_SCHEMA_VERSION: Final = 1

# Every column the review row has. The five design-named facts come first, in the design's order;
# ``review_id`` is the table's key and is derived, never chosen.
REVIEW_COLUMNS: Final = (
    "conflict_group_id",
    "publication_id",
    "property_id",
    "member_count",
    "reason_code",
    "review_id",
)

_DDL: Final = (
    """
    CREATE TABLE review (
        review_id TEXT PRIMARY KEY
            CHECK (length(review_id) = 36 AND substr(review_id, 1, 4) = 'rev_'
                   AND substr(review_id, 5) NOT GLOB '*[^0-9a-f]*'),
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        property_id TEXT NOT NULL
            CHECK (length(property_id) BETWEEN 1 AND 64
                   AND property_id GLOB '[a-z]*' AND property_id NOT GLOB '*[^a-z0-9_]*'),
        conflict_group_id TEXT
            CHECK (conflict_group_id IS NULL OR
                   (length(conflict_group_id) = 36 AND substr(conflict_group_id, 1, 4) = 'cfg_'
                    AND substr(conflict_group_id, 5) NOT GLOB '*[^0-9a-f]*')),
        member_count INTEGER NOT NULL CHECK (member_count >= 1),
        reason_code TEXT NOT NULL
            CHECK (length(reason_code) BETWEEN 1 AND 64
                   AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')
    ) STRICT
    """,
    "CREATE INDEX review_publication ON review (publication_id, property_id)",
)

_INSERT: Final = (
    "INSERT INTO review (review_id, publication_id, property_id, conflict_group_id,"
    " member_count, reason_code) VALUES (?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (review_id) DO NOTHING"
)
_SELECT: Final = (
    "SELECT review_id, publication_id, property_id, conflict_group_id, member_count, reason_code"
    " FROM review"
)


@dataclass(frozen=True)
class ReviewRow:
    """One ``review`` row: the design's five facts plus the derived key."""

    review_id: str
    publication_id: str
    property_id: str
    conflict_group_id: str | None
    member_count: int
    reason_code: str


def make_review_row(
    *,
    publication_id: str,
    property_id: str,
    reason_code: str,
    member_count: int,
    conflict_group_id: str | None = None,
    discriminator: str | None = None,
) -> ReviewRow:
    """A row with its deterministic id: same facts and discriminator, same id.

    ``discriminator`` distinguishes two drops that share publication, property and reason (two
    values of the same property dropped for the same limb); it is the dropped item's ``value_id``.
    A conflict-group row passes no discriminator: the group id already identifies it.
    """
    payload = json.dumps(
        {
            "publication_id": publication_id,
            "property_id": property_id,
            "reason_code": reason_code,
            "member_count": member_count,
            "conflict_group_id": conflict_group_id,
            "discriminator": "" if discriminator is None else discriminator,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    review_id = "rev_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
    return ReviewRow(
        review_id=review_id,
        publication_id=publication_id,
        property_id=property_id,
        conflict_group_id=conflict_group_id,
        member_count=member_count,
        reason_code=reason_code,
    )


def ensure_review_schema(database: Database) -> None:
    """Create the review table if this database has none (idempotent)."""
    ensure_publication_schema(database)
    database.apply_schema(REVIEW_COMPONENT, REVIEW_SCHEMA_VERSION, _DDL)


def write_review(database: Database, row: ReviewRow) -> bool:
    """Insert ``row`` if absent; ``True`` when this call wrote it, ``False`` when it was present."""
    with database.transaction() as conn:
        cursor = conn.execute(
            _INSERT,
            (
                row.review_id,
                row.publication_id,
                row.property_id,
                row.conflict_group_id,
                row.member_count,
                row.reason_code,
            ),
        )
        return cursor.rowcount > 0


def review_columns_of_row(row: ReviewRow) -> tuple[object, ...]:
    """The row as the documented column order (the schema test pins it against ``REVIEW_COLUMNS``)."""
    return (
        row.conflict_group_id,
        row.publication_id,
        row.property_id,
        row.member_count,
        row.reason_code,
        row.review_id,
    )


def read_reviews_for_publication(database: Database, publication_id: str) -> list[ReviewRow]:
    """Every review row of one publication, in insertion-id order (deterministic)."""
    rows = database.query(
        _SELECT + " WHERE publication_id = ? ORDER BY review_id", (publication_id,)
    )
    return [
        ReviewRow(
            review_id=str(values[0]),
            publication_id=str(values[1]),
            property_id=str(values[2]),
            conflict_group_id=None if values[3] is None else str(values[3]),
            member_count=int(values[4]),
            reason_code=str(values[5]),
        )
        for values in rows
    ]

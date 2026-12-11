"""The ``retraction`` rows and the admission gate (design §4.1, §4.14; D8).

One row per retracted publication. The row is the **permanent** record that keeps a DOI out of
every published set: it is inserted when ``retract`` is requested and advances through the
closed state path ``requested -> graph_dropped -> points_deleted -> complete``. Nothing deletes
a row and nothing rewrites its identity (F-R1); a state can only advance (a regression aborts).
``INSERT OR REPLACE`` is refused too: SQLite's ``OR REPLACE`` deletes the old row first, so a
``BEFORE DELETE`` trigger never fires for it, and the ``BEFORE INSERT`` trigger SEC-NB asks for
is what closes that hole.

**SEC-NA — one canonical DOI.** A DOI is case-insensitive (the DOI handbook), so the row stores
the canonical form: :func:`normalise_doi` trims and case-folds, and the table itself refuses a
non-canonical ``doi`` (``doi = lower(doi)``, no whitespace) with a unique index on it. The gate
normalises the value it is given with the same function, so ``10.1234/ABC`` and ``10.1234/abc``
reach one row. This is the one normaliser the gate and ``retract`` share; the pre-existing
``orchestrate.ingest.normalise_doi`` implements the identical rule for the ingest entry and is
left untouched here (see the B0A-2 report's follow-up: it should delegate to this function).

**Fail closed.** Every reader of the table goes through the functions below; a table that cannot
be read raises ``StoreUnavailable("retraction")`` (exit 3 upstream), never an empty set. The
published-set resolver (``fusion/published_set``) must use :func:`retracted_publication_ids`.

The row belongs to a publication, so ``ensure_retraction_schema`` creates ``publications`` first.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Final

from martes.state.database import Database
from martes.state.errors import PublicationRetracted, StoreUnavailable
from martes.state.publication_schema import ensure_publication_schema

__all__ = [
    "RETRACTION_COLUMNS",
    "RETRACTION_COMPONENT",
    "RETRACTION_SCHEMA_VERSION",
    "RETRACTION_STATES",
    "PublicationRetracted",
    "ensure_retraction_schema",
    "normalise_doi",
    "retracted_publication_ids",
    "retraction_gate",
]

RETRACTION_COMPONENT: Final = "retraction"
# New component, version 1. A different recorded version raises SchemaMismatch; the state
# layer has no migration path.
RETRACTION_SCHEMA_VERSION: Final = 1

RETRACTION_STATES: Final = ("requested", "graph_dropped", "points_deleted", "complete")
_STATE_RANK_SQL: Final = (
    "(CASE {new_or_old}.state WHEN 'requested' THEN 1 WHEN 'graph_dropped' THEN 2"
    " WHEN 'points_deleted' THEN 3 ELSE 4 END)"
)

# Every column the retraction row has, in the design's order (``des:343``). A schema test pins
# this set; no column is added, renamed or reordered.
RETRACTION_COLUMNS: Final = (
    "retraction_id",
    "publication_id",
    "doi",
    "state",
    "requested_at",
    "completed_at",
    "pdf_sha256",
)

# The DoD's DOI shape, the same one ``contracts.provider.Doi`` and the ingest entry use.
_DOI_PATTERN: Final = re.compile(r"^10\.\d{4,9}/\S+$")

_DDL: Final = (
    """
    CREATE TABLE retraction (
        retraction_id TEXT PRIMARY KEY
            CHECK (length(retraction_id) BETWEEN 1 AND 128
                   AND retraction_id GLOB '[A-Za-z0-9]*'
                   AND retraction_id NOT GLOB '*[^A-Za-z0-9_.:-]*'),
        publication_id TEXT NOT NULL UNIQUE REFERENCES publications (publication_id)
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        doi TEXT NOT NULL UNIQUE
            CHECK (length(doi) BETWEEN 8 AND 512 AND doi NOT GLOB '*[^!-~]*'
                   AND doi = lower(doi)),
        state TEXT NOT NULL CHECK (state IN (
            'requested', 'graph_dropped', 'points_deleted', 'complete')),
        requested_at TEXT NOT NULL CHECK (length(requested_at) = 20),
        completed_at TEXT CHECK (completed_at IS NULL OR length(completed_at) = 20),
        pdf_sha256 TEXT CHECK (pdf_sha256 IS NULL OR (length(pdf_sha256) = 64
            AND pdf_sha256 NOT GLOB '*[^0-9a-f]*')),
        CHECK ((state = 'complete') = (completed_at IS NOT NULL))
    ) STRICT
    """,
    """
    CREATE TRIGGER retraction_identity_is_fixed
    BEFORE UPDATE OF retraction_id, publication_id, doi, requested_at ON retraction
    BEGIN
        SELECT RAISE(ABORT, 'a retraction row identity column cannot change');
    END
    """,
    f"""
    CREATE TRIGGER retraction_state_only_advances
    BEFORE UPDATE OF state ON retraction
    WHEN {_STATE_RANK_SQL.format(new_or_old="NEW")} <= {_STATE_RANK_SQL.format(new_or_old="OLD")}
    BEGIN
        SELECT RAISE(ABORT, 'a retraction state can only advance');
    END
    """,
    """
    CREATE TRIGGER retraction_rows_are_kept
    BEFORE DELETE ON retraction
    BEGIN
        SELECT RAISE(ABORT, 'a retraction row cannot be deleted');
    END
    """,
    """
    CREATE TRIGGER retraction_refuses_reinsert
    BEFORE INSERT ON retraction
    WHEN EXISTS (
        SELECT 1 FROM retraction
        WHERE retraction_id = NEW.retraction_id
           OR publication_id = NEW.publication_id
           OR doi = NEW.doi
    )
    BEGIN
        SELECT RAISE(ABORT, 'a retraction row cannot be replaced');
    END
    """,
)


def normalise_doi(value: object) -> str | None:
    """The value as a canonical DOI, or ``None``: trim, case-fold and match the DoD's shape.

    A DOI is case-insensitive, so the canonical form is lower-case; nothing else is stripped (a
    value that needs a prefix removed is not DOI-shaped as given). This is the one normaliser
    ``retract`` and the gate share (SEC-NA).
    """
    if type(value) is not str:
        return None
    candidate = value.strip().lower()
    return candidate if _DOI_PATTERN.fullmatch(candidate) else None


def ensure_retraction_schema(database: Database) -> None:
    """Create the retraction table if this database has none (idempotent)."""
    ensure_publication_schema(database)
    database.apply_schema(RETRACTION_COMPONENT, RETRACTION_SCHEMA_VERSION, _DDL)


def _read_publication_ids(database: Database) -> list[str]:
    """Read every retracted publication id; a table that cannot be read fails closed."""
    try:
        rows = database.query("SELECT publication_id FROM retraction ORDER BY publication_id")
    except sqlite3.Error:
        raise StoreUnavailable("retraction") from None
    return [str(row[0]) for row in rows]


def retracted_publication_ids(database: Database) -> frozenset[str]:
    """Every publication id with a retraction row, in any state (the published set subtracts it).

    A retraction table that cannot be read is ``StoreUnavailable("retraction")``, never an empty
    set: an empty set would silently republish a retracted DOI.
    """
    return frozenset(_read_publication_ids(database))


def retraction_gate(database: Database, doi: object) -> None:
    """Refuse a retracted DOI (exit 2, reason ``retracted``); return ``None`` when it is clear.

    The probe is canonicalised with :func:`normalise_doi` before the lookup, so every case
    variant reaches the one row. A value that is not DOI-shaped is a caller error: it cannot be a
    retracted publication and no value is echoed.
    """
    canonical = normalise_doi(doi)
    if canonical is None:
        raise ValueError("the retraction gate takes a DOI-shaped value")
    try:
        rows = database.query("SELECT 1 FROM retraction WHERE doi = ?", (canonical,))
    except sqlite3.Error:
        raise StoreUnavailable("retraction") from None
    if rows:
        raise PublicationRetracted()

"""The publication row (``martes.publish/2``; the design record; v3).

One row per publication — the cross-store commit point the ``martes.publish/2`` contract fixes
(the design record). It was a **new component** at version 1; a later revision moved it to version
2 with a nullable ``doi`` and the four document-origin columns of the ``publish/1`` contract; V2
moves it to version 3 with the four persisted vocabulary stats (A3), so a recorded v1 or v2 data
directory is rebuilt by ``state.migrations`` before ``apply_schema`` can raise ``SchemaMismatch``.
``contract_version`` is not a column here (the row does not carry one).

The row states the write path ``staged -> graph_written -> claims_written -> vectors_written ->
committed``; a failure records ``failed`` with its stage and reason code and is swept to
``abandoned``. The columns are the documented eighteen, plus the four origin columns that revision adds — no
existing column is renamed or reordered.

**The contract owns the state machine; the table owns the column shapes.** A row is written from
a validated :class:`martes.contracts.publish.Publication` and re-validated into one on read, so
the per-state invariants live in exactly one place. The table pins what a column *is* — the closed
state and stage vocabularies, the id and hash shapes, a non-negative count — plus the cross-field
rules the row cannot express: the failure pair, and the document-origin shape.

The origin marker column stores the **store-level** discriminator ``'document'``; the contract's
``DocumentOrigin.kind`` is the constant ``'synthetic'`` and is reconstructed on read. The
origin-consistency CHECK is ``IS``-safe on both sides: ``(publication_origin IS 'document') IS
(document_id IS NOT NULL)``. The ``=`` form would yield NULL for the bad row (a ``document_id``
set with the marker NULL) — and a CHECK passes on NULL — while the inner ``IS`` also keeps the
both-absent DOI row false rather than NULL.

The row advances, so it is **mutable**; its identity columns (``publication_id``, ``doi``,
``publication_origin``, ``document_id``, ``inbox_job_id``) are fixed by a trigger and a row cannot
be deleted (the knowledge-store permanence rule targets ``publications``). ``write_publication`` is
an upsert on the primary key, so advancing a row and repeating the same write both leave one row.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from pydantic import ValidationError

from martes.contracts.inbox_job import SYNTHETIC_DOCUMENT_STATEMENT, DocumentOrigin
from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER
from martes.state.database import Database

__all__ = [
    "DOCUMENT_ORIGIN_COLUMNS",
    "PUBLICATION_COLUMNS",
    "PUBLICATIONS_COMPONENT",
    "PUBLICATIONS_SCHEMA_VERSION",
    "VOCABULARY_STATS_COLUMNS",
    "VocabularyStats",
    "ensure_publication_schema",
    "publication_control_ddl",
    "publication_table_ddl",
    "read_publication",
    "read_publications",
    "read_vocabulary_stats",
    "write_publication",
    "write_vocabulary_stats",
]

PUBLICATIONS_COMPONENT: Final = "publications"
# Version 3 (V2): the four persisted vocabulary stats of A3, after v2's nullable doi and four
# document-origin columns. A recorded version that is not a recognised predecessor (1 or 2) or
# this version is refused; ``state.migrations`` owns the rebuild.
PUBLICATIONS_SCHEMA_VERSION: Final = 3

_SHA256_LENGTH: Final = 64
_IRI_PREFIX: Final = "https://martes.invalid/"
_STAGE_NAMES_SQL: Final = ", ".join(f"'{name}'" for name in STAGE_ORDER)
_DOCUMENT_ID_LENGTH: Final = 36
# The store-level origin discriminator (the surface spelling the graph, payload and record use).
_DOCUMENT_ORIGIN: Final = "document"

# Every column the publication row has, in table order: the documented eighteen with the four origin
# columns inserted after ``doi``. A schema test pins this set; no existing column is renamed or
# reordered.
PUBLICATION_COLUMNS: Final = (
    "publication_id",
    "doi",
    "publication_origin",
    "document_id",
    "document_statement",
    "document_authored_by",
    "inbox_job_id",
    "pdf_sha256",
    "parse_sha256",
    "markdown_sha256",
    "jsonld_sha256",
    "ontology_version",
    "graph_iri",
    "value_count",
    "crop_count",
    "claim_count",
    "point_count",
    "state",
    "failed_stage",
    "reason_code",
    "staged_at",
    "committed_at",
    "vocabulary_term_count",
    "vocabulary_unmapped_count",
    "vocabulary_conflicted_count",
    "vocabulary_append_refused_count",
)

# The four columns a document origin owns; ``state.migrations`` fills them NULL when it copies a v1
# row into the current table.
DOCUMENT_ORIGIN_COLUMNS: Final = (
    "publication_origin",
    "document_id",
    "document_statement",
    "document_authored_by",
)

# The four persisted vocabulary stats (A3). They are written when the ontology/mapping work
# finishes (V7), not by ``write_publication``: a re-write of the row leaves them untouched, and
# ``state.migrations`` copies a predecessor row with them NULL (the read helper maps NULL to 0).
# ``doctor`` reads them (V11).
VOCABULARY_STATS_COLUMNS: Final = (
    "vocabulary_term_count",
    "vocabulary_unmapped_count",
    "vocabulary_conflicted_count",
    "vocabulary_append_refused_count",
)


def publication_table_ddl(name: str) -> str:
    """The publication ``CREATE TABLE`` for ``name`` (a temp name during the migration rebuild)."""
    return f"""
    CREATE TABLE {name} (
        publication_id TEXT PRIMARY KEY
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        doi TEXT CHECK (doi IS NULL OR (length(doi) BETWEEN 8 AND 512
                   AND doi NOT GLOB '*[^!-~]*')),
        publication_origin TEXT
            CHECK (publication_origin IS NULL OR publication_origin = '{_DOCUMENT_ORIGIN}'),
        document_id TEXT
            CHECK (document_id IS NULL OR (length(document_id) = {_DOCUMENT_ID_LENGTH}
                   AND substr(document_id, 1, 4) = 'doc_'
                   AND substr(document_id, 5) NOT GLOB '*[^0-9a-f]*')),
        document_statement TEXT
            CHECK (document_statement IS NULL
                   OR document_statement = '{SYNTHETIC_DOCUMENT_STATEMENT}'),
        document_authored_by TEXT
            CHECK (document_authored_by IS NULL
                   OR length(document_authored_by) BETWEEN 1 AND 128),
        inbox_job_id TEXT NOT NULL
            CHECK (length(inbox_job_id) BETWEEN 1 AND 128
                   AND inbox_job_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*'),
        pdf_sha256 TEXT
            CHECK (pdf_sha256 IS NULL OR (length(pdf_sha256) = {_SHA256_LENGTH}
                   AND pdf_sha256 NOT GLOB '*[^0-9a-f]*')),
        parse_sha256 TEXT
            CHECK (parse_sha256 IS NULL OR (length(parse_sha256) = {_SHA256_LENGTH}
                   AND parse_sha256 NOT GLOB '*[^0-9a-f]*')),
        markdown_sha256 TEXT
            CHECK (markdown_sha256 IS NULL OR (length(markdown_sha256) = {_SHA256_LENGTH}
                   AND markdown_sha256 NOT GLOB '*[^0-9a-f]*')),
        jsonld_sha256 TEXT
            CHECK (jsonld_sha256 IS NULL OR (length(jsonld_sha256) = {_SHA256_LENGTH}
                   AND jsonld_sha256 NOT GLOB '*[^0-9a-f]*')),
        ontology_version TEXT
            CHECK (ontology_version IS NULL OR (length(ontology_version) BETWEEN 1 AND 64
                   AND ontology_version NOT GLOB '*[^A-Za-z0-9._+\\-]*')),
        graph_iri TEXT
            CHECK (graph_iri IS NULL OR (length(graph_iri) BETWEEN 29 AND 544
                   AND substr(graph_iri, 1, 23) = '{_IRI_PREFIX}')),
        value_count INTEGER NOT NULL CHECK (value_count >= 0),
        crop_count INTEGER NOT NULL CHECK (crop_count >= 0),
        claim_count INTEGER NOT NULL CHECK (claim_count >= 0),
        point_count INTEGER NOT NULL CHECK (point_count >= 0),
        state TEXT NOT NULL CHECK (state IN (
            'staged', 'graph_written', 'claims_written', 'vectors_written',
            'committed', 'failed', 'abandoned')),
        failed_stage TEXT CHECK (failed_stage IS NULL OR failed_stage IN ({_STAGE_NAMES_SQL})),
        reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
            AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')),
        staged_at TEXT NOT NULL CHECK (length(staged_at) = 20),
        committed_at TEXT CHECK (committed_at IS NULL OR length(committed_at) = 20),
        -- The four vocabulary stats are nullable so a predecessor row can be copied with NULL and
        -- read as 0 (the migration helper emits NULL only); V7 writes the real numbers later.
        vocabulary_term_count INTEGER
            CHECK (vocabulary_term_count IS NULL OR vocabulary_term_count >= 0),
        vocabulary_unmapped_count INTEGER
            CHECK (vocabulary_unmapped_count IS NULL OR vocabulary_unmapped_count >= 0),
        vocabulary_conflicted_count INTEGER
            CHECK (vocabulary_conflicted_count IS NULL OR vocabulary_conflicted_count >= 0),
        vocabulary_append_refused_count INTEGER
            CHECK (vocabulary_append_refused_count IS NULL
                   OR vocabulary_append_refused_count >= 0),
        CHECK ((failed_stage IS NULL) = (reason_code IS NULL)),
        -- Exactly one origin: a DOI xor a document id.
        CHECK ((doi IS NOT NULL) <> (document_id IS NOT NULL)),
        -- NULL-safe origin consistency: the marker is set iff the document id is (see the module
        -- docstring for why ``publication_origin = 'document'`` would fail a DOI row).
        CHECK ((publication_origin IS '{_DOCUMENT_ORIGIN}') IS (document_id IS NOT NULL)),
        -- ``statement`` and ``authored_by`` follow the document id's presence; the origin marker's
        -- agreement with the id is the NULL-safe check above.
        CHECK ((document_statement IS NULL) = (document_id IS NULL)
               AND (document_authored_by IS NULL) = (document_id IS NULL))
    ) STRICT
    """


def publication_control_ddl(name: str) -> tuple[str, ...]:
    """The publication index and the identity/permanence triggers, for ``name``."""
    return (
        f"CREATE INDEX publications_state ON {name} (state, staged_at)",
        f"""
    CREATE TRIGGER publications_identity_is_fixed
    BEFORE UPDATE OF publication_id, doi, publication_origin, document_id, inbox_job_id ON {name}
    BEGIN
        SELECT RAISE(ABORT, 'a publication row identity column cannot change');
    END
    """,
        f"""
    CREATE TRIGGER publications_are_kept
    BEFORE DELETE ON {name}
    BEGIN
        SELECT RAISE(ABORT, 'a publication row cannot be deleted');
    END
    """,
    )


_DDL: Final = (publication_table_ddl("publications"), *publication_control_ddl("publications"))

# Insert every column; on a re-write of the same publication, advance only the mutable columns.
# The identity columns are deliberately absent from the SET list, so the identity trigger does
# not fire and a re-write cannot move them.
_INSERT: Final = (
    "INSERT INTO publications (publication_id, doi, publication_origin, document_id,"
    " document_statement, document_authored_by, inbox_job_id, pdf_sha256, parse_sha256,"
    " markdown_sha256, jsonld_sha256, ontology_version, graph_iri, value_count, crop_count,"
    " claim_count, point_count, state, failed_stage, reason_code, staged_at, committed_at)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (publication_id) DO UPDATE SET"
    " pdf_sha256 = excluded.pdf_sha256, parse_sha256 = excluded.parse_sha256,"
    " markdown_sha256 = excluded.markdown_sha256, jsonld_sha256 = excluded.jsonld_sha256,"
    " ontology_version = excluded.ontology_version, graph_iri = excluded.graph_iri,"
    " value_count = excluded.value_count, crop_count = excluded.crop_count,"
    " claim_count = excluded.claim_count, point_count = excluded.point_count,"
    " state = excluded.state, failed_stage = excluded.failed_stage,"
    " reason_code = excluded.reason_code, staged_at = excluded.staged_at,"
    " committed_at = excluded.committed_at"
)
_SELECT: Final = (
    "SELECT publication_id, doi, publication_origin, document_id, document_statement,"
    " document_authored_by, inbox_job_id, pdf_sha256, parse_sha256, markdown_sha256,"
    " jsonld_sha256, ontology_version, graph_iri, value_count, crop_count, claim_count,"
    " point_count, state, failed_stage, reason_code, staged_at, committed_at FROM publications"
)


def ensure_publication_schema(database: Database) -> None:
    """Migrate a recorded v1 first, then create the publication table if none exists.

    The migration runs **before** ``apply_schema`` so the backup is taken before any
    ``SchemaMismatch`` could fire.
    """
    # Local import: ``state.migrations`` imports the DDL builders from this module.
    from martes.state.migrations import migrate_state

    migrate_state(database)
    database.apply_schema(PUBLICATIONS_COMPONENT, PUBLICATIONS_SCHEMA_VERSION, _DDL)


def write_publication(database: Database, row: Publication) -> Publication:
    """Insert or advance one validated ``martes.publish/2`` row; return the row.

    The caller holds the validated contract, so the row's state-machine invariants are already
    enforced; this keeps the table's own shape load-bearing by accepting a ``Publication`` and
    nothing else. A document row writes NULL to ``doi`` and the four origin columns from its
    ``document_origin``. A re-write of an existing publication updates only its mutable columns,
    so the call is idempotent and a publication's identity never moves.
    """
    if not isinstance(row, Publication):
        raise TypeError("the publications table keeps a Publication contract only")
    origin = row.document_origin
    values = (
        row.publication_id,
        row.doi,
        None if origin is None else _DOCUMENT_ORIGIN,
        None if origin is None else origin.document_id,
        None if origin is None else origin.statement,
        None if origin is None else origin.authored_by,
        row.inbox_job_id,
        row.pdf_sha256,
        row.parse_sha256,
        row.markdown_sha256,
        row.jsonld_sha256,
        row.ontology_version,
        row.graph_iri,
        row.value_count,
        row.crop_count,
        row.claim_count,
        row.point_count,
        row.state,
        row.failed_stage,
        row.reason_code,
        row.staged_at,
        row.committed_at,
    )
    with database.transaction() as conn:
        conn.execute(_INSERT, values)
    return row


def _row_for(values: tuple[Any, ...]) -> Publication:
    """Re-validate a stored row back into its contract (the row is the contract's fields)."""
    (
        publication_id,
        doi,
        publication_origin,
        document_id,
        document_statement,
        document_authored_by,
        inbox_job_id,
        pdf_sha256,
        parse_sha256,
        markdown_sha256,
        jsonld_sha256,
        ontology_version,
        graph_iri,
        value_count,
        crop_count,
        claim_count,
        point_count,
        state,
        failed_stage,
        reason_code,
        staged_at,
        committed_at,
    ) = values
    try:
        origin = None
        if publication_origin is not None:
            # The column is the store spelling; the contract's kind is the constant 'synthetic'.
            origin = DocumentOrigin(
                kind="synthetic",
                document_id=document_id,
                statement=document_statement,  # the table CHECK pins the literal
                authored_by=document_authored_by,
            )
        return Publication(
            publication_id=publication_id,
            doi=doi,
            document_origin=origin,
            inbox_job_id=inbox_job_id,
            pdf_sha256=pdf_sha256,
            parse_sha256=parse_sha256,
            markdown_sha256=markdown_sha256,
            jsonld_sha256=jsonld_sha256,
            ontology_version=ontology_version,
            graph_iri=graph_iri,
            value_count=value_count,
            crop_count=crop_count,
            claim_count=claim_count,
            point_count=point_count,
            state=state,  # the table CHECK pins the closed set
            failed_stage=failed_stage,  # the table CHECK pins the closed set
            reason_code=reason_code,
            staged_at=staged_at,
            committed_at=committed_at,
        )
    except ValidationError:
        raise ValueError("the stored row no longer satisfies martes.publish/2") from None


def read_publication(database: Database, publication_id: str) -> Publication | None:
    """One publication row, validated on the way out, or ``None``."""
    rows = database.query(_SELECT + " WHERE publication_id = ?", (publication_id,))
    if not rows:
        return None
    return _row_for(rows[0])


def read_publications(database: Database) -> list[Publication]:
    """Every publication row, in staged order (the startup sweep reads the uncommitted ones)."""
    rows = database.query(_SELECT + " ORDER BY staged_at, publication_id")
    return [_row_for(values) for values in rows]


@dataclass(frozen=True)
class VocabularyStats:
    """The four persisted vocabulary numbers of one publication (A3)."""

    term_count: int
    unmapped_count: int
    conflicted_count: int
    append_refused_count: int


_VOCABULARY_STATS_SELECT: Final = (
    "SELECT COALESCE(vocabulary_term_count, 0), COALESCE(vocabulary_unmapped_count, 0),"
    " COALESCE(vocabulary_conflicted_count, 0), COALESCE(vocabulary_append_refused_count, 0)"
    " FROM publications"
)
_VOCABULARY_STATS_UPDATE: Final = (
    "UPDATE publications SET vocabulary_term_count = ?, vocabulary_unmapped_count = ?,"
    " vocabulary_conflicted_count = ?, vocabulary_append_refused_count = ?"
    " WHERE publication_id = ?"
)


def write_vocabulary_stats(
    database: Database, publication_id: str, stats: VocabularyStats
) -> VocabularyStats:
    """Persist the four vocabulary numbers on an existing publication row; return them.

    This is V7's write path (A3): ``write_publication`` never touches these columns, so advancing
    the row's state or re-writing it leaves the numbers intact. An unknown publication is refused
    rather than silently ignored — the stats belong to a row that must exist.
    """
    if not isinstance(stats, VocabularyStats):
        raise TypeError("the vocabulary stats are a VocabularyStats value")
    with database.transaction() as conn:
        cursor = conn.execute(
            _VOCABULARY_STATS_UPDATE,
            (
                stats.term_count,
                stats.unmapped_count,
                stats.conflicted_count,
                stats.append_refused_count,
                publication_id,
            ),
        )
        if cursor.rowcount != 1:
            raise ValueError("no publication row carries that id")
    return stats


def read_vocabulary_stats(database: Database, publication_id: str) -> VocabularyStats | None:
    """The four vocabulary numbers for one publication, or ``None`` when the row is absent."""
    rows = database.query(_VOCABULARY_STATS_SELECT + " WHERE publication_id = ?", (publication_id,))
    if not rows:
        return None
    term_count, unmapped_count, conflicted_count, append_refused_count = rows[0]
    return VocabularyStats(
        term_count=int(term_count),
        unmapped_count=int(unmapped_count),
        conflicted_count=int(conflicted_count),
        append_refused_count=int(append_refused_count),
    )

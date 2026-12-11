"""The inbox-job row (manifest C1, ``martes.inbox/2``; D-13 §10; plan S-96; amendment 12 §3;
S63: version 3, the document-origin columns).

One row per **admitted** document — the C-09↔C-10 contract — at version 3. The state version moved
with the shape (a nullable ``doi`` plus the four document-origin columns of
``contracts.inbox_job.DocumentOrigin``), so an existing v2 data directory is rebuilt by
``state.migrations`` before ``apply_schema`` can raise ``SchemaMismatch``. ``contract_version``
stays ``martes.inbox/2``: the *contract* did not move when the table did.

The row names exactly one origin, durably at the store:

* a DOI row (``doi`` non-null) carries every DOI-only field — ``doi_verified_by``, ``resolver``,
  ``oa_status`` and the flattened ``oa_location_*`` triple;
* a document row (``document_origin = 'document'``) carries ``document_id``,
  ``document_statement`` and ``document_authored_by``, nulls every DOI-only field, and is
  ``digest_source='operator_local'``.

The origin marker column stores the **store-level** discriminator ``'document'`` (the spelling the
graph, the Qdrant payload and the CLI record use); the contract's ``kind`` is the constant
``'synthetic'`` and is reconstructed on read. ``statement``/``authored_by`` are stored and
round-tripped, so a weaker wording is a different value, never a silent downgrade.

The origin-consistency CHECK is ``IS``-safe on both sides: ``(document_origin IS 'document') IS
(document_id IS NOT NULL)``. SQLite's three-valued logic makes a CHECK fail only on a **false**
result, so the ``=``-encoded form would be ``NULL`` — and therefore *pass* — for exactly the bad row
its name denies (``document_id`` set, ``document_origin`` NULL). The inner ``IS`` also turns the
DOI row's ``document_origin = 'document'`` from ``NULL`` into ``false``, so the both-absent row
passes instead of tripping the check.

Rows are append-only: a trigger refuses ``UPDATE`` and ``DELETE``. The row's ``fetch_run_id``
references the run row, so a run exists before any inbox job is written for it.
"""

from __future__ import annotations

from typing import Any, Final

from pydantic import ValidationError

from martes.contracts.inbox_job import (
    CONTRACT_ID,
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    InboxJob,
    InboxOaLocation,
)
from martes.state.database import Database
from martes.state.runs import ensure_runs

__all__ = [
    "INBOX_COLUMNS",
    "INBOX_COMPONENT",
    "INBOX_SCHEMA_VERSION",
    "ensure_inbox_schema",
    "inbox_control_ddl",
    "insert_inbox_job",
    "inbox_table_ddl",
    "read_inbox_job",
    "read_inbox_jobs_for_run",
]

INBOX_COMPONENT: Final = "inbox_jobs"
# Version 3 (S63): a nullable doi plus the four document-origin columns. A recorded version that is
# not the immediate predecessor (2) or this version is refused; ``state.migrations`` owns the
# rebuild of a recorded 2, and a recorded v1 is refused as unrecognised.
INBOX_SCHEMA_VERSION: Final = 3

_SHA256_LENGTH: Final = 64
_RECORD_ID_MAX: Final = 128
_DOCUMENT_ID_LENGTH: Final = 36
# The store-level origin discriminator. The contract's ``DocumentOrigin.kind`` is ``'synthetic'``;
# this column carries the surface spelling the graph, payload and CLI record use.
_DOCUMENT_ORIGIN: Final = "document"

# Every column the inbox-job row has, in table order. A schema test pins this set (the C1
# whitelist, with the location flattened to its three contract fields and the document origin
# flattened to its four).
INBOX_COLUMNS: Final = (
    "job_id",
    "doi",
    "doi_verified_by",
    "resolver",
    "oa_status",
    "license",
    "oa_location_host",
    "oa_location_scheme",
    "oa_location_url",
    "document_origin",
    "document_id",
    "document_statement",
    "document_authored_by",
    "location_query_stripped",
    "sha256",
    "byte_length",
    "digest_source",
    "operator_rights_attested",
    "operator_rights_attested_by",
    "operator_rights_attested_at",
    "operator_rights_statement",
    "fetch_run_id",
    "evidence_id",
    "created_at",
    "contract_version",
)

# The four columns a document origin owns; ``state.migrations`` fills them NULL when it copies a
# v2 row into the v3 table.
DOCUMENT_ORIGIN_COLUMNS: Final = (
    "document_origin",
    "document_id",
    "document_statement",
    "document_authored_by",
)


def inbox_table_ddl(name: str) -> str:
    """The inbox-job ``CREATE TABLE`` for ``name`` (a temp name during the migration rebuild)."""
    return f"""
    CREATE TABLE {name} (
        job_id TEXT PRIMARY KEY
            CHECK (length(job_id) BETWEEN 1 AND {_RECORD_ID_MAX}
                   AND job_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*'),
        doi TEXT CHECK (doi IS NULL OR (length(doi) BETWEEN 8 AND 512
                   AND doi NOT GLOB '*[^!-~]*')),
        doi_verified_by TEXT
            CHECK (doi_verified_by IS NULL OR doi_verified_by IN ('crossref', 'openalex')),
        resolver TEXT
            CHECK (resolver IS NULL OR resolver IN ('unpaywall', 'openalex', 'arxiv')),
        oa_status TEXT CHECK (oa_status IS NULL OR length(oa_status) BETWEEN 1 AND 32),
        license TEXT CHECK (license IS NULL OR length(license) BETWEEN 1 AND 128),
        oa_location_host TEXT
            CHECK (oa_location_host IS NULL OR (length(oa_location_host) BETWEEN 1 AND 253
                   AND oa_location_host NOT GLOB '*[^!-~]*')),
        oa_location_scheme TEXT
            CHECK (oa_location_scheme IS NULL OR oa_location_scheme IN ('http', 'https')),
        oa_location_url TEXT
            CHECK (oa_location_url IS NULL OR (length(oa_location_url) BETWEEN 11 AND 2048
                   AND oa_location_url NOT GLOB '*[?]*'
                   AND oa_location_url NOT GLOB '*#*')),
        document_origin TEXT
            CHECK (document_origin IS NULL OR document_origin = '{_DOCUMENT_ORIGIN}'),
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
        location_query_stripped INTEGER NOT NULL CHECK (location_query_stripped IN (0, 1)),
        sha256 TEXT NOT NULL
            CHECK (length(sha256) = {_SHA256_LENGTH} AND sha256 NOT GLOB '*[^0-9a-f]*'),
        byte_length INTEGER NOT NULL CHECK (byte_length >= 0),
        digest_source TEXT NOT NULL CHECK (digest_source IN ('oa_location', 'operator_local')),
        operator_rights_attested INTEGER
            CHECK (operator_rights_attested IS NULL OR operator_rights_attested IN (0, 1)),
        operator_rights_attested_by TEXT
            CHECK (operator_rights_attested_by IS NULL
                   OR length(operator_rights_attested_by) BETWEEN 1 AND 128),
        operator_rights_attested_at TEXT
            CHECK (operator_rights_attested_at IS NULL OR length(operator_rights_attested_at) = 20),
        operator_rights_statement TEXT
            CHECK (operator_rights_statement IS NULL
                   OR operator_rights_statement = 'licensed-copy-v1'),
        fetch_run_id TEXT NOT NULL REFERENCES runs (run_id),
        evidence_id TEXT NOT NULL CHECK (length(evidence_id) BETWEEN 1 AND {_RECORD_ID_MAX}),
        created_at TEXT NOT NULL CHECK (length(created_at) = 20),
        contract_version TEXT NOT NULL CHECK (contract_version = '{CONTRACT_ID}'),
        -- Exactly one origin: a DOI xor a document id (both booleans are never NULL).
        CHECK ((doi IS NOT NULL) <> (document_id IS NOT NULL)),
        -- NULL-safe origin consistency: the marker is set iff the document id is. Both sides are
        -- ``IS`` comparisons: ``document_origin = 'document'`` is NULL for a DOI row (marker NULL)
        -- and ``NULL IS <false>`` would fail it, while ``document_origin IS 'document'`` is false
        -- for a DOI row and true for a document row, which is exactly the document id's presence.
        CHECK ((document_origin IS '{_DOCUMENT_ORIGIN}') IS (document_id IS NOT NULL)),
        -- ``statement`` and ``authored_by`` follow the document id's presence. This clause does not
        -- tie the origin marker to the id — that is the NULL-safe check above — so a ``=``-encoded
        -- origin check cannot pass this clause instead and go unnoticed.
        CHECK ((document_statement IS NULL) = (document_id IS NULL)
               AND (document_authored_by IS NULL) = (document_id IS NULL)),
        -- A document row nulls every DOI-only field (the fabricated-verifier shape).
        CHECK (document_origin IS NULL OR (
            doi IS NULL AND doi_verified_by IS NULL AND resolver IS NULL
            AND oa_status IS NULL AND oa_location_host IS NULL
            AND oa_location_scheme IS NULL AND oa_location_url IS NULL)),
        -- A DOI row carries every DOI-only field (the old NOT NULL, now conditional on the origin).
        CHECK (doi IS NULL OR (
            doi_verified_by IS NOT NULL AND resolver IS NOT NULL AND oa_status IS NOT NULL
            AND oa_location_host IS NOT NULL AND oa_location_scheme IS NOT NULL
            AND oa_location_url IS NOT NULL)),
        -- A document row's bytes are operator supplied (the contract's rule, durable at the store).
        CHECK (document_origin IS NULL OR digest_source = 'operator_local'),
        -- The four attestation columns are all present or all absent; only an operator_local row
        -- may carry them. The all-NULL operator_local row stays representable so the gate, not
        -- the table, refuses an unattested one.
        CHECK (
            (operator_rights_attested IS NULL
             AND operator_rights_attested_by IS NULL
             AND operator_rights_attested_at IS NULL
             AND operator_rights_statement IS NULL)
            OR (digest_source = 'operator_local'
                AND operator_rights_attested IS NOT NULL
                AND operator_rights_attested_by IS NOT NULL
                AND operator_rights_attested_at IS NOT NULL
                AND operator_rights_statement IS NOT NULL)
        )
    ) STRICT
    """


def inbox_control_ddl(name: str) -> tuple[str, ...]:
    """The inbox-job index and the two append-only triggers, for ``name``."""
    return (
        f"CREATE INDEX inbox_job_run ON {name} (fetch_run_id, job_id)",
        f"""
    CREATE TRIGGER inbox_job_is_kept
    BEFORE UPDATE ON {name}
    BEGIN
        SELECT RAISE(ABORT, 'inbox job rows are append-only');
    END
    """,
        f"""
    CREATE TRIGGER inbox_job_cannot_be_deleted
    BEFORE DELETE ON {name}
    BEGIN
        SELECT RAISE(ABORT, 'inbox job rows are append-only');
    END
    """,
    )


_DDL: Final = (inbox_table_ddl("inbox_job"), *inbox_control_ddl("inbox_job"))


def ensure_inbox_schema(database: Database) -> None:
    """Migrate a recorded v2 first, then create the inbox-job table if this database has none.

    The migration runs **before** ``apply_schema`` so the backup is taken before any
    ``SchemaMismatch`` could fire. The run-row table is created first: inbox rows reference the
    run under which the row was written.
    """
    ensure_runs(database)
    # Local import: ``state.migrations`` imports the DDL builders from this module.
    from martes.state.migrations import migrate_state

    migrate_state(database)
    database.apply_schema(INBOX_COMPONENT, INBOX_SCHEMA_VERSION, _DDL)


_INSERT: Final = (
    "INSERT INTO inbox_job (job_id, doi, doi_verified_by, resolver, oa_status, license,"
    " oa_location_host, oa_location_scheme, oa_location_url, document_origin, document_id,"
    " document_statement, document_authored_by, location_query_stripped, sha256, byte_length,"
    " digest_source, operator_rights_attested, operator_rights_attested_by,"
    " operator_rights_attested_at, operator_rights_statement, fetch_run_id, evidence_id,"
    " created_at, contract_version)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_SELECT: Final = (
    "SELECT job_id, doi, doi_verified_by, resolver, oa_status, license, oa_location_host,"
    " oa_location_scheme, oa_location_url, document_origin, document_id, document_statement,"
    " document_authored_by, location_query_stripped, sha256, byte_length, digest_source,"
    " operator_rights_attested, operator_rights_attested_by, operator_rights_attested_at,"
    " operator_rights_statement, fetch_run_id, evidence_id, created_at, contract_version"
    " FROM inbox_job"
)


def insert_inbox_job(database: Database, job: InboxJob) -> None:
    """Append one inbox-job row for a validated ``martes.inbox/2`` contract.

    The caller holds the validated contract; this function keeps the table's own shape
    load-bearing (it accepts an ``InboxJob`` and nothing else). A document row writes NULL to
    every DOI-only and location column and the four origin columns from its ``document_origin``.
    An unknown ``fetch_run_id`` is refused by the foreign key. A ``None`` boolean is stored as SQL
    NULL, never as 0.
    """
    if not isinstance(job, InboxJob):
        raise TypeError("the inbox table keeps an InboxJob contract only")
    location = job.oa_location
    origin = job.document_origin
    attested = job.operator_rights_attested
    with database.transaction() as conn:
        conn.execute(
            _INSERT,
            (
                job.job_id,
                job.doi,
                job.doi_verified_by,
                job.resolver,
                job.oa_status,
                job.license,
                None if location is None else location.host,
                None if location is None else location.scheme,
                None if location is None else location.url_without_query_or_fragment,
                None if origin is None else _DOCUMENT_ORIGIN,
                None if origin is None else origin.document_id,
                None if origin is None else origin.statement,
                None if origin is None else origin.authored_by,
                1 if job.location_query_stripped else 0,
                job.sha256,
                job.byte_length,
                job.digest_source,
                None if attested is None else (1 if attested else 0),
                job.operator_rights_attested_by,
                job.operator_rights_attested_at,
                job.operator_rights_statement,
                job.fetch_run_id,
                job.evidence_id,
                job.created_at,
                job.contract_version,
            ),
        )


def _job_for(values: tuple[Any, ...]) -> InboxJob:
    """Re-validate a stored row back into its contract (the row is the contract's fields)."""
    (
        job_id,
        doi,
        verified_by,
        resolver,
        oa_status,
        license,
        host,
        scheme,
        url,
        document_origin,
        document_id,
        document_statement,
        document_authored_by,
        query_stripped,
        sha256,
        byte_length,
        digest_source,
        attested,
        attested_by,
        attested_at,
        statement,
        fetch_run_id,
        evidence_id,
        created_at,
        contract_version,
    ) = values
    try:
        location = None
        if host is not None:
            location = InboxOaLocation(
                host=host,
                scheme=scheme,  # the table CHECK pins the literal
                url_without_query_or_fragment=url,
            )
        origin = None
        if document_origin is not None:
            # The column is the store spelling; the contract's kind is the constant 'synthetic'.
            origin = DocumentOrigin(
                kind="synthetic",
                document_id=document_id,
                statement=document_statement,  # the table CHECK pins the literal
                authored_by=document_authored_by,
            )
        return InboxJob(
            job_id=job_id,
            doi=doi,
            doi_verified_by=verified_by,  # the table CHECK pins the literal
            resolver=resolver,  # the table CHECK pins the literal
            oa_status=oa_status,
            license=license,
            oa_location=location,
            document_origin=origin,
            location_query_stripped=bool(query_stripped),
            sha256=sha256,
            byte_length=byte_length,
            digest_source=digest_source,  # the table CHECK pins the literal
            operator_rights_attested=None if attested is None else bool(attested),
            operator_rights_attested_by=attested_by,
            operator_rights_attested_at=attested_at,
            operator_rights_statement=statement,  # the table CHECK pins the literal
            fetch_run_id=fetch_run_id,
            evidence_id=evidence_id,
            created_at=created_at,
            contract_version=contract_version,  # the table CHECK pins it verbatim
        )
    except ValidationError:
        raise ValueError("the stored row no longer satisfies martes.inbox/2") from None


def read_inbox_job(database: Database, job_id: str) -> InboxJob | None:
    """One inbox-job row, validated on the way out, or ``None``."""
    rows = database.query(_SELECT + " WHERE job_id = ?", (job_id,))
    if not rows:
        return None
    return _job_for(rows[0])


def read_inbox_jobs_for_run(database: Database, run_id: str) -> list[InboxJob]:
    """Every inbox-job row the run wrote, ordered by job id."""
    rows = database.query(_SELECT + " WHERE fetch_run_id = ? ORDER BY job_id", (run_id,))
    return [_job_for(row) for row in rows]

"""S63: the document-origin columns and the state migration (``inbox_jobs`` 2 -> 3,
``publications`` 1 -> 2).

The predecessor schemas are reconstructed here as they shipped before S63 (the code no longer
carries them), so the migration runs against the recorded-v2 / recorded-v1 half state a real data
directory holds. Each criterion is shown both ways: the bad row or the broken check is constructed
and refused, and (where a CHECK could pass by accident) the ``=``-encoded form is shown accepting
the row the ``IS``-encoded form refuses.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest

from martes.cli.exit_codes import ExitCode, exit_code_for, monitoring_class
from martes.contracts import InboxJob, Publication
from martes.contracts.inbox_job import SYNTHETIC_DOCUMENT_STATEMENT, DocumentOrigin
from martes.contracts.stage import STAGE_ORDER, STAGE_ORDER_V1
from martes.contracts.stage import Stage as StageRow
from martes.state import (
    Database,
    RunStart,
    SchemaMismatch,
    ensure_inbox_schema,
    ensure_publication_schema,
    ensure_runs,
    insert_inbox_job,
    prepare_data_directory,
    read_inbox_job,
    stage_schema,
    stage_spend_schema,
    start_run,
)
from martes.state.errors import StateMigrationRefused
from martes.state.inbox_schema import INBOX_COMPONENT, INBOX_SCHEMA_VERSION
from martes.state.migrations import migrate_state
from martes.state.publication_schema import (
    PUBLICATIONS_COMPONENT,
    PUBLICATIONS_SCHEMA_VERSION,
    VocabularyStats,
    read_publication,
    read_vocabulary_stats,
    write_publication,
)
from martes.state.stage_schema import (
    STAGES_COMPONENT,
    STAGES_SCHEMA_VERSION,
    read_stage,
    read_stages_for_publication,
    write_stage,
)
from martes.state.stage_spend_schema import (
    STAGE_SPEND_COMPONENT,
    STAGE_SPEND_SCHEMA_VERSION,
    StageSpendRow,
    read_stage_spend,
    write_stage_spend,
)

TS = "2026-12-08T00:00:00Z"  # a 20-char contract timestamp
RUN_TS = "2026-12-08T00:00:00.000Z"  # the run row's millisecond timestamp
SHA = "a" * 64
DOCUMENT_ID = "doc_" + "b" * 32
PUBLICATION_ID = "pub_" + "a" * 32
_STAGE_NAMES_SQL: Final = ", ".join(f"'{name}'" for name in STAGE_ORDER)
# The historical eleven-stage set a pre-ontology row was checked against; the predecessor DDLs use
# this, not the current (twelve-stage) order.
_V1_STAGE_NAMES_SQL: Final = ", ".join(f"'{name}'" for name in STAGE_ORDER_V1)

# The v2 inbox-job DDL, verbatim from the pre-S63 tree (HEAD): doi and the four DOI-only fields
# NOT NULL, no origin columns, the four-table-check set.
_V2_INBOX_DDL: Final = (
    """
    CREATE TABLE inbox_job (
        job_id TEXT PRIMARY KEY
            CHECK (length(job_id) BETWEEN 1 AND 128
                   AND job_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*'),
        doi TEXT NOT NULL CHECK (length(doi) BETWEEN 8 AND 512 AND doi NOT GLOB '*[^!-~]*'),
        doi_verified_by TEXT NOT NULL CHECK (doi_verified_by IN ('crossref', 'openalex')),
        resolver TEXT NOT NULL CHECK (resolver IN ('unpaywall', 'openalex', 'arxiv')),
        oa_status TEXT NOT NULL CHECK (length(oa_status) BETWEEN 1 AND 32),
        license TEXT CHECK (license IS NULL OR length(license) BETWEEN 1 AND 128),
        oa_location_host TEXT NOT NULL
            CHECK (length(oa_location_host) BETWEEN 1 AND 253
                   AND oa_location_host NOT GLOB '*[^!-~]*'),
        oa_location_scheme TEXT NOT NULL CHECK (oa_location_scheme IN ('http', 'https')),
        oa_location_url TEXT NOT NULL
            CHECK (length(oa_location_url) BETWEEN 11 AND 2048
                   AND oa_location_url NOT GLOB '*[?]*' AND oa_location_url NOT GLOB '*#*'),
        location_query_stripped INTEGER NOT NULL CHECK (location_query_stripped IN (0, 1)),
        sha256 TEXT NOT NULL
            CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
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
        evidence_id TEXT NOT NULL CHECK (length(evidence_id) BETWEEN 1 AND 128),
        created_at TEXT NOT NULL CHECK (length(created_at) = 20),
        contract_version TEXT NOT NULL CHECK (contract_version = 'martes.inbox/2'),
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
    """,
    "CREATE INDEX inbox_job_run ON inbox_job (fetch_run_id, job_id)",
    """
    CREATE TRIGGER inbox_job_is_kept
    BEFORE UPDATE ON inbox_job
    BEGIN
        SELECT RAISE(ABORT, 'inbox job rows are append-only');
    END
    """,
    """
    CREATE TRIGGER inbox_job_cannot_be_deleted
    BEFORE DELETE ON inbox_job
    BEGIN
        SELECT RAISE(ABORT, 'inbox job rows are append-only');
    END
    """,
)

# The v1 publication DDL, verbatim from the pre-S63 tree (HEAD): doi NOT NULL, no origin columns.
_V1_PUBLICATIONS_DDL: Final = (
    f"""
    CREATE TABLE publications (
        publication_id TEXT PRIMARY KEY
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        doi TEXT NOT NULL CHECK (length(doi) BETWEEN 8 AND 512 AND doi NOT GLOB '*[^!-~]*'),
        inbox_job_id TEXT NOT NULL
            CHECK (length(inbox_job_id) BETWEEN 1 AND 128
                   AND inbox_job_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*'),
        pdf_sha256 TEXT
            CHECK (pdf_sha256 IS NULL OR (length(pdf_sha256) = 64
                   AND pdf_sha256 NOT GLOB '*[^0-9a-f]*')),
        parse_sha256 TEXT
            CHECK (parse_sha256 IS NULL OR (length(parse_sha256) = 64
                   AND parse_sha256 NOT GLOB '*[^0-9a-f]*')),
        markdown_sha256 TEXT
            CHECK (markdown_sha256 IS NULL OR (length(markdown_sha256) = 64
                   AND markdown_sha256 NOT GLOB '*[^0-9a-f]*')),
        jsonld_sha256 TEXT
            CHECK (jsonld_sha256 IS NULL OR (length(jsonld_sha256) = 64
                   AND jsonld_sha256 NOT GLOB '*[^0-9a-f]*')),
        ontology_version TEXT
            CHECK (ontology_version IS NULL OR (length(ontology_version) BETWEEN 1 AND 64
                   AND ontology_version NOT GLOB '*[^A-Za-z0-9._+\\-]*')),
        graph_iri TEXT
            CHECK (graph_iri IS NULL OR (length(graph_iri) BETWEEN 29 AND 544
                   AND substr(graph_iri, 1, 23) = 'https://martes.invalid/')),
        value_count INTEGER NOT NULL CHECK (value_count >= 0),
        crop_count INTEGER NOT NULL CHECK (crop_count >= 0),
        claim_count INTEGER NOT NULL CHECK (claim_count >= 0),
        point_count INTEGER NOT NULL CHECK (point_count >= 0),
        state TEXT NOT NULL CHECK (state IN (
            'staged', 'graph_written', 'claims_written', 'vectors_written',
            'committed', 'failed', 'abandoned')),
        failed_stage TEXT CHECK (failed_stage IS NULL OR failed_stage IN ({_V1_STAGE_NAMES_SQL})),
        reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
            AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')),
        staged_at TEXT NOT NULL CHECK (length(staged_at) = 20),
        committed_at TEXT CHECK (committed_at IS NULL OR length(committed_at) = 20),
        CHECK ((failed_stage IS NULL) = (reason_code IS NULL))
    ) STRICT
    """,
    "CREATE INDEX publications_state ON publications (state, staged_at)",
    """
    CREATE TRIGGER publications_identity_is_fixed
    BEFORE UPDATE OF publication_id, doi, inbox_job_id ON publications
    BEGIN
        SELECT RAISE(ABORT, 'a publication row identity column cannot change');
    END
    """,
    """
    CREATE TRIGGER publications_are_kept
    BEFORE DELETE ON publications
    BEGIN
        SELECT RAISE(ABORT, 'a publication row cannot be deleted');
    END
    """,
)


@pytest.fixture
def directory(tmp_path: Path) -> Any:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(directory: Any) -> Iterator[Database]:
    db = Database.open(directory)
    try:
        yield db
    finally:
        db.close()


def _make_run(database: Database, run_id: str = "run1") -> None:
    ensure_runs(database)
    start_run(
        database,
        RunStart(
            run_id=run_id,
            mode="triage",
            started_at=RUN_TS,
            request_byte_length=1,
            request_keyed_hash=SHA,
            key_id="b" * 16,
        ),
    )


def _origin() -> DocumentOrigin:
    return DocumentOrigin(
        kind="synthetic",
        document_id=DOCUMENT_ID,
        statement=SYNTHETIC_DOCUMENT_STATEMENT,
        authored_by="operator-7",
    )


def _document_job(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:run1:1",
        "doi": None,
        "doi_verified_by": None,
        "resolver": None,
        "oa_status": None,
        "license": None,
        "oa_location": None,
        "document_origin": _origin(),
        "location_query_stripped": False,
        "sha256": SHA,
        "byte_length": 10,
        "digest_source": "operator_local",
        "fetch_run_id": "run1",
        "evidence_id": "ev-1",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _doi_job(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:run1:2",
        "doi": "10.1000/example",
        "doi_verified_by": "crossref",
        "resolver": "arxiv",
        "oa_status": "green",
        "license": None,
        "oa_location": {
            "host": "example.org",
            "scheme": "https",
            "url_without_query_or_fragment": "https://example.org/paper.pdf",
        },
        "document_origin": None,
        "location_query_stripped": False,
        "sha256": SHA,
        "byte_length": 10,
        "digest_source": "oa_location",
        "fetch_run_id": "run1",
        "evidence_id": "ev-2",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _document_publication(**over: Any) -> Publication:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": None,
        "document_origin": _origin(),
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": None,
        "parse_sha256": None,
        "markdown_sha256": None,
        "jsonld_sha256": None,
        "ontology_version": None,
        "graph_iri": None,
        "value_count": 0,
        "crop_count": 0,
        "claim_count": 0,
        "point_count": 0,
        "state": "staged",
        "failed_stage": None,
        "reason_code": None,
        "staged_at": TS,
        "committed_at": None,
    }
    values.update(over)
    return Publication(**values)


# The full document-row column set, used to exercise the table CHECKs directly.
_DOCUMENT_ROW: Final = {
    "job_id": "inbox:run1:9",
    "doi": None,
    "doi_verified_by": None,
    "resolver": None,
    "oa_status": None,
    "license": None,
    "oa_location_host": None,
    "oa_location_scheme": None,
    "oa_location_url": None,
    "document_origin": "document",
    "document_id": DOCUMENT_ID,
    "document_statement": SYNTHETIC_DOCUMENT_STATEMENT,
    "document_authored_by": "operator-7",
    "location_query_stripped": 0,
    "sha256": SHA,
    "byte_length": 1,
    "digest_source": "operator_local",
    "fetch_run_id": "run1",
    "evidence_id": "ev-9",
    "created_at": TS,
    "contract_version": "martes.inbox/2",
}


def _insert_inbox(conn: sqlite3.Connection, **over: Any) -> None:
    row = {**_DOCUMENT_ROW, **over}
    columns = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO inbox_job ({columns}) VALUES ({marks})", tuple(row.values()))  # noqa: S608 -- literals


def _insert_publication(conn: sqlite3.Connection, **over: Any) -> None:
    row: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": None,
        "publication_origin": "document",
        "document_id": DOCUMENT_ID,
        "document_statement": SYNTHETIC_DOCUMENT_STATEMENT,
        "document_authored_by": "operator-7",
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": None,
        "parse_sha256": None,
        "markdown_sha256": None,
        "jsonld_sha256": None,
        "ontology_version": None,
        "graph_iri": None,
        "value_count": 0,
        "crop_count": 0,
        "claim_count": 0,
        "point_count": 0,
        "state": "staged",
        "failed_stage": None,
        "reason_code": None,
        "staged_at": TS,
        "committed_at": None,
    }
    row.update(over)
    columns = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO publications ({columns}) VALUES ({marks})", tuple(row.values()))  # noqa: S608 -- literals


def _build_v2_inbox(database: Database) -> None:
    with database.transaction() as conn:
        for statement in _V2_INBOX_DDL:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('inbox_jobs', 2, ?)",
            (TS,),
        )
        for index, sha in enumerate(("a" * 64, "b" * 64, "c" * 64), start=1):
            conn.execute(
                "INSERT INTO inbox_job (job_id, doi, doi_verified_by, resolver, oa_status,"
                " license, oa_location_host, oa_location_scheme, oa_location_url,"
                " location_query_stripped, sha256, byte_length, digest_source, fetch_run_id,"
                " evidence_id, created_at, contract_version)"
                " VALUES (?, ?, 'crossref', 'arxiv', 'green', NULL, 'example.org', 'https',"
                " 'https://example.org/paper.pdf', 0, ?, 10, 'oa_location', 'run1', ?, ?,"
                " 'martes.inbox/2')",
                (f"inbox:run1:{index}", f"10.1000/example.{index}", sha, f"ev-{index}", TS),
            )


def _build_v1_publications(database: Database, count: int = 2) -> None:
    with database.transaction() as conn:
        for statement in _V1_PUBLICATIONS_DDL:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('publications', 1, ?)",
            (TS,),
        )
        for index, sha in enumerate(("a" * 64, "b" * 64), start=1):
            if index > count:
                break
            conn.execute(
                "INSERT INTO publications (publication_id, doi, inbox_job_id, pdf_sha256,"
                " parse_sha256, markdown_sha256, jsonld_sha256, ontology_version, graph_iri,"
                " value_count, crop_count, claim_count, point_count, state, failed_stage,"
                " reason_code, staged_at, committed_at)"
                " VALUES (?, ?, 'inbox:run1:1', ?, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0,"
                " 'staged', NULL, NULL, ?, NULL)",
                (
                    f"pub_{'a' * 32}" if index == 1 else f"pub_{'b' * 32}",
                    f"10.1000/example.{index}",
                    sha,
                    TS,
                ),
            )


def _build_child_tables(database: Database) -> None:
    """Create ``stages`` and ``stage_spend`` exactly as their shipped schemas do, at version 1.

    Their ``ensure_*`` entry points call ``ensure_publication_schema`` first, which would run the
    very migration this fixture must precede. Applying each component's own shipped DDL records
    the same schema row without that side effect, so the child tables — and their foreign keys on
    ``publications`` — are the ones the product creates.
    """
    database.apply_schema(
        stage_schema.STAGES_COMPONENT,
        stage_schema.STAGES_SCHEMA_VERSION,
        stage_schema._DDL,  # the shipped DDL, not a re-written one
    )
    database.apply_schema(
        stage_spend_schema.STAGE_SPEND_COMPONENT,
        stage_spend_schema.STAGE_SPEND_SCHEMA_VERSION,
        stage_spend_schema._DDL,  # the shipped DDL, not a re-written one
    )


def _seed_child_rows(database: Database) -> None:
    """One ``stages`` and one ``stage_spend`` row, through the shipped writers, on a publication."""
    write_stage(
        database,
        StageRow(
            publication_id=PUBLICATION_ID,
            stage="parse",
            seq=STAGE_ORDER.index("parse") + 1,
            state="ok",
            reason_code=None,
            duration_ms=5,
            started_at=TS,
        ),
    )
    write_stage_spend(
        database,
        [
            StageSpendRow(
                run_id="run1",
                publication_id=PUBLICATION_ID,
                stage="extract",
                call_kind="chat",
                model_tag="glm-5.3-flash:cloud",
                input_tokens=1000,
                output_tokens=100,
                usd=0.002,
                created_at=TS,
            )
        ],
    )


# --- criterion 3: the origin columns round-trip statement / authored_by ----------------------


def test_a_document_inbox_row_round_trips_statement_and_authored_by(database: Database) -> None:
    _make_run(database)
    ensure_inbox_schema(database)
    job = _document_job()
    insert_inbox_job(database, job)
    back = read_inbox_job(database, job.job_id)
    assert back == job
    assert back is not None and back.document_origin is not None
    assert back.document_origin.kind == "synthetic"
    assert back.document_origin.statement == SYNTHETIC_DOCUMENT_STATEMENT
    assert back.document_origin.authored_by == "operator-7"


def test_a_document_publication_round_trips_statement_and_authored_by(
    database: Database,
) -> None:
    ensure_publication_schema(database)
    row = _document_publication()
    write_publication(database, row)
    back = read_publication(database, row.publication_id)
    assert back == row
    assert back is not None and back.document_origin is not None
    assert back.document_origin.statement == SYNTHETIC_DOCUMENT_STATEMENT
    assert back.document_origin.authored_by == "operator-7"


# --- criterion 1: the NULL-safe origin CHECK refuses the bad rows ----------------------------


def test_the_published_origin_check_refuses_the_two_bad_rows(database: Database) -> None:
    ensure_publication_schema(database)
    # document_id set, origin NULL.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        _insert_publication(conn, publication_origin=None)
    # origin 'document', document_id NULL.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        _insert_publication(conn, document_id=None)
    # The valid document row is accepted, so the test is not vacuous.
    with database.transaction() as conn:
        _insert_publication(conn)
    assert database.query("SELECT publication_origin FROM publications") == [("document",)]


def test_the_inbox_origin_check_refuses_the_two_bad_rows(database: Database) -> None:
    _make_run(database)
    ensure_inbox_schema(database)
    # document_id set, origin NULL.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        _insert_inbox(conn, document_origin=None)
    # origin 'document', document_id NULL.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        _insert_inbox(conn, document_id=None)
    with database.transaction() as conn:
        _insert_inbox(conn)
    assert database.query("SELECT document_origin FROM inbox_job") == [("document",)]


def test_the_is_operator_is_load_bearing(database: Database) -> None:
    """The ``=`` form is NULL for the bad row; a CHECK passes on NULL, so it accepts it."""
    with database.transaction() as conn:
        conn.execute(
            "CREATE TABLE probe_is (marker TEXT, doc_id TEXT,"
            " CHECK ((marker IS 'document') IS (doc_id IS NOT NULL)))"
        )
        conn.execute(
            "CREATE TABLE probe_eq (marker TEXT, doc_id TEXT,"
            " CHECK ((marker = 'document') = (doc_id IS NOT NULL)))"
        )
    bad = (None, DOCUMENT_ID)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("INSERT INTO probe_is VALUES (?, ?)", bad)
    with database.transaction() as conn:  # the ``=`` check passes the same row
        conn.execute("INSERT INTO probe_eq VALUES (?, ?)", bad)
    assert database.query("SELECT count(*) FROM probe_eq") == [(1,)]
    # A DOI row (both absent) is accepted by the ``IS`` form: the inner comparison is 0, not NULL.
    with database.transaction() as conn:
        conn.execute("INSERT INTO probe_is VALUES (?, ?)", (None, None))
    assert database.query("SELECT count(*) FROM probe_is") == [(1,)]


# --- criterion 2: a document row carrying any DOI-only field is refused ----------------------


@pytest.mark.parametrize(
    "column,value",
    [
        ("doi", "10.1000/example"),
        ("doi_verified_by", "crossref"),
        ("resolver", "arxiv"),
        ("oa_status", "green"),
        ("oa_location_host", "example.org"),
        ("oa_location_scheme", "https"),
        ("oa_location_url", "https://example.org/paper.pdf"),
    ],
)
def test_a_document_row_cannot_carry_a_doi_only_field(
    database: Database, column: str, value: str
) -> None:
    _make_run(database)
    ensure_inbox_schema(database)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        _insert_inbox(conn, **{column: value})


def test_a_document_row_that_nulls_every_doi_only_field_is_accepted(database: Database) -> None:
    _make_run(database)
    ensure_inbox_schema(database)
    with database.transaction() as conn:
        _insert_inbox(conn)
    assert database.query("SELECT document_id, doi FROM inbox_job") == [(DOCUMENT_ID, None)]


# --- criterion 4: the three reason codes exit 6, not 70 --------------------------------------


def test_the_three_reason_codes_map_to_exit_six() -> None:
    for code in (
        "schema_version_unrecognised",
        "migration_backup_unwritable",
        "migration_control_missing",
    ):
        exc = StateMigrationRefused(code)
        assert exit_code_for(exc) == int(ExitCode.CONFIGURATION_ERROR) == 6
    assert exit_code_for(StateMigrationRefused("migration_control_missing")) != 70
    assert monitoring_class(6) == "operational_alert"


def test_a_recorded_v1_inbox_refuses_as_unrecognised_at_exit_six(database: Database) -> None:
    # A v1 row is not the immediate predecessor (2); the migration refuses before writing.
    _make_run(database)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('inbox_jobs', 1, ?)",
            (TS,),
        )
    with pytest.raises(StateMigrationRefused) as raised:
        migrate_state(database)
    assert raised.value.reason_code == "schema_version_unrecognised"
    assert exit_code_for(raised.value) == 6


def test_an_unwritable_backup_refuses_the_migration(directory: Any, database: Database) -> None:
    _make_run(database)
    _build_v2_inbox(database)
    # A file where the backup directory belongs makes the backup unwritable.
    (directory.root / "backup").write_bytes(b"not a directory")
    with pytest.raises(StateMigrationRefused) as raised:
        migrate_state(database)
    assert raised.value.reason_code == "migration_backup_unwritable"
    assert exit_code_for(raised.value) == 6
    # Nothing was rebuilt: the recorded version and the v2 table survive.
    assert database.query("SELECT version FROM schema_versions WHERE component = 'inbox_jobs'") == [
        (2,)
    ]
    columns = {row[1] for row in database.query("PRAGMA table_info(inbox_job)")}
    assert "document_origin" not in columns


def test_a_missing_control_rolls_the_rebuild_back(
    database: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    _make_run(database)
    _build_v2_inbox(database)
    # Drop the index and both triggers from the rebuild: the assertion must raise and roll back.
    monkeypatch.setattr("martes.state.migrations.inbox_control_ddl", lambda _name: ())
    with pytest.raises(StateMigrationRefused) as raised:
        migrate_state(database)
    assert raised.value.reason_code == "migration_control_missing"
    assert exit_code_for(raised.value) == 6
    # Fail-closed: the v2 table and its recorded version are intact.
    assert database.query("SELECT version FROM schema_versions WHERE component = 'inbox_jobs'") == [
        (2,)
    ]
    columns = {row[1] for row in database.query("PRAGMA table_info(inbox_job)")}
    assert "document_origin" not in columns
    assert database.query("SELECT count(*) FROM inbox_job") == [(3,)]
    # The rollback path closes the FK-off window too.
    assert database.query("PRAGMA foreign_keys") == [(1,)]


# --- criterion 6: SchemaMismatch is untouched at 70 ------------------------------------------


def test_schema_mismatch_is_untouched_at_seventy() -> None:
    assert exit_code_for(SchemaMismatch("inbox_jobs")) == 70
    assert monitoring_class(70) == "internal_error"


# --- criterion 5: the migration rebuilds both tables, preserves rows, and is idempotent ------


def test_the_migration_rebuilds_both_tables_and_preserves_rows(
    directory: Any, database: Database
) -> None:
    _make_run(database)
    _build_v2_inbox(database)
    _build_v1_publications(database)
    inbox_before = database.query(
        "SELECT job_id, sha256, byte_length FROM inbox_job ORDER BY job_id"
    )
    pub_before = database.query(
        "SELECT publication_id, doi, pdf_sha256 FROM publications ORDER BY publication_id"
    )
    inbox_count = database.query("SELECT count(*) FROM inbox_job")
    pub_count = database.query("SELECT count(*) FROM publications")

    migrate_state(database)

    versions = database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('inbox_jobs', 'publications') ORDER BY component"
    )
    assert versions == [
        (INBOX_COMPONENT, INBOX_SCHEMA_VERSION),
        (PUBLICATIONS_COMPONENT, PUBLICATIONS_SCHEMA_VERSION),
    ]
    # Row counts and every carried value (the hash columns included) survive the copy.
    assert database.query("SELECT count(*) FROM inbox_job") == inbox_count
    assert database.query("SELECT count(*) FROM publications") == pub_count
    assert database.query("SELECT job_id, sha256, byte_length FROM inbox_job ORDER BY job_id") == (
        inbox_before
    )
    assert (
        database.query(
            "SELECT publication_id, doi, pdf_sha256 FROM publications ORDER BY publication_id"
        )
        == pub_before
    )
    # The predecessor rows are DOI rows: every origin column is NULL.
    assert database.query("SELECT count(*) FROM inbox_job WHERE document_id IS NOT NULL") == [(0,)]
    assert database.query("SELECT count(*) FROM publications WHERE document_id IS NOT NULL") == [
        (0,)
    ]
    # All four triggers and both indexes were re-created.
    controls = {
        row[0]
        for row in database.query(
            "SELECT name FROM sqlite_master WHERE type IN ('trigger', 'index')"
        )
    }
    assert {
        "inbox_job_is_kept",
        "inbox_job_cannot_be_deleted",
        "publications_identity_is_fixed",
        "publications_are_kept",
        "inbox_job_run",
        "publications_state",
    } <= controls
    # A backup was taken before the rebuild.
    backups = sorted((directory.root / "backup").glob("pre-migration-*.sqlite3"))
    assert len(backups) == 1
    assert backups[0].stat().st_size > 0

    # A second run is idempotent: no version move, no row move, no second backup.
    migrate_state(database)
    assert (
        database.query(
            "SELECT component, version FROM schema_versions"
            " WHERE component IN ('inbox_jobs', 'publications') ORDER BY component"
        )
        == versions
    )
    assert database.query("SELECT job_id, sha256, byte_length FROM inbox_job ORDER BY job_id") == (
        inbox_before
    )
    assert len(sorted((directory.root / "backup").glob("pre-migration-*.sqlite3"))) == 1

    # The migrated tables accept a document row (the reason the migration exists).
    with database.transaction() as conn:
        _insert_inbox(conn)
    with database.transaction() as conn:
        _insert_publication(conn, publication_id="pub_" + "c" * 32)
    assert database.query(
        "SELECT document_id FROM inbox_job WHERE document_origin = 'document'"
    ) == [(DOCUMENT_ID,)]


def test_the_migration_rebuilds_a_populated_database_with_child_rows(
    database: Database,
) -> None:
    """The defect's shape: ``stages``/``stage_spend`` rows reference the rebuilt ``publications``.

    With enforcement on (as ``Database.open`` leaves it), the rebuild's ``DROP TABLE
    publications`` raises ``FOREIGN KEY constraint failed``; the migration's FK-off window is what
    lets a populated database migrate at all. The old test seeded no child rows, so it could not
    have failed.
    """
    _make_run(database)
    _build_v2_inbox(database)
    _build_v1_publications(database, count=1)
    _build_child_tables(database)
    _seed_child_rows(database)

    counts_before = {
        table: database.query(f"SELECT count(*) FROM {table}")  # noqa: S608 -- fixed names
        for table in ("inbox_job", "publications", "stages", "stage_spend")
    }
    inbox_before = database.query(
        "SELECT job_id, sha256, byte_length FROM inbox_job ORDER BY job_id"
    )
    publications_before = database.query(
        "SELECT publication_id, doi, pdf_sha256 FROM publications ORDER BY publication_id"
    )
    stages_before = database.query(
        "SELECT publication_id, stage, seq, state, reason_code, duration_ms, started_at"
        " FROM stages ORDER BY publication_id, stage"
    )
    spend_before = database.query(
        "SELECT run_id, publication_id, stage, call_kind, model_tag, input_tokens,"
        " output_tokens, usd, created_at FROM stage_spend ORDER BY rowid"
    )
    assert database.query("PRAGMA foreign_keys") == [(1,)]

    migrate_state(database)

    assert database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('inbox_jobs', 'publications') ORDER BY component"
    ) == [
        (INBOX_COMPONENT, INBOX_SCHEMA_VERSION),
        (PUBLICATIONS_COMPONENT, PUBLICATIONS_SCHEMA_VERSION),
    ]
    # Every row in every table survived the copy: counts and stored content are unchanged.
    for table, count in counts_before.items():
        assert database.query(f"SELECT count(*) FROM {table}") == count  # noqa: S608 -- fixed
    assert (
        database.query("SELECT job_id, sha256, byte_length FROM inbox_job ORDER BY job_id")
        == inbox_before
    )
    assert (
        database.query(
            "SELECT publication_id, doi, pdf_sha256 FROM publications ORDER BY publication_id"
        )
        == publications_before
    )
    assert (
        database.query(
            "SELECT publication_id, stage, seq, state, reason_code, duration_ms, started_at"
            " FROM stages ORDER BY publication_id, stage"
        )
        == stages_before
    )
    assert (
        database.query(
            "SELECT run_id, publication_id, stage, call_kind, model_tag, input_tokens,"
            " output_tokens, usd, created_at FROM stage_spend ORDER BY rowid"
        )
        == spend_before
    )
    # The FK-off window closed: enforcement is back on, and no foreign key dangles.
    assert database.query("PRAGMA foreign_keys") == [(1,)]
    assert database.query("PRAGMA foreign_key_check") == []


def test_a_fresh_directory_creates_the_origin_columns_and_the_version(
    database: Database,
) -> None:
    _make_run(database)
    ensure_inbox_schema(database)
    ensure_publication_schema(database)
    assert database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('inbox_jobs', 'publications') ORDER BY component"
    ) == [(INBOX_COMPONENT, 3), (PUBLICATIONS_COMPONENT, 3)]
    inbox_columns = {row[1] for row in database.query("PRAGMA table_info(inbox_job)")}
    publication_columns = {row[1] for row in database.query("PRAGMA table_info(publications)")}
    assert {
        "document_origin",
        "document_id",
        "document_statement",
        "document_authored_by",
    } <= inbox_columns
    assert {
        "publication_origin",
        "document_id",
        "document_statement",
        "document_authored_by",
    } <= publication_columns


# --- V2: the stage / spend / publication-3 rebuilds ------------------------------------------

# The v2 publication DDL, verbatim from the pre-V2 tree: the origin columns of S63, no vocabulary
# stats. The v2 -> v3 rebuild appends the four stats and must preserve every origin column.
_V2_PUBLICATIONS_DDL: Final = (
    f"""
    CREATE TABLE publications (
        publication_id TEXT PRIMARY KEY
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        doi TEXT CHECK (doi IS NULL OR (length(doi) BETWEEN 8 AND 512
                   AND doi NOT GLOB '*[^!-~]*')),
        publication_origin TEXT
            CHECK (publication_origin IS NULL OR publication_origin = 'document'),
        document_id TEXT
            CHECK (document_id IS NULL OR (length(document_id) = 36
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
        pdf_sha256 TEXT CHECK (pdf_sha256 IS NULL OR (length(pdf_sha256) = 64
                   AND pdf_sha256 NOT GLOB '*[^0-9a-f]*')),
        parse_sha256 TEXT CHECK (parse_sha256 IS NULL OR (length(parse_sha256) = 64
                   AND parse_sha256 NOT GLOB '*[^0-9a-f]*')),
        markdown_sha256 TEXT CHECK (markdown_sha256 IS NULL OR (length(markdown_sha256) = 64
                   AND markdown_sha256 NOT GLOB '*[^0-9a-f]*')),
        jsonld_sha256 TEXT CHECK (jsonld_sha256 IS NULL OR (length(jsonld_sha256) = 64
                   AND jsonld_sha256 NOT GLOB '*[^0-9a-f]*')),
        ontology_version TEXT
            CHECK (ontology_version IS NULL OR (length(ontology_version) BETWEEN 1 AND 64
                   AND ontology_version NOT GLOB '*[^A-Za-z0-9._+\\-]*')),
        graph_iri TEXT
            CHECK (graph_iri IS NULL OR (length(graph_iri) BETWEEN 29 AND 544
                   AND substr(graph_iri, 1, 23) = 'https://martes.invalid/')),
        value_count INTEGER NOT NULL CHECK (value_count >= 0),
        crop_count INTEGER NOT NULL CHECK (crop_count >= 0),
        claim_count INTEGER NOT NULL CHECK (claim_count >= 0),
        point_count INTEGER NOT NULL CHECK (point_count >= 0),
        state TEXT NOT NULL CHECK (state IN (
            'staged', 'graph_written', 'claims_written', 'vectors_written',
            'committed', 'failed', 'abandoned')),
        failed_stage TEXT CHECK (failed_stage IS NULL OR failed_stage IN ({_V1_STAGE_NAMES_SQL})),
        reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
            AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')),
        staged_at TEXT NOT NULL CHECK (length(staged_at) = 20),
        committed_at TEXT CHECK (committed_at IS NULL OR length(committed_at) = 20),
        CHECK ((failed_stage IS NULL) = (reason_code IS NULL)),
        CHECK ((doi IS NOT NULL) <> (document_id IS NOT NULL)),
        CHECK ((publication_origin IS 'document') IS (document_id IS NOT NULL)),
        CHECK ((document_statement IS NULL) = (document_id IS NULL)
               AND (document_authored_by IS NULL) = (document_id IS NULL))
    ) STRICT
    """,
    "CREATE INDEX publications_state ON publications (state, staged_at)",
)

# The v1 stage and spend DDLs: the declared columns without `stage_order_version`, and the
# eleven-stage CHECK set. Reconstructed because the code no longer carries them.
_V1_STAGES_DDL: Final = (
    f"""
    CREATE TABLE stages (
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        stage TEXT NOT NULL CHECK (stage IN ({_V1_STAGE_NAMES_SQL})),
        seq INTEGER NOT NULL CHECK (seq BETWEEN 1 AND {len(STAGE_ORDER_V1)}),
        state TEXT NOT NULL CHECK (state IN ('ok', 'failed', 'skipped')),
        reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
            AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')),
        duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
        started_at TEXT NOT NULL CHECK (length(started_at) = 20),
        PRIMARY KEY (publication_id, stage),
        CHECK ((state = 'failed') = (reason_code IS NOT NULL)),
        CHECK (NOT (state = 'skipped' AND stage <> 'transcribe'))
    ) STRICT
    """,
    "CREATE INDEX stages_publication ON stages (publication_id, seq)",
)

_V1_STAGE_SPEND_DDL: Final = (
    f"""
    CREATE TABLE stage_spend (
        run_id TEXT NOT NULL CHECK (length(run_id) BETWEEN 1 AND 64
            AND run_id NOT GLOB '*[^0-9a-z]*'),
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        stage TEXT NOT NULL CHECK (stage IN ({_V1_STAGE_NAMES_SQL})),
        call_kind TEXT NOT NULL CHECK (call_kind IN ('chat', 'embed', 'decision')),
        model_tag TEXT NOT NULL CHECK (length(model_tag) BETWEEN 1 AND 200),
        input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
        output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
        usd REAL NOT NULL CHECK (usd >= 0),
        created_at TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 24),
        CHECK (call_kind <> 'embed' OR usd = 0)
    ) STRICT
    """,
    "CREATE INDEX stage_spend_publication ON stage_spend (publication_id, stage)",
)


def _build_v2_publications(database: Database, count: int = 2) -> None:
    """Create the pre-V2 publication table (v2) and seed DOI rows with NULL origin columns."""
    with database.transaction() as conn:
        for statement in _V2_PUBLICATIONS_DDL:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('publications', 2, ?)",
            (TS,),
        )
        for index, sha in enumerate(("a" * 64, "b" * 64), start=1):
            if index > count:
                break
            conn.execute(
                "INSERT INTO publications (publication_id, doi, inbox_job_id, pdf_sha256,"
                " parse_sha256, markdown_sha256, jsonld_sha256, ontology_version, graph_iri,"
                " value_count, crop_count, claim_count, point_count, state, failed_stage,"
                " reason_code, staged_at, committed_at)"
                " VALUES (?, ?, 'inbox:run1:1', ?, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0,"
                " 'staged', NULL, NULL, ?, NULL)",
                (
                    f"pub_{'a' * 32}" if index == 1 else f"pub_{'b' * 32}",
                    f"10.1000/example.{index}",
                    sha,
                    TS,
                ),
            )


def _build_v1_child_tables(database: Database) -> None:
    """Create ``stages`` and ``stage_spend`` at version 1 and seed one historical row each."""
    with database.transaction() as conn:
        for statement in (*_V1_STAGES_DDL, *_V1_STAGE_SPEND_DDL):
            conn.execute(statement)
        for component in ("stages", "stage_spend"):
            conn.execute(
                "INSERT INTO schema_versions (component, version, applied_at) VALUES (?, 1, ?)",
                (component, TS),
            )
        # A historical `publish` row at seq 11: the row the two-order dispatch exists to keep valid.
        conn.execute(
            "INSERT INTO stages (publication_id, stage, seq, state, reason_code, duration_ms,"
            " started_at) VALUES (?, 'publish', 11, 'ok', NULL, 5, ?)",
            (PUBLICATION_ID, TS),
        )
        conn.execute(
            "INSERT INTO stage_spend (run_id, publication_id, stage, call_kind, model_tag,"
            " input_tokens, output_tokens, usd, created_at)"
            " VALUES ('run1', ?, 'publish', 'chat', 'glm-5.3-flash:cloud', 1000, 100, 0.002, ?)",
            (PUBLICATION_ID, TS),
        )


def _controls(database: Database) -> set[str]:
    return {
        row[0]
        for row in database.query(
            "SELECT name FROM sqlite_master WHERE type IN ('trigger', 'index')"
        )
    }


def test_the_migration_rebuilds_stages_and_stage_spend_from_v1(
    directory: Any, database: Database
) -> None:
    _make_run(database)
    _build_v2_publications(database, count=1)
    _build_v1_child_tables(database)

    migrate_state(database)

    assert database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('publications', 'stages', 'stage_spend') ORDER BY component"
    ) == [
        (PUBLICATIONS_COMPONENT, PUBLICATIONS_SCHEMA_VERSION),
        (STAGE_SPEND_COMPONENT, STAGE_SPEND_SCHEMA_VERSION),
        (STAGES_COMPONENT, STAGES_SCHEMA_VERSION),
    ]
    # The historical row survives and is version 1, so `publish` seq 11 still validates.
    stages = read_stages_for_publication(database, PUBLICATION_ID)
    assert [(row.stage, row.seq, row.stage_order_version) for row in stages] == [("publish", 11, 1)]
    assert read_stage(database, PUBLICATION_ID, "publish") == stages[0]
    spends = read_stage_spend(database, PUBLICATION_ID)
    assert [(row.stage, row.input_tokens, row.usd) for row in spends] == [("publish", 1000, 0.002)]
    assert _controls(database) >= {
        "stages_publication",
        "sqlite_autoindex_stages_1",
        "stage_spend_publication",
    }
    # Enforcement was restored, and the rebuild is idempotent on a second run.
    assert database.query("PRAGMA foreign_keys") == [(1,)]
    assert database.query("PRAGMA foreign_key_check") == []
    assert len(sorted((directory.root / "backup").glob("pre-migration-*.sqlite3"))) == 1
    migrate_state(database)
    assert database.query("SELECT count(*) FROM stages") == [(1,)]
    assert len(sorted((directory.root / "backup").glob("pre-migration-*.sqlite3"))) == 1

    # SQLite names no CHECK, so `_assert_controls` cannot see them; prove them with inserts on the
    # rebuilt tables: the closed stage vocabulary and the seq bound refuse a bad row, and the
    # widened CHECK admits `ontology`.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO stages (publication_id, stage, seq, state, reason_code, duration_ms,"
            " started_at, stage_order_version) VALUES (?, 'unknown', 1, 'ok', NULL, 0, ?, 2)",
            (PUBLICATION_ID, TS),
        )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO stages (publication_id, stage, seq, state, reason_code, duration_ms,"
            " started_at, stage_order_version) VALUES (?, 'ontology', 13, 'ok', NULL, 0, ?, 2)",
            (PUBLICATION_ID, TS),
        )
    with database.transaction() as conn:  # the widened CHECK admits the new stage at seq 6
        conn.execute(
            "INSERT INTO stages (publication_id, stage, seq, state, reason_code, duration_ms,"
            " started_at, stage_order_version) VALUES (?, 'ontology', 6, 'ok', NULL, 0, ?, 2)",
            (PUBLICATION_ID, TS),
        )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO stage_spend (run_id, publication_id, stage, call_kind, model_tag,"
            " input_tokens, output_tokens, usd, created_at)"
            " VALUES ('run1', ?, 'unknown', 'chat', 'm', 1, 1, 0.0, ?)",
            (PUBLICATION_ID, TS),
        )
    with database.transaction() as conn:  # the widened spend CHECK admits `ontology`
        conn.execute(
            "INSERT INTO stage_spend (run_id, publication_id, stage, call_kind, model_tag,"
            " input_tokens, output_tokens, usd, created_at)"
            " VALUES ('run1', ?, 'ontology', 'chat', 'm', 1, 1, 0.0, ?)",
            (PUBLICATION_ID, TS),
        )


def test_the_migration_appends_the_vocabulary_stats_to_a_recorded_v2_publication(
    database: Database,
) -> None:
    _make_run(database)
    _build_v2_publications(database)
    # A live document-origin row: the 2 -> 3 copy must preserve it, not NULL it (which would trip
    # the exactly-one-origin CHECK and abort the whole batch).
    document_id = "pub_" + "c" * 32
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO publications (publication_id, doi, publication_origin, document_id,"
            " document_statement, document_authored_by, inbox_job_id, value_count, crop_count,"
            " claim_count, point_count, state, staged_at)"
            " VALUES (?, NULL, 'document', ?, ?, 'operator-7', 'inbox:run1:1', 0, 0, 0, 0,"
            " 'staged', ?)",
            (document_id, DOCUMENT_ID, SYNTHETIC_DOCUMENT_STATEMENT, TS),
        )
    columns = (
        "publication_id, doi, publication_origin, document_id, document_statement,"
        " document_authored_by, pdf_sha256"
    )
    before = database.query(f"SELECT {columns} FROM publications ORDER BY publication_id")  # noqa: S608 -- literals

    migrate_state(database)

    assert database.query(
        "SELECT version FROM schema_versions WHERE component = 'publications'"
    ) == [(PUBLICATIONS_SCHEMA_VERSION,)]
    after = database.query(f"SELECT {columns} FROM publications ORDER BY publication_id")  # noqa: S608 -- literals
    assert after == before
    assert database.query(
        "SELECT publication_origin, document_id FROM publications WHERE publication_id = ?",
        (document_id,),
    ) == [("document", DOCUMENT_ID)]
    # The four stats are copied NULL for every predecessor row; the read helper maps NULL to 0.
    assert (
        database.query(
            "SELECT vocabulary_term_count, vocabulary_unmapped_count,"
            " vocabulary_conflicted_count, vocabulary_append_refused_count FROM publications"
        )
        == [(None, None, None, None)] * 3
    )
    for publication_id in (f"pub_{'a' * 32}", f"pub_{'b' * 32}", document_id):
        assert read_vocabulary_stats(database, publication_id) == VocabularyStats(0, 0, 0, 0)
    assert _controls(database) >= {
        "publications_identity_is_fixed",
        "publications_are_kept",
        "publications_state",
    }

"""The M2 state schemas (plan S-96; manifest C1, C2, C6).

``runs`` v2 admits the ``ingest`` mode and still refuses an unknown one; a v1 data directory
is refused with ``SchemaMismatch`` — the refusal is the point, so the v1 directory is
**constructed** here rather than asserted — and the two new components (brief rows per
``martes.brief/1``, inbox jobs per ``martes.inbox/1``) create at version 1. No persisted
schema field carries provider result text: no ``url``, ``title`` or ``snippet`` column, key or
JSON field exists on anything this step creates.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from martes.audit.key import AuditKey
from martes.contracts import Brief, InboxJob
from martes.state import (
    BRIEF_COLUMNS,
    BRIEF_OUTCOME_COLUMNS,
    INBOX_COLUMNS,
    BriefAngleRef,
    Database,
    RunStart,
    SchemaMismatch,
    ensure_brief_outcome_schema,
    ensure_brief_schema,
    ensure_inbox_schema,
    ensure_runs,
    finish_run,
    insert_inbox_job,
    prepare_data_directory,
    read_brief_outcomes_for_run,
    read_briefs_for_run,
    read_inbox_job,
    read_inbox_jobs_for_run,
    read_run,
    start_run,
    write_brief,
    write_brief_outcome,
)
from martes.state.errors import StateMigrationRefused

TS = "2026-11-29T10:00:00.000Z"
CREATED = "2026-12-03T10:00:00Z"
DOI = "10.1234/nominated-doi"
KEY = AuditKey("audit-key-for-m2-schema-unit-tests-0123456789")

# The v1 ``runs`` DDL, copied verbatim from the pre-S-96 tree (git e594ac6). This fixture is
# what makes "a v1 data directory is refused" a **constructed** fact: the table below is the
# real pre-M2 schema, recorded at version 1.
_V1_RUNS_DDL: tuple[str, ...] = (
    """
    CREATE TABLE runs (
        run_id TEXT PRIMARY KEY
            CHECK (length(run_id) BETWEEN 1 AND 64 AND run_id NOT GLOB '*[^0-9a-z]*'),
        mode TEXT NOT NULL CHECK (mode IN ('triage', 'ask')),
        started_at TEXT NOT NULL,
        finished_at TEXT,
        request_byte_length INTEGER NOT NULL CHECK (request_byte_length >= 0),
        request_keyed_hash TEXT NOT NULL
            CHECK (length(request_keyed_hash) = 64 AND request_keyed_hash NOT GLOB '*[^0-9a-f]*'),
        key_id TEXT NOT NULL
            CHECK (length(key_id) = 16 AND key_id NOT GLOB '*[^0-9a-f]*'),
        query_spec TEXT,
        daemon_bind_check TEXT CHECK (daemon_bind_check IS NULL OR daemon_bind_check IN (
            'loopback_only', 'non_loopback_refused', 'no_listener', 'not_observed_by_engine')),
        status TEXT NOT NULL
            CHECK (status IN ('running', 'complete', 'partial', 'refused', 'failed')),
        exit_code INTEGER CHECK (exit_code IS NULL OR exit_code BETWEEN 0 AND 8),
        CHECK ((status = 'running') = (exit_code IS NULL)),
        CHECK ((status = 'running') = (finished_at IS NULL))
    ) STRICT
    """,
    """
    CREATE TRIGGER runs_identity_is_fixed
    BEFORE UPDATE OF run_id, mode, started_at, request_byte_length, request_keyed_hash, key_id
    ON runs
    BEGIN
        SELECT RAISE(ABORT, 'a run row identity column cannot change');
    END
    """,
    """
    CREATE TRIGGER runs_are_kept
    BEFORE DELETE ON runs
    BEGIN
        SELECT RAISE(ABORT, 'a run row cannot be deleted');
    END
    """,
)


def make_start(run_id: str = "run1", **over: Any) -> RunStart:
    values: dict[str, Any] = {
        "run_id": run_id,
        "mode": "triage",
        "started_at": TS,
        "request_byte_length": 42,
        "request_keyed_hash": KEY.keyed_hash(b"a request the row never keeps"),
        "key_id": KEY.key_id,
    }
    return RunStart(**{**values, **over})


def make_run(database: Database, run_id: str = "run1", **over: Any) -> None:
    start_run(database, make_start(run_id, **over))


def make_brief(**over: Any) -> Brief:
    values: dict[str, Any] = {
        "angle": "arxiv_sweep",
        "summary_text": "The fetched page reports the band gap and names the paper.",
        "nominated_dois": [DOI],
    }
    values.update(over)
    return Brief(**values)


def make_job(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:run1:1",
        "doi": DOI,
        "doi_verified_by": "crossref",
        "resolver": "unpaywall",
        "oa_status": "gold",
        "license": "cc-by-4.0",
        "oa_location": {
            "host": "example.org",
            "scheme": "https",
            "url_without_query_or_fragment": "https://example.org/paper.pdf",
        },
        "location_query_stripped": False,
        "sha256": "a" * 64,
        "byte_length": 1234,
        "digest_source": "oa_location",
        "fetch_run_id": "run1",
        "evidence_id": "cas:9f2c1e",
        "created_at": CREATED,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_runs(db)
    ensure_brief_schema(db)
    ensure_brief_outcome_schema(db)
    ensure_inbox_schema(db)
    try:
        yield db
    finally:
        db.close()


def test_a_runs_v2_schema_carries_only_the_run_columns_and_the_ingest_mode(
    database: Database,
) -> None:
    rows = database.query("SELECT version FROM schema_versions WHERE component = 'runs'")
    assert rows == [(2,)]
    make_run(database, "run1", mode="ingest")
    row = read_run(database, "run1")
    assert row is not None and row.mode == "ingest"
    finish_run(database, "run1", status="complete", exit_code=0, finished_at=TS)
    row = read_run(database, "run1")
    assert row is not None and (row.mode, row.status, row.exit_code) == ("ingest", "complete", 0)


def test_runs_v2_still_refuses_an_unknown_mode(database: Database) -> None:
    with pytest.raises(ValidationError):
        make_start(mode="research")
    insert = (
        "INSERT INTO runs (run_id, mode, started_at, request_byte_length, request_keyed_hash,"
        " key_id, status) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    good = ("run1", "triage", TS, 1, "a" * 64, KEY.key_id, "running")
    for bad_mode in ("research", "fetch", "ingest ", "ask2", "Ingest"):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(insert, (good[0], bad_mode, *good[2:]))
    assert database.query("SELECT count(*) FROM runs") == [(0,)]


def test_a_constructed_v1_data_directory_is_refused_with_schema_mismatch(
    tmp_path: Path,
) -> None:
    # Build the real pre-M2 data directory: the v1 runs table, recorded at version 1.
    directory = prepare_data_directory(tmp_path / "m1-data")
    v1 = Database.open(directory)
    try:
        with v1.transaction() as conn:
            for statement in _V1_RUNS_DDL:
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_versions (component, version, applied_at)"
                " VALUES ('runs', 1, ?)",
                (TS,),
            )
    finally:
        v1.close()

    reopened = Database.open(directory)
    try:
        with pytest.raises(SchemaMismatch):
            ensure_runs(reopened)
        # The refusal is disclosed, not worked around: the recorded v1 table stays a v1 table
        # that cannot hold an ingest row, and nothing half-migrated it.
        insert = (
            "INSERT INTO runs (run_id, mode, started_at, request_byte_length,"
            " request_keyed_hash, key_id, status) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        with pytest.raises(sqlite3.IntegrityError), reopened.transaction() as conn:
            conn.execute(insert, ("run1", "ingest", TS, 1, "a" * 64, KEY.key_id, "running"))
        assert reopened.query("SELECT version FROM schema_versions WHERE component = 'runs'") == [
            (1,)
        ]
    finally:
        reopened.close()


def test_the_brief_and_inbox_components_create_at_their_versions(database: Database) -> None:
    rows = database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('briefs', 'inbox_jobs') ORDER BY component"
    )
    # amendment 12 §3 moved the inbox component 1 -> 2 with digest_source + attestation; S63
    # moved it 2 -> 3 with the document-origin columns.
    assert rows == [("briefs", 1), ("inbox_jobs", 3)]

    ensure_brief_schema(database)  # idempotent
    ensure_inbox_schema(database)
    for component, other in (("briefs", 2), ("inbox_jobs", 4)):
        with pytest.raises(SchemaMismatch):
            database.apply_schema(component, other, ())


def test_an_existing_v1_inbox_directory_is_refused_at_startup(
    tmp_path: Path,
) -> None:
    # An existing data directory that recorded inbox_jobs at v1 is not the migration's immediate
    # predecessor (v2), so S63's migration refuses it as unrecognised — a named refusal at exit 6,
    # not the generic SchemaMismatch (exit 70) and not a late OperationalError at admission.
    db = Database.open(prepare_data_directory(tmp_path / "v1"))
    ensure_runs(db)
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('inbox_jobs', 1, ?)",
            (CREATED,),
        )
    try:
        with pytest.raises(StateMigrationRefused) as raised:
            ensure_inbox_schema(db)
        assert raised.value.reason_code == "schema_version_unrecognised"
    finally:
        db.close()
    # A fresh directory instead creates at v3.
    fresh = Database.open(prepare_data_directory(tmp_path / "fresh"))
    ensure_inbox_schema(fresh)
    try:
        assert fresh.query(
            "SELECT version FROM schema_versions WHERE component = 'inbox_jobs'"
        ) == [(3,)]
    finally:
        fresh.close()


def test_brief_rows_round_trip_with_the_contract_fields(database: Database) -> None:
    make_run(database)
    angle = BriefAngleRef(id="arxiv_sweep", version="1", sha256="a" * 64)
    written = write_brief(database, make_brief(), run_id="run1", angle=angle, created_at=CREATED)

    rows = read_briefs_for_run(database, "run1")
    assert rows == [written]
    assert rows[0].angle == angle and rows[0].contract_version == "martes.brief/1"
    assert rows[0].nominated_dois == [DOI]
    assert read_briefs_for_run(database, "nosuchrun") == []


def test_a_brief_row_refuses_an_unknown_run_and_a_foreign_angle(database: Database) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        write_brief(
            database,
            make_brief(),
            run_id="nosuchrun",
            angle=BriefAngleRef(id="arxiv_sweep", version="1", sha256="a" * 64),
            created_at=CREATED,
        )
    make_run(database)
    with pytest.raises(ValueError):
        write_brief(
            database,
            make_brief(),
            run_id="run1",
            angle=BriefAngleRef(id="repository_hunt", version="1", sha256="a" * 64),
            created_at=CREATED,
        )
    assert read_briefs_for_run(database, "run1") == []


def test_brief_rows_are_append_only(database: Database) -> None:
    make_run(database)
    angle = BriefAngleRef(id="arxiv_sweep", version="1", sha256="a" * 64)
    write_brief(database, make_brief(), run_id="run1", angle=angle, created_at=CREATED)

    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("UPDATE brief SET summary_text = 'rewritten' WHERE run_id = 'run1'")
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM brief WHERE run_id = 'run1'")
    assert len(read_briefs_for_run(database, "run1")) == 1


def test_nominated_dois_is_a_json_array_of_doi_strings(database: Database) -> None:
    make_run(database)
    write_brief(
        database,
        make_brief(nominated_dois=[DOI, "10.5678/second"]),
        run_id="run1",
        angle=BriefAngleRef(id="arxiv_sweep", version="1", sha256="a" * 64),
        created_at=CREATED,
    )

    stored = database.query("SELECT nominated_dois FROM brief")[0][0]
    value = json.loads(str(stored))
    assert isinstance(value, list) and value == [DOI, "10.5678/second"]
    assert all(isinstance(item, str) for item in value)  # no object key exists at all


def test_the_brief_outcome_component_is_version_one_and_round_trips(database: Database) -> None:
    rows = database.query("SELECT version FROM schema_versions WHERE component = 'brief_outcomes'")
    assert rows == [(1,)]
    ensure_brief_outcome_schema(database)  # idempotent
    with pytest.raises(SchemaMismatch):
        database.apply_schema("brief_outcomes", 2, ())

    make_run(database)
    written = write_brief_outcome(
        database,
        run_id="run1",
        angle_id="arxiv_sweep",
        outcome="dropped",
        reason_code="robots_crawl_delay_too_long",
        error_type="EgressRefused",
        created_at=CREATED,
    )
    assert read_brief_outcomes_for_run(database, "run1") == [written]
    assert read_brief_outcomes_for_run(database, "nosuchrun") == []


def test_a_brief_outcome_row_refuses_an_unknown_run_an_unknown_outcome_and_edits(
    database: Database,
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        write_brief_outcome(
            database,
            run_id="nosuchrun",
            angle_id="arxiv_sweep",
            outcome="ok",
            reason_code="ok",
            error_type=None,
            created_at=CREATED,
        )
    make_run(database)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO brief_outcome (run_id, angle_id, outcome, reason_code, error_type,"
            " created_at) VALUES ('run1', 'arxiv_sweep', 'maybe', 'ok', NULL, ?)",
            (CREATED,),
        )
    write_brief_outcome(
        database,
        run_id="run1",
        angle_id="arxiv_sweep",
        outcome="ok",
        reason_code="ok",
        error_type=None,
        created_at=CREATED,
    )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("UPDATE brief_outcome SET outcome = 'dropped' WHERE run_id = 'run1'")
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM brief_outcome WHERE run_id = 'run1'")


def test_the_brief_contract_version_is_pinned_verbatim(database: Database) -> None:
    make_run(database)
    insert = (
        "INSERT INTO brief (run_id, angle_id, angle_version, angle_sha256, summary_text,"
        " nominated_dois, created_at, contract_version)"
        " VALUES ('run1', 'arxiv_sweep', '1', ?, 'text', '[]', ?, 'martes.brief/2')"
    )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(insert, ("a" * 64, CREATED))


def test_inbox_rows_round_trip_to_the_contract(database: Database) -> None:
    make_run(database)
    job = make_job()
    insert_inbox_job(database, job)

    assert read_inbox_job(database, "inbox:run1:1") == job
    assert read_inbox_jobs_for_run(database, "run1") == [job]
    assert read_inbox_job(database, "inbox:nosuch:1") is None


def test_an_inbox_row_refuses_an_unknown_run_and_a_duplicate_job_id(
    database: Database,
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        insert_inbox_job(database, make_job(fetch_run_id="nosuchrun"))
    make_run(database)
    insert_inbox_job(database, make_job())
    with pytest.raises(sqlite3.IntegrityError):
        insert_inbox_job(database, make_job())


def test_inbox_rows_are_append_only(database: Database) -> None:
    make_run(database)
    insert_inbox_job(database, make_job())
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("UPDATE inbox_job SET byte_length = 0 WHERE job_id = 'inbox:run1:1'")
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM inbox_job WHERE job_id = 'inbox:run1:1'")


def test_the_inbox_contract_version_is_pinned_verbatim(database: Database) -> None:
    make_run(database)
    # The pin is verbatim /2: a row spelling /1 (or any other token) is refused by the CHECK.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO inbox_job (job_id, doi, doi_verified_by, resolver, oa_status,"
            " license, oa_location_host, oa_location_scheme, oa_location_url,"
            " location_query_stripped, sha256, byte_length, digest_source, fetch_run_id,"
            " evidence_id, created_at, contract_version)"
            " VALUES ('inbox:run1:2', ?, 'crossref', 'unpaywall', 'gold', 'cc-by-4.0',"
            " 'example.org', 'https', 'https://example.org/paper.pdf', 0, ?, 1,"
            " 'oa_location', 'run1', 'cas:9f2c1e', ?, 'martes.inbox/1')",
            (DOI, "b" * 64, CREATED),
        )


def _raw_insert(database: Database, **over: Any) -> None:
    """Insert one inbox row by raw SQL, so the table CHECKs — not the contract — are exercised."""
    values: dict[str, Any] = {
        "job_id": "inbox:run1:3",
        "digest_source": "oa_location",
        "attested": None,
        "attested_by": None,
        "attested_at": None,
        "statement": None,
    }
    values.update(over)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO inbox_job (job_id, doi, doi_verified_by, resolver, oa_status,"
            " license, oa_location_host, oa_location_scheme, oa_location_url,"
            " location_query_stripped, sha256, byte_length, digest_source,"
            " operator_rights_attested, operator_rights_attested_by,"
            " operator_rights_attested_at, operator_rights_statement, fetch_run_id,"
            " evidence_id, created_at, contract_version)"
            " VALUES (?, ?, 'crossref', 'unpaywall', 'gold', 'cc-by-4.0', 'example.org',"
            " 'https', 'https://example.org/paper.pdf', 0, ?, 1, ?, ?, ?, ?, ?, 'run1',"
            " 'cas:9f2c1e', ?, 'martes.inbox/2')",
            (
                values["job_id"],
                DOI,
                "b" * 64,
                values["digest_source"],
                values["attested"],
                values["attested_by"],
                values["attested_at"],
                values["statement"],
                CREATED,
            ),
        )


def test_the_all_or_none_attestation_check_refuses_a_partial_row(database: Database) -> None:
    make_run(database)
    # A bare boolean with the other three NULL is the row the CHECK exists to refuse.
    with pytest.raises(sqlite3.IntegrityError):
        _raw_insert(database, digest_source="operator_local", attested=0)
    # The all-NULL operator_local row stays representable: admission precedes attestation.
    _raw_insert(database, job_id="inbox:run1:4", digest_source="operator_local")
    # A complete attestation is representable.
    _raw_insert(
        database,
        job_id="inbox:run1:5",
        digest_source="operator_local",
        attested=1,
        attested_by="operator-7",
        attested_at=CREATED,
        statement="licensed-copy-v1",
    )


def test_an_oa_location_row_cannot_carry_an_attestation(database: Database) -> None:
    make_run(database)
    with pytest.raises(sqlite3.IntegrityError):
        _raw_insert(
            database,
            digest_source="oa_location",
            attested=1,
            attested_by="operator-7",
            attested_at=CREATED,
            statement="licensed-copy-v1",
        )


def test_no_persisted_field_carries_provider_text(database: Database) -> None:
    brief_columns = [row[1] for row in database.query("PRAGMA table_info(brief)")]
    outcome_columns = [row[1] for row in database.query("PRAGMA table_info(brief_outcome)")]
    inbox_columns = [row[1] for row in database.query("PRAGMA table_info(inbox_job)")]

    assert tuple(brief_columns) == BRIEF_COLUMNS
    assert tuple(outcome_columns) == BRIEF_OUTCOME_COLUMNS
    assert tuple(inbox_columns) == INBOX_COLUMNS
    # No column is or holds a provider result {url, title, snippet}: the brief row has none,
    # the outcome row names only a closed reason pair, and the inbox row's only URL-shaped
    # column is the resolver's sanitised location (the frozen C1 whitelist field), never the
    # raw url, a title or a snippet.
    assert not {"url", "title", "snippet"} & set(brief_columns)
    assert not {"url", "title", "snippet"} & set(outcome_columns)
    assert not {"url", "title", "snippet"} & set(inbox_columns)
    # The brief row's only JSON column is the DOI array (tested as a JSON array of DOI
    # strings above); there is no object key anywhere in it for provider text to ride in.

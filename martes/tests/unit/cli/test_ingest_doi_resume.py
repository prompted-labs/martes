"""The DOI lane resumes a sourced publication's own inbox row instead of acquiring again.

The store's triggers never let a publication's identity columns move, so a re-run of a DOI whose
publication exists must use the row that publication was born with. A fresh acquisition would
write a new row and the pipeline would refuse `publication_identity_mismatch` (V15 hit exactly
that on the acceptance paper).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from martes.cli.ingest import _resume_job_id
from martes.contracts import Publication
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.graph.iri import publication_id_for_doi
from martes.state import (
    Database,
    RunStart,
    ensure_inbox_schema,
    ensure_publication_schema,
    ensure_runs,
    insert_inbox_job,
    prepare_data_directory,
    start_run,
    write_publication,
)

DOI = "10.1234/abc.def"
RUN = "run1"
TS = "2026-12-11T00:00:00.000Z"


def _database(tmp_path: Path) -> Database:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    ensure_runs(database)
    start_run(
        database,
        RunStart(
            run_id=RUN,
            mode="ingest",
            started_at=TS,
            request_byte_length=4,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )
    ensure_inbox_schema(database)
    ensure_publication_schema(database)
    return database


def _job(job_id: str, created_at: str) -> InboxJob:
    return InboxJob(
        job_id=job_id,
        doi=DOI,
        doi_verified_by="crossref",
        resolver="unpaywall",
        oa_status="gold",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        location_query_stripped=False,
        sha256="a" * 64,
        byte_length=32,
        digest_source="oa_location",
        fetch_run_id=RUN,
        evidence_id="ev-acquire-000000000001",
        created_at=created_at,
        contract_version="martes.inbox/2",
    )


def _publication(database: Database, *, inbox_job_id: str, state: str) -> Publication:
    committed = state == "committed"
    abandoned = state == "abandoned"
    row = Publication(
        publication_id=publication_id_for_doi(DOI),
        doi=DOI,
        inbox_job_id=inbox_job_id,
        pdf_sha256="a" * 64,
        parse_sha256="b" * 64 if committed else None,
        markdown_sha256="c" * 64 if committed else None,
        jsonld_sha256="d" * 64 if committed else None,
        ontology_version="ont-1" if committed else None,
        graph_iri=(
            f"https://martes.invalid/publication/{publication_id_for_doi(DOI)}"
            if committed
            else None
        ),
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state=state,
        failed_stage="parse" if abandoned else None,
        reason_code="parser_crashed" if abandoned else None,
        staged_at="2026-12-11T00:00:00Z",
        committed_at="2026-12-11T01:00:00Z" if committed else None,
    )
    write_publication(database, row)
    return row


def _config(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(data_dir=tmp_path / "data")


def test_no_row_and_no_publication_means_acquire(tmp_path: Path) -> None:
    database = _database(tmp_path)
    try:
        assert _resume_job_id(_config(tmp_path), DOI) is None
    finally:
        database.close()


def test_a_row_without_a_publication_resumes_the_newest_row(tmp_path: Path) -> None:
    database = _database(tmp_path)
    try:
        insert_inbox_job(database, _job("job_" + "a" * 32, "2026-12-08T00:00:00Z"))
        insert_inbox_job(database, _job("job_" + "b" * 32, "2026-12-09T00:00:00Z"))
        assert _resume_job_id(_config(tmp_path), DOI) == "job_" + "b" * 32
    finally:
        database.close()


def test_an_uncommitted_publication_resumes_its_own_row_not_a_newer_one(tmp_path: Path) -> None:
    database = _database(tmp_path)
    try:
        insert_inbox_job(database, _job("job_" + "a" * 32, "2026-12-08T00:00:00Z"))
        _publication(database, inbox_job_id="job_" + "a" * 32, state="abandoned")
        insert_inbox_job(database, _job("job_" + "b" * 32, "2026-12-09T00:00:00Z"))
        assert _resume_job_id(_config(tmp_path), DOI) == "job_" + "a" * 32
    finally:
        database.close()


def test_a_committed_publication_is_not_resumed(tmp_path: Path) -> None:
    database = _database(tmp_path)
    try:
        insert_inbox_job(database, _job("job_" + "a" * 32, "2026-12-08T00:00:00Z"))
        _publication(database, inbox_job_id="job_" + "a" * 32, state="committed")
        assert _resume_job_id(_config(tmp_path), DOI) is None
    finally:
        database.close()

"""The admission record completes a row's missing provider digests at the verification layer.

An inbox row carries no canonical title/abstract digests (F-49 keeps provider text out, and no
column records the digests), so a row-derived record cannot satisfy the title compare alone.
``_admission_record`` asks the verification layer for exactly those two digests and keeps the
row's own OA facts; a verification that yields no title leaves the record untouched.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from martes.acquire.engine import DoiVerification
from martes.audit.key import AuditKey
from martes.contracts import OaLocation
from martes.contracts._canonical import canonical_digest
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.orchestrate.ingest import DoiAdmission, _admission_record
from martes.state import (
    Database,
    RunStart,
    ensure_inbox_schema,
    ensure_runs,
    insert_inbox_job,
    prepare_data_directory,
    start_run,
)

DOI = "10.1234/abc.def"
RUN = "run1"
CREATED = "2026-12-08T00:00:00Z"
TS = "2026-12-11T00:00:00.000Z"
KEY = AuditKey("audit-key-for-admission-record-tests-0123456789")
TITLE = "A study of lithium iron phosphate cathodes"
ABSTRACT = "We measure a band gap and report a capacity retention"
TITLE_SHA = canonical_digest(TITLE)
ABSTRACT_SHA = canonical_digest(ABSTRACT)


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
            request_keyed_hash=KEY.keyed_hash(b"probe"),
            key_id=KEY.key_id,
        ),
    )
    ensure_inbox_schema(database)
    return database


def _row(database: Database) -> None:
    insert_inbox_job(
        database,
        InboxJob(
            job_id="job_" + "b" * 32,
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
            created_at=CREATED,
            contract_version="martes.inbox/2",
        ),
    )


def _verification(*, title_sha: str | None, abstract_sha: str | None) -> DoiVerification:
    return DoiVerification(
        doi=DOI,
        verified_by="crossref",
        oa_status="gold",
        resolver="unpaywall",
        location=OaLocation(url="https://example.org/paper.pdf", host="example.org"),
        title_sha256=title_sha,
        abstract_sha256=abstract_sha,
    )


def _record_for(database: Database, verification: DoiVerification) -> DoiAdmission:
    async def verify(doi: str) -> DoiVerification:
        assert doi == DOI
        return verification

    return asyncio.run(_admission_record(database, DOI, verify))


def test_a_rows_record_gains_the_verified_digests_and_keeps_its_oa_facts(tmp_path: Path) -> None:
    database = _database(tmp_path)
    _row(database)

    record = _record_for(database, _verification(title_sha=TITLE_SHA, abstract_sha=ABSTRACT_SHA))

    assert record.title_sha256 == TITLE_SHA and record.abstract_sha256 == ABSTRACT_SHA
    # The row's facts are the record's: the verification only supplied the digests.
    assert record.verified_by == "crossref" and record.oa_status == "gold"
    assert record.pdf_sha256 == "a" * 64


def test_a_verification_without_a_title_leaves_the_record_incomplete(tmp_path: Path) -> None:
    database = _database(tmp_path)
    _row(database)

    record = _record_for(database, _verification(title_sha=None, abstract_sha=None))

    assert record.title_sha256 is None and record.oa_status == "gold"


def test_without_a_row_the_verification_supplies_the_whole_record(tmp_path: Path) -> None:
    database = _database(tmp_path)

    record = _record_for(database, _verification(title_sha=TITLE_SHA, abstract_sha=ABSTRACT_SHA))

    assert record.title_sha256 == TITLE_SHA and record.verified_by == "crossref"
    assert record.pdf_sha256 is None  # nothing was fetched, so there is no byte identity

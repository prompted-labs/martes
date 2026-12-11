"""The ``ingest --doi`` lane (plan S-97; D1, D2, F-42).

The acquisition engine is the S-95 collaborator here: these tests drive the lane's own
decisions — the terminal disposition it records, the exit code each refusal maps to, the row it
writes, and the result it assembles. The engine's own behaviour is S-95's suite.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from martes.acquire import AcquirePolicyRefused, AcquireResolutionError, DoiVerification
from martes.config import ConfigInvalid
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.provider import OA_OPEN_STATUSES as PROVIDER_OPEN_STATUSES
from martes.contracts.provider import OaLocation
from martes.contracts.result_v2 import AcquisitionRow, MasterResultV2
from martes.orchestrate.ingest import (
    OA_OPEN_STATUSES,
    AdmissionOutcome,
    DoiAdmission,
    IngestServices,
    _record_from_verification,
    _write_admission_row,
    doi_admission,
    normalise_doi,
    run_ingest,
)
from martes.state import (
    RunStart,
    ensure_inbox_schema,
    ensure_runs,
    insert_inbox_job,
    read_inbox_job,
    read_inbox_jobs_for_run,
    read_run,
    start_run,
)

DOI = "10.1234/abc.def"
OTHER_DOI = "10.5555/xyz"
SHA = "a" * 64


class FakeAcquisition:
    """The C-09 collaborator, scripted: one row or one typed refusal per call."""

    def __init__(self, *, row: AcquisitionRow | None = None, error: BaseException | None = None):
        self.row = row
        self.error = error
        self.calls: list[str] = []

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        self.calls.append(doi)
        if self.error is not None:
            raise self.error
        assert self.row is not None
        return self.row

    async def verify_and_resolve(self, doi: str) -> Any:  # not exercised by the --doi lane
        raise NotImplementedError


def _services(world: Any, engine: FakeAcquisition) -> IngestServices:
    return IngestServices(database=world.database, audit=world.audit, key=world.key, acquire=engine)


def _acquired_row(doi: str = DOI) -> AcquisitionRow:
    return AcquisitionRow(
        doi=doi,
        state="inbox_job_created",
        doi_verified_by=["crossref", "openalex"],
        resolver="unpaywall",
        license="cc-by-4.0",
        oa_status="gold",
        sha256=SHA,
        byte_length=1024,
        evidence_id="ev-2026-0001",
        inbox_job_id="job-0001",
    )


def test_a_complete_ingest_writes_one_row_one_disposition_and_exit_zero(world: Any) -> None:
    engine = FakeAcquisition(row=_acquired_row())
    outcome = asyncio.run(
        run_ingest(DOI, config=world.config, services=_services(world, engine), run_id="ingest1")
    )

    assert outcome.exit_code == 0 and outcome.status == "complete"
    assert engine.calls == [DOI]
    # The result validates as martes.result/2 and carries the engine's one row.
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    assert result.mode == "ingest"
    assert [row.inbox_job_id for row in result.acquisition_rows or []] == ["job-0001"]
    # Exactly one disposition, and the gap list is empty (gaps are kinds, not DOI counts here).
    assert [(entry.doi, entry.state) for entry in result.coverage.pending_dois] == [
        (DOI, "inbox_job_created")
    ]
    assert result.coverage.gaps == []
    assert read_run(world.database, outcome.run_id).status == "complete"


def test_a_policy_refusal_exits_six_records_the_gap_and_writes_no_acquisition_row(
    world: Any,
) -> None:
    engine = FakeAcquisition(
        error=AcquirePolicyRefused(DOI, ("robots_disallowed", "egress_refused"))
    )
    outcome = asyncio.run(
        run_ingest(DOI, config=world.config, services=_services(world, engine), run_id="ingest1")
    )

    assert outcome.exit_code == 6 and outcome.status == "failed"
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    # The gap is the DOI's one disposition; no abstract_only state and no acquisition row.
    assert [(entry.doi, entry.state) for entry in result.coverage.pending_dois] == [
        (DOI, "gap(acquire_refused_by_policy)")
    ]
    assert [(gap.kind, gap.count) for gap in result.coverage.gaps] == [
        ("acquire_refused_by_policy", 1)
    ]
    assert result.acquisition_rows == []
    assert read_run(world.database, outcome.run_id).status == "failed"


def test_a_resolution_fault_maps_to_the_dependency_error_and_exit_three(world: Any) -> None:
    engine = FakeAcquisition(error=AcquireResolutionError("resolver_status_missing"))
    with pytest.raises(Exception) as caught:
        asyncio.run(
            run_ingest(
                DOI, config=world.config, services=_services(world, engine), run_id="ingest1"
            )
        )

    assert type(caught.value).__name__ == "DependencyUnavailable"
    assert caught.value.reason_code == "resolver_status_missing"  # type: ignore[attr-defined]
    row = read_run(world.database, "ingest1")
    assert row is not None and row.status == "failed" and row.exit_code == 3


def test_a_rejected_nomination_is_a_completed_run(world: Any) -> None:
    engine = FakeAcquisition(row=AcquisitionRow(doi=DOI, state="nomination_rejected"))
    outcome = asyncio.run(
        run_ingest(DOI, config=world.config, services=_services(world, engine), run_id="ingest1")
    )

    assert outcome.exit_code == 0 and outcome.state == "nomination_rejected"
    assert outcome.result.coverage.pending_dois[0].state == "nomination_rejected"


@pytest.mark.parametrize(
    "value",
    ["not-a-doi", "", "10.12/abc", "doi:10.1234/abc", "10.1234/abc def", None, 42],
)
def test_a_value_that_is_not_doi_shaped_is_refused_before_the_run(
    world: Any, value: object
) -> None:
    engine = FakeAcquisition(row=_acquired_row())
    with pytest.raises(ConfigInvalid) as caught:
        asyncio.run(
            run_ingest(
                value, config=world.config, services=_services(world, engine), run_id="ingest1"
            )
        )  # type: ignore[arg-type]

    assert caught.value.reason_code == "argument_not_doi"
    assert caught.value.exit_code == 6
    assert engine.calls == []
    ensure_runs(world.database)  # the refusal happened before the lane created anything
    assert read_run(world.database, "ingest1") is None


@pytest.mark.parametrize(
    ("value", "normalised"),
    [
        (DOI, DOI),
        ("  10.1234/abc.def  ", DOI),
        ("10.1234/ABC.DEF", "10.1234/abc.def"),
        ("10.1000/182", "10.1000/182"),
        ("10.1234/abc?x=1", "10.1234/abc?x=1"),
    ],
)
def test_the_normalised_form_is_the_contract_shape(value: str, normalised: str) -> None:
    assert normalise_doi(value) == normalised


def test_a_second_doi_is_not_accepted_by_the_lane(world: Any) -> None:
    # The lane takes one DOI; a caller cannot smuggle a second value through it.
    engine = FakeAcquisition(row=_acquired_row())
    asyncio.run(
        run_ingest(DOI, config=world.config, services=_services(world, engine), run_id="ingest1")
    )
    assert engine.calls == [DOI]
    assert OTHER_DOI not in engine.calls


def test_the_open_access_statuses_have_exactly_one_home() -> None:
    # The admission lane and the egress gate must read one constant, not two copies that drift
    # (plan amendment 12 §4): the name imported here is the very object contracts defines.
    assert OA_OPEN_STATUSES is PROVIDER_OPEN_STATUSES
    assert PROVIDER_OPEN_STATUSES == frozenset({"gold", "green", "hybrid", "bronze"})


def test_the_doi_record_carries_the_inbox_rows_content_digest_as_tier_zero(world: Any) -> None:
    # The row's sha256 is the bytes martes fetched; the admission holds it as tier 0 so a
    # byte-identical local copy can be admitted without a provider read (plan amendment 12 §2).
    ensure_inbox_schema(world.database)
    start_run(
        world.database,
        RunStart(
            run_id="run1",
            mode="ingest",
            started_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z",
            request_byte_length=16,
            request_keyed_hash=world.key.keyed_hash(b"a request the row never keeps"),
            key_id=world.key.key_id,
        ),
    )
    insert_inbox_job(
        world.database,
        InboxJob(
            job_id="job-run1-aaaaaaaaaaaaaaaa",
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
            sha256=SHA,
            byte_length=1234,
            digest_source="oa_location",
            fetch_run_id="run1",
            evidence_id="ev-acquire-aaaaaaaaaaaaaaaa",
            created_at="2026-12-07T00:00:00Z",
            contract_version="martes.inbox/2",
        ),
    )

    record = doi_admission(world.database, DOI)

    assert record is not None and record.pdf_sha256 == SHA
    assert record.title_sha256 is None  # the row carries no provider digest; absence is honest


# ---- the local admission's one inbox row (amendment 12 §3) -----------------------------------


def _start_run(world: Any, run_id: str = "run1") -> None:
    ensure_runs(world.database)
    ensure_inbox_schema(world.database)
    start_run(
        world.database,
        RunStart(
            run_id=run_id,
            mode="ingest",
            started_at="2026-12-07T00:00:00.000Z",
            request_byte_length=1,
            request_keyed_hash=world.key.keyed_hash(b"a"),
            key_id=world.key.key_id,
        ),
    )


def _full_record() -> DoiAdmission:
    return DoiAdmission(
        doi=DOI,
        verified_by="crossref",
        oa_status="gold",
        title_sha256="1" * 64,
        abstract_sha256="2" * 64,
        resolver="unpaywall",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        location_query_stripped=False,
    )


def test_a_local_admission_writes_one_operator_local_row(world: Any) -> None:
    _start_run(world)
    outcome = AdmissionOutcome(pdf_sha256="c" * 64, reason_code=None, byte_length=1234)

    job_id = _write_admission_row(
        world.database,
        doi=DOI,
        run_id="run1",
        record=_full_record(),
        outcome=outcome,
        operator_rights_attested_by="operator-7",
    )

    job = read_inbox_job(world.database, job_id)
    assert job is not None
    assert job.digest_source == "operator_local"  # written explicitly, never defaulted
    assert job.sha256 == "c" * 64 and job.byte_length == 1234
    assert job.job_id.startswith("job-admit-") and job.evidence_id.startswith("ev-admit-")
    assert job.resolver == "unpaywall" and job.license == "cc-by-4.0"
    assert job.operator_rights_attested is True
    assert job.operator_rights_attested_by == "operator-7"
    assert job.operator_rights_statement == "licensed-copy-v1"
    assert job.operator_rights_attested_at is not None
    assert read_inbox_jobs_for_run(world.database, "run1") == [job]


def test_a_local_admission_without_an_attestation_writes_an_all_null_row(world: Any) -> None:
    _start_run(world)
    outcome = AdmissionOutcome(pdf_sha256="d" * 64, reason_code=None, byte_length=1)

    job_id = _write_admission_row(
        world.database,
        doi=DOI,
        run_id="run1",
        record=_full_record(),
        outcome=outcome,
        operator_rights_attested_by=None,
    )

    job = read_inbox_job(world.database, job_id)
    assert job is not None
    assert job.digest_source == "operator_local"
    assert job.operator_rights_attested is None
    assert job.operator_rights_attested_by is None
    assert job.operator_rights_attested_at is None
    assert job.operator_rights_statement is None


def test_self_verification_maps_to_the_admission_facts() -> None:
    verification = DoiVerification(
        doi=DOI,
        verified_by="crossref",
        oa_status="gold",
        resolver="unpaywall",
        location=OaLocation(
            url="https://example.org/paper.pdf",
            host="example.org",
            license="cc-by-4.0",
        ),
        title_sha256="1" * 64,
        abstract_sha256="2" * 64,
    )

    record = _record_from_verification(verification)

    assert record.verified_by == "crossref" and record.oa_status == "gold"
    assert record.title_sha256 == "1" * 64 and record.abstract_sha256 == "2" * 64
    assert record.pdf_sha256 is None  # no row: tier 0 has no digest to compare
    assert record.oa_location is not None
    assert record.oa_location.url_without_query_or_fragment == "https://example.org/paper.pdf"
    assert record.resolver == "unpaywall" and record.license == "cc-by-4.0"


def test_a_verified_doi_without_an_advertised_location_has_no_honest_row() -> None:
    verification = DoiVerification(doi=DOI, verified_by="crossref", oa_status="gold")

    record = _record_from_verification(verification)

    # No location: the status is left unset so admission refuses oa_record_absent before the
    # file is touched, rather than fabricating the advertised-location columns (interop §6).
    assert record.verified_by == "crossref" and record.oa_status is None
    assert record.oa_location is None


def _inline_job(job_id: str, sha: str) -> InboxJob:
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
        sha256=sha,
        byte_length=1,
        digest_source="oa_location",
        fetch_run_id="run1",
        evidence_id="ev-acquire-" + sha[:16],
        created_at="2026-12-07T00:00:00Z",
        contract_version="martes.inbox/2",
    )


def test_the_newest_inbox_row_for_a_doi_breaks_a_same_second_tie_by_job_id(world: Any) -> None:
    _start_run(world)
    # Same created_at for both rows; the smaller job id is inserted first. Without the
    # ``, job_id DESC`` tiebreak the read returns the first-inserted (smaller) row.
    insert_inbox_job(world.database, _inline_job("job-run1-aaaaaaaaaaaaaaaa", "a" * 64))
    insert_inbox_job(world.database, _inline_job("job-run1-bbbbbbbbbbbbbbbb", "b" * 64))

    record = doi_admission(world.database, DOI)

    assert record is not None and record.pdf_sha256 == "b" * 64

"""The acquisition engine's terminal states over stub clients.

No wire: every state this file exercises is decided before any ``acquire``-zone fetch --
``nomination_rejected``, ``abstract_only``, the once-per-run guard, and the typed fault
paths. The fetch-exchange paths (CAS, the inbox row, the robots-refusal fallback) live in
``test_fetch.py`` on the loopback stub. Every identifier here is a synthetic canary.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import pytest
from egress_support import audit_writer

from martes.acquire import (
    AcquirePolicyRefused,
    AcquireResolutionError,
    AcquisitionEngine,
    arxiv_id_of,
    format_utc,
)
from martes.acquire.engine import _arxiv_location, sanitised_location
from martes.contracts.inbox_job import CONTRACT_ID, InboxJob, InboxOaLocation
from martes.contracts.provider import DoiRecord, OaLocation
from martes.contracts.result_v2 import AcquisitionRow
from martes.egress import load_package_policy
from martes.egress.errors import DependencyUnavailable
from martes.egress.services import OpenAlexWork, UnpaywallRecord
from martes.evidence.cas import ContentStore
from martes.state import (
    Database,
    RunStart,
    ensure_inbox_schema,
    ensure_runs,
    insert_inbox_job,
    prepare_data_directory,
    read_inbox_jobs_for_run,
    start_run,
)

# The egress helpers' path comes from this directory's conftest.py.

DOI: Final = "10.1234/s95.stub"
ARXIV_DOI: Final = "10.48550/arXiv.2106.12345"
RUN_ID: Final = "s95test1"
_HOST: Final = "location.stub.test"  # a synthetic location host; nothing is fetched here


def _now_ms() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"


def _location(url: str, *, license: str | None = None) -> OaLocation:
    return OaLocation(url=url, host=_HOST, license=license)


class StubCrossref:
    """Crossref answers in memory: ``None`` is the unknown-DOI outcome; a fault raises."""

    def __init__(
        self,
        *,
        record: DoiRecord | None,
        agency: str | None,
        calls: list[str],
        fault: Exception | None = None,
    ) -> None:
        self._record = record
        self._agency = agency
        self._fault = fault
        self.calls = calls

    async def work(self, doi: str) -> DoiRecord | None:
        self.calls.append("crossref.work")
        if self._fault is not None:
            raise self._fault
        return self._record

    async def agency(self, doi: str) -> str | None:
        self.calls.append("crossref.agency")
        return self._agency

    async def aclose(self) -> None: ...


class StubOpenAlex:
    """OpenAlex answers in memory (a work record, optionally carrying a location)."""

    def __init__(
        self, *, work: OpenAlexWork | None, calls: list[str], openalex_usd: float = 0.0
    ) -> None:
        self._work = work
        self.calls = calls
        self.openalex_usd = openalex_usd

    async def work(self, doi: str) -> OpenAlexWork | None:
        self.calls.append("openalex.work")
        return self._work

    async def aclose(self) -> None: ...


class StubUnpaywall:
    """Unpaywall answers in memory."""

    def __init__(self, *, record: UnpaywallRecord | None, calls: list[str]) -> None:
        self._record = record
        self.calls = calls

    async def work(self, doi: str) -> UnpaywallRecord | None:
        self.calls.append("unpaywall.work")
        return self._record

    async def aclose(self) -> None: ...


class StubArxiv:
    """arXiv answers in memory: the resolver-returned links the exchange would carry."""

    def __init__(self, *, links: Sequence[str] = (), calls: list[str]) -> None:
        self._links = tuple(links)
        self.calls = calls

    async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]:
        self.calls.append(f"arxiv.pdf_links:{ids[0]}")
        return self._links

    async def aclose(self) -> None: ...


async def _allow(_fetch: Any, _url: Any) -> None:
    """A permissive robots decision; the refusal machinery's tests live in ``test_fetch.py``."""


@pytest.fixture
def setup(tmp_path: Path) -> tuple[Database, ContentStore, Any, list[str]]:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    ensure_runs(database)
    start_run(
        database,
        RunStart(
            run_id=RUN_ID,
            mode="ingest",
            started_at=_now_ms(),
            request_byte_length=16,
            request_keyed_hash="0" * 64,
            key_id="0" * 16,
        ),
    )
    cas = ContentStore(directory)
    writer = audit_writer(database, tmp_path / "keys" / "audit.key", tmp_path / "data")
    return database, cas, writer, []


def _engine(
    setup: tuple[Database, ContentStore, Any, list[str]],
    *,
    crossref: DoiRecord | None,
    crossref_agency: str | None = "Crossref",
    crossref_fault: Exception | None = None,
    openalex: OpenAlexWork | None = None,
    openalex_usd: float = 0.0,
    unpaywall: UnpaywallRecord | None = None,
    arxiv_links: Sequence[str] = (),
) -> AcquisitionEngine:
    database, cas, writer, calls = setup
    return AcquisitionEngine(
        policy=load_package_policy(),
        audit=writer,
        robots=_allow,
        crossref=StubCrossref(
            record=crossref, agency=crossref_agency, calls=calls, fault=crossref_fault
        ),
        openalex=StubOpenAlex(work=openalex, calls=calls, openalex_usd=openalex_usd),
        unpaywall=StubUnpaywall(record=unpaywall, calls=calls),
        arxiv=StubArxiv(links=arxiv_links, calls=calls),
        cas=cas,
        database=database,
    )


def acquire(engine: AcquisitionEngine, doi: str = DOI) -> AcquisitionRow:
    return asyncio.run(engine.acquire(doi, run_id=RUN_ID))


def test_the_engine_reports_the_openalex_cost_its_client_accumulated(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    """S5 (v2 amendment §3.3): the engine delegates ``openalex_usd`` to its client.

    This is the middle link of the client -> engine -> research -> ``build_spend_used`` chain;
    ``tests/unit/egress`` pins the client's accumulation and ``tests/unit/orchestrate`` pins the
    run-level read.
    """
    engine = _engine(setup, crossref=None, openalex_usd=0.0042)
    assert engine.openalex_usd == pytest.approx(0.0042)


def test_the_arxiv_doi_form_yields_validated_arxiv_ids() -> None:
    assert arxiv_id_of(ARXIV_DOI) == "2106.12345"
    assert arxiv_id_of("10.48550/arxiv.hep-th/9901001") == "hep-th/9901001"
    assert arxiv_id_of("10.48550/arXiv.2106.12345v2") == "2106.12345v2"
    assert arxiv_id_of(DOI) is None  # not an arXiv DOI: arXiv is not a resolver for it
    assert arxiv_id_of("10.48550/arXiv.not-an-id") is None


def test_a_doi_in_neither_verifier_is_nomination_rejected(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    engine = _engine(setup, crossref=None, openalex=None)

    row = acquire(engine)

    _, cas, _, calls = setup
    assert "crossref.work" in calls and "openalex.work" in calls
    assert "crossref.agency" not in calls  # there is no verified work whose agency to check
    assert "unpaywall.work" not in calls  # a rejected nomination: no resolver is asked
    assert "arxiv.pdf_links" not in calls
    assert row.state == "nomination_rejected"
    assert row.doi == DOI
    assert row.doi_verified_by == [] and row.resolver is None and row.oa_status is None
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []
    assert not Path(cas.root).exists()  # no CAS object either


def test_a_no_location_doi_records_abstract_only(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    closed = UnpaywallRecord(is_oa=False, oa_status="closed", host_type=None, location=None)
    engine = _engine(setup, crossref=DoiRecord(doi=DOI, verified_by="crossref"), unpaywall=closed)

    row = acquire(engine)

    _, cas, _, calls = setup
    assert "arxiv.pdf_links" not in calls  # not an arXiv DOI: arXiv is never asked
    assert row.state == "abstract_only"  # no OA copy exists, explicitly recorded
    assert row.doi_verified_by == ["crossref"]
    assert row.resolver is None  # no location was used
    assert row.license is None and row.oa_status == "closed"
    assert row.sha256 is None and row.inbox_job_id is None  # never CAS- or inbox-shaped
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []
    assert not Path(cas.root).exists()


def test_the_openalex_record_is_reused_for_resolution(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    work = OpenAlexWork(
        record=DoiRecord(doi=DOI, verified_by="openalex", oa_status="green"), location=None
    )
    engine = _engine(
        setup, crossref=DoiRecord(doi=DOI, verified_by="crossref"), openalex=work, unpaywall=None
    )

    row = acquire(engine)

    _, _, _, calls = setup
    assert "openalex.work" in calls and "unpaywall.work" in calls  # each resolver asked once
    assert row.state == "abstract_only"
    assert row.doi_verified_by == ["crossref", "openalex"]
    assert row.oa_status == "green"  # captured from the OpenAlex record


def test_a_known_agency_is_required_behind_a_known_work(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    engine = _engine(
        setup,
        crossref=DoiRecord(doi=DOI, verified_by="crossref"),
        openalex=None,
        crossref_agency=None,  # the agency route answers unknown-DOI behind a known work
    )

    with pytest.raises(DependencyUnavailable):
        acquire(engine)

    _, _, _, calls = setup
    assert "unpaywall.work" not in calls  # the check failed closed before any resolver


def test_a_location_without_an_oa_status_cannot_be_recorded(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    unpaywall = UnpaywallRecord(
        is_oa=True,
        oa_status=None,
        host_type="repository",
        location=_location(f"https://{_HOST}/d.pdf"),
    )
    engine = _engine(
        setup, crossref=DoiRecord(doi=DOI, verified_by="crossref"), unpaywall=unpaywall
    )

    with pytest.raises(AcquireResolutionError) as caught:
        acquire(engine)

    assert caught.value.reason_code == "resolver_status_missing"
    _, cas, _, calls = setup
    assert "arxiv.pdf_links" not in calls
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []
    assert not Path(cas.root).exists()  # never fetched, never half-recorded


def test_a_second_acquisition_for_a_recorded_doi_is_refused(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    database, cas, writer, _ = setup
    ensure_inbox_schema(database)
    insert_inbox_job(
        database,
        InboxJob(
            job_id=f"job-{RUN_ID}-seeded",
            doi=DOI,
            doi_verified_by="crossref",
            resolver="unpaywall",
            oa_status="green",
            license=None,
            oa_location=InboxOaLocation(
                host=_HOST, scheme="https", url_without_query_or_fragment=f"https://{_HOST}/d.pdf"
            ),
            location_query_stripped=False,
            sha256="1" * 64,
            byte_length=4,
            digest_source="oa_location",
            fetch_run_id=RUN_ID,
            evidence_id="ev-acquire-seeded",
            created_at=format_utc(0),
            contract_version=CONTRACT_ID,
        ),
    )
    del cas, writer
    engine = _engine(setup, crossref=DoiRecord(doi=DOI, verified_by="crossref"))

    with pytest.raises(AcquireResolutionError) as caught:
        acquire(engine)

    assert caught.value.reason_code == "inbox_row_exists"
    _, _, _, calls = setup
    assert "unpaywall.work" not in calls  # refused before any fetch
    assert len(read_inbox_jobs_for_run(database, RUN_ID)) == 1  # the recorded row stands


def test_a_crossref_fault_propagates_as_the_typed_dependency_error(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    engine = _engine(setup, crossref=None, crossref_fault=DependencyUnavailable("crossref"))

    with pytest.raises(DependencyUnavailable) as caught:
        acquire(engine)

    _, _, _, calls = setup
    assert caught.value.service == "crossref"
    assert "openalex.work" not in calls  # a fault surfaces before the second verifier
    assert "unpaywall.work" not in calls
    assert not isinstance(caught.value, AcquirePolicyRefused)


def test_the_typed_policy_refusal_carries_only_closed_facts() -> None:
    """The typed-refusal shape, pinned where the wire tests exercise the machinery: the
    typed refusal names the DOI and the transport's closed reason codes -- a DOI whose every
    legal copy was refused becomes ``gap(acquire_refused_by_policy)``, never
    ``abstract_only`` -- and its message is fixed text with no URL, path or provider text."""
    refusal = AcquirePolicyRefused(DOI, ("robots_disallowed", "robots_disallowed"))
    assert refusal.reason_code == "acquire_refused_by_policy"
    assert refusal.doi == DOI
    assert refusal.reason_codes == ("robots_disallowed", "robots_disallowed")
    assert str(refusal) == "every resolver-returned location was refused by policy"


def test_arxiv_location_accepts_a_https_link_and_lowercases_the_host() -> None:
    location = _arxiv_location("https://ARXIV.Example.Test/x?q=1")
    assert location.url == "https://ARXIV.Example.Test/x?q=1"  # the returned URL, unrewritten
    assert location.host == "arxiv.example.test"  # lowered from the link itself


@pytest.mark.parametrize(
    "url",
    [
        "ftp://host/x",  # a scheme the zone does not admit
        "http://",  # no host
        "http://user:pw@host/x",  # userinfo is refused
        "http://[::1",  # the parser rejects it -> the typed fault, never InvalidURL
    ],
)
def test_arxiv_location_refuses_an_unusable_link(url: str) -> None:
    with pytest.raises(DependencyUnavailable) as caught:
        _arxiv_location(url)
    assert caught.value.service == "arxiv"
    assert caught.value.reason_code == "dependency_response_invalid"


def testsanitised_location_strips_query_and_fragment_and_flags_the_drop() -> None:
    location, dropped_query = sanitised_location(_location("https://LOCATION.STUB.TEST/x?q=1#f"))
    assert location == InboxOaLocation(
        host=_HOST,
        scheme="https",
        url_without_query_or_fragment="https://location.stub.test/x",
    )
    assert dropped_query is True


def testsanitised_location_keeps_http_and_flags_no_query() -> None:
    location, dropped_query = sanitised_location(_location("http://LOCATION.STUB.TEST/path"))
    assert location == InboxOaLocation(
        host=_HOST,
        scheme="http",
        url_without_query_or_fragment="http://location.stub.test/path",
    )
    assert dropped_query is False


def testsanitised_location_refuses_a_non_http_scheme() -> None:
    # ``OaLocation.url`` is a ``CitationUrl`` (http/https only), so this branch is reachable
    # only past validation; ``model_construct`` reaches the helper's own fail-closed arm.
    ftp = OaLocation.model_construct(url="ftp://host/x", host=_HOST, license=None)
    with pytest.raises(DependencyUnavailable) as caught:
        sanitised_location(ftp)
    assert caught.value.service == "acquire"
    assert caught.value.reason_code == "dependency_response_invalid"


def testsanitised_location_fails_closed_when_the_parser_rejects_the_url() -> None:
    """The one disclosed change: an ``OaLocation.url`` the parser rejects is the acquire
    zone's ``dependency_response_invalid``, never a raw ``httpx2.InvalidURL`` escaping C-04.
    The edge is unreachable through product code -- both constructors parse before building
    an ``OaLocation`` -- but the contract itself admits this value, so it is pinned here
    rather than left to a future third constructor."""
    with pytest.raises(DependencyUnavailable) as caught:
        sanitised_location(_location("http://[::1"))
    assert caught.value.service == "acquire"
    assert caught.value.reason_code == "dependency_response_invalid"

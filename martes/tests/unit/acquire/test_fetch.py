"""The ``acquire``-zone fetch paths of the acquisition engine on the wire.

Loopback only, through the ``egress_tls`` seam (one ``route_wire`` per test): the verify and
resolve services are stubbed clients (their exchanges are ``test_services_m2``'s subject),
the fetch is the real ``EgressTransport`` under an ``AcquireZone`` with the real robots
decision, and every scripted body is martes-authored and canary-marked -- never a captured
provider response, and no live provider is called.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import pytest
from egress_support import audit_writer, denials
from egress_tls import (
    ADDRESS,
    ALT_ADDRESS,
    ALT_HOST,
    HOST,
    Answer,
    StubServer,
    make_certificate,
    route_wire,
)

from martes.acquire import AcquireFetch, AcquirePolicyRefused, AcquisitionEngine
from martes.contracts.provider import DoiRecord, OaLocation
from martes.egress import RobotsDecision, load_package_policy
from martes.egress.errors import DependencyUnavailable, EgressRefused
from martes.egress.services import OpenAlexWork, UnpaywallRecord
from martes.evidence.cas import ContentStore
from martes.obs import run_scope
from martes.state import (
    Database,
    RunStart,
    ensure_runs,
    prepare_data_directory,
    read_inbox_jobs_for_run,
    start_run,
)

# The egress helpers' path comes from this directory's conftest.py.

DOI: Final = "10.1234/s95.stub"
ARXIV_DOI: Final = "10.48550/arXiv.2106.12345"
ARXIV_ID: Final = "2106.12345"
RUN_ID: Final = "s95test1"
HOST_URL: Final = f"https://{HOST}/doc.pdf?download=1"  # the unpaywall location, query and all
ALT_URL: Final = f"https://{ALT_HOST}/doc2?q=1"  # the openalex location, query and all
ARXIV_URL: Final = f"https://{HOST}/pdf/{ARXIV_ID}v1"  # the arXiv entry's ``title="pdf"`` link
PDF: Final = b"%PDF-1.7 stub canary bytes"
PDF_ALT: Final = b"%PDF-1.7 stub canary bytes (the openalex location)"
ALL_DISALLOWED: Final = b"User-agent: *\nDisallow: /*\n"
NO_RULES: Final = b""

_ADDRESSES: Final = {HOST: ADDRESS, ALT_HOST: ALT_ADDRESS}


def _resolver(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Pin the two ``.test`` hosts to their global literals; record every lookup."""
    calls: list[str] = []

    async def resolve(host: str, port: int, *, service: str) -> tuple[Any, ...]:
        calls.append(host)
        address = _ADDRESSES.get(host)
        if address is None:
            raise DependencyUnavailable(service, "dns_lookup_failed")
        return (ipaddress.ip_address(address),)

    monkeypatch.setattr("martes.egress.transport.resolve", resolve)
    return calls


async def _allow(_fetch: Any, _url: Any) -> None:
    """A permissive robots decision for the tests that pin other behaviour."""


def _robots() -> RobotsDecision:
    """The real robots decision (no machine budget) against the loopback robots answers."""
    return RobotsDecision(max_wait_seconds=0.6)


def _now_ms() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"


def _unpaywall_location(
    *, url: str = HOST_URL, license: str | None = "cc-by-4.0"
) -> UnpaywallRecord:
    return UnpaywallRecord(
        is_oa=True,
        oa_status="green",
        host_type="repository",
        location=OaLocation(url=url, host=HOST, license=license),
    )


def _openalex_record(*, doi: str = DOI, location: OaLocation | None) -> OpenAlexWork:
    return OpenAlexWork(
        record=DoiRecord(doi=doi, verified_by="openalex", oa_status="green"),
        location=location,
    )


class Stubs:
    """The four service clients as in-memory answers; the fetch is the only real exchange."""

    def __init__(
        self,
        *,
        doi: str = DOI,
        crossref: bool = True,
        openalex: OpenAlexWork | None = None,
        unpaywall: UnpaywallRecord | None = None,
        arxiv_links: tuple[str, ...] = (),
    ) -> None:
        self.doi = doi
        self.crossref = crossref
        self.openalex = openalex
        self.unpaywall = unpaywall
        self.arxiv_links = arxiv_links


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, ...]:
    return make_certificate(tmp_path_factory.mktemp("acquire_tls"), [HOST, ALT_HOST])


@pytest.fixture
def setup(tmp_path: Path) -> tuple[Database, ContentStore, Any]:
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
    audit = audit_writer(database, tmp_path / "keys" / "audit.key", tmp_path / "data")
    return database, cas, audit


def _engine(
    setup: tuple[Database, ContentStore, Any], stubs: Stubs, *, robots: Any = _allow
) -> AcquisitionEngine:
    database, cas, audit = setup

    class StubCrossref:
        async def work(self, doi: str) -> DoiRecord | None:
            return DoiRecord(doi=stubs.doi, verified_by="crossref") if stubs.crossref else None

        async def agency(self, doi: str) -> str | None:
            return "Crossref" if stubs.crossref else None

        async def aclose(self) -> None: ...

    class StubOpenAlex:
        openalex_usd = 0.0

        async def work(self, doi: str) -> OpenAlexWork | None:
            return stubs.openalex

        async def aclose(self) -> None: ...

    class StubUnpaywall:
        async def work(self, doi: str) -> UnpaywallRecord | None:
            return stubs.unpaywall

        async def aclose(self) -> None: ...

    class StubArxiv:
        async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]:
            return stubs.arxiv_links

        async def aclose(self) -> None: ...

    return AcquisitionEngine(
        policy=load_package_policy(),
        audit=audit,
        robots=robots,
        crossref=StubCrossref(),
        openalex=StubOpenAlex(),
        unpaywall=StubUnpaywall(),
        arxiv=StubArxiv(),
        cas=cas,
        database=database,
    )


# --------------------------------------------------------------------------- acquired


def test_a_known_oa_doi_writes_exactly_one_cas_object_and_one_inbox_row(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, cas, _ = setup

    async def main() -> tuple[Any, bytes, int, list[bytes]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, PDF)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            engine = _engine(setup, Stubs(unpaywall=_unpaywall_location()))
            row = await engine.acquire(DOI, run_id=RUN_ID)
            assert row.sha256 is not None
            stored = cas.get(row.sha256)
            return row, stored, server.connections, server.requests

    with run_scope(RUN_ID):
        row, stored, connections, requests = asyncio.run(main())
    assert row.state == "inbox_job_created"
    assert row.doi == DOI and row.resolver == "unpaywall"
    assert row.doi_verified_by == ["crossref"]  # the Crossref work is 2xx, agency checked
    assert row.oa_status == "green" and row.license == "cc-by-4.0"
    assert row.byte_length == len(PDF) and stored == PDF  # the CAS object is the fetched bytes
    assert row.inbox_job_id is not None and row.evidence_id is not None

    rows = read_inbox_jobs_for_run(database, RUN_ID)
    assert len(rows) == 1  # exactly one inbox row for the acquired DOI
    job = rows[0]
    assert job.job_id == row.inbox_job_id == f"job-{RUN_ID}-{row.sha256[:16]}"
    assert job.evidence_id == row.evidence_id == f"ev-acquire-{row.sha256[:16]}"
    assert job.sha256 == row.sha256 and job.byte_length == len(PDF)
    assert job.fetch_run_id == RUN_ID and job.contract_version == "martes.inbox/2"
    assert job.digest_source == "oa_location"  # the bytes were fetched from the location
    assert job.doi == DOI and job.doi_verified_by == "crossref"
    assert job.resolver == "unpaywall" and job.oa_status == "green" and job.license == "cc-by-4.0"
    assert job.oa_location.host == HOST and job.oa_location.scheme == "https"
    assert job.oa_location.url_without_query_or_fragment == f"https://{HOST}/doc.pdf"
    assert job.location_query_stripped is True  # the resolver URL's query was dropped here
    assert len(job.created_at) == 20 and job.created_at.endswith("Z")
    assert denials(database) == []  # nothing was refused on this path
    assert connections == 1 and b"GET /doc.pdf?download=1" in requests[0]


def test_a_null_licence_is_explicit(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, _, _ = setup

    async def main() -> Any:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, PDF)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            engine = _engine(setup, Stubs(unpaywall=_unpaywall_location(license=None)))
            return await engine.acquire(DOI, run_id=RUN_ID)

    with run_scope(RUN_ID):
        row = asyncio.run(main())
    assert row.state == "inbox_job_created"
    assert row.license is None  # a captured explicit null, not a missing record
    job = read_inbox_jobs_for_run(database, RUN_ID)[0]
    assert job.license is None


# --------------------------------------------------------------------------- the fallback


def test_a_refused_location_falls_through_to_the_next_resolver_location(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, _, _ = setup

    async def main() -> tuple[Any, int, list[bytes], list[bytes]]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, ALL_DISALLOWED)], certificate=certificate
        ) as refused_host:
            async with StubServer(
                [Answer(200, NO_RULES), Answer(200, PDF_ALT)], certificate=certificate
            ) as open_host:
                route_wire(
                    monkeypatch,
                    {(ADDRESS, 443): refused_host.port, (ALT_ADDRESS, 443): open_host.port},
                    trust=certificate[2],
                )
                engine = _engine(
                    setup,
                    Stubs(
                        unpaywall=_unpaywall_location(),
                        openalex=_openalex_record(location=_alt_location()),
                    ),
                    robots=_robots(),
                )
                row = await engine.acquire(DOI, run_id=RUN_ID)
                return (
                    row,
                    refused_host.connections,
                    refused_host.requests,
                    open_host.requests,
                )

    with run_scope(RUN_ID):
        (
            row,
            refused_connections,
            refused_requests,
            open_requests,
        ) = asyncio.run(main())
    assert row.state == "inbox_job_created"  # the second resolver's location was fetched
    assert row.resolver == "openalex" and row.license == "cc0-1.0"
    assert row.oa_status == "green"
    job = read_inbox_jobs_for_run(database, RUN_ID)[0]
    assert job.oa_location.host == ALT_HOST
    assert job.oa_location.url_without_query_or_fragment == f"https://{ALT_HOST}/doc2"
    assert job.location_query_stripped is True
    # the first location was refused by robots -- skipped, never recorded abstract_only:
    assert refused_connections == 1 and b"GET /robots.txt" in refused_requests[0]
    assert len(open_requests) == 2  # the open host's robots.txt, then the target
    assert denials(database) == [
        {"zone": "acquire", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]
    assert len(read_inbox_jobs_for_run(database, RUN_ID)) == 1


def _alt_location() -> OaLocation:
    return OaLocation(url=ALT_URL, host=ALT_HOST, license="cc0-1.0")


def test_every_location_refused_is_the_typed_policy_refusal(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, cas, _ = setup

    async def main() -> tuple[str, str, tuple[str, ...], int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, ALL_DISALLOWED)], certificate=certificate) as first:
            async with StubServer([Answer(200, ALL_DISALLOWED)], certificate=certificate) as second:
                route_wire(
                    monkeypatch,
                    {(ADDRESS, 443): first.port, (ALT_ADDRESS, 443): second.port},
                    trust=certificate[2],
                )
                engine = _engine(
                    setup,
                    Stubs(
                        unpaywall=_unpaywall_location(),
                        openalex=_openalex_record(location=_alt_location()),
                    ),
                    robots=_robots(),
                )
                with pytest.raises(AcquirePolicyRefused) as caught:
                    await engine.acquire(DOI, run_id=RUN_ID)
                refusal = caught.value
                assert refusal.doi == DOI
                return (
                    refusal.reason_code,
                    str(refusal),
                    refusal.reason_codes,
                    (first.connections + second.connections),
                )

    with run_scope(RUN_ID):
        reason_code, message, codes, connections = asyncio.run(main())
    assert reason_code == "acquire_refused_by_policy"
    assert message == "every resolver-returned location was refused by policy"  # fixed text
    assert codes == ("robots_disallowed", "robots_disallowed")
    assert connections == 2  # each host saw only its robots.txt: no target was ever fetched
    assert read_inbox_jobs_for_run(database, RUN_ID) == []  # no inbox job
    assert not Path(cas.root).exists()  # no CAS object
    # and no abstract_only row exists either -- the gap is this DOI's terminal state:
    assert denials(database) == [
        {"zone": "acquire", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"},
        {"zone": "acquire", "host_or_endpoint_id": ALT_HOST, "reason_code": "robots_disallowed"},
    ]


# --------------------------------------------------------------------------- the zone seam


def test_a_non_resolver_url_is_refused_before_any_connect(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[str, str, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, PDF)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            fetch = AcquireFetch(
                DOI,
                frozenset({HOST_URL}),
                policy=load_package_policy(),
                audit=setup[2],
                robots=_allow,
            )
            refused, zone = "", ""
            try:
                await fetch.fetch(f"https://{HOST}/other.pdf")
            except EgressRefused as caught:
                refused, zone = caught.reason_code, caught.zone
            await fetch.aclose()
            return refused, zone, server.connections

    with run_scope(RUN_ID):
        refused, zone, connections = asyncio.run(main())
    assert (refused, zone) == ("url_not_resolver_returned", "acquire")
    assert connections == 0  # refused before any connect


# --------------------------------------------------------------------------- arXiv resolver


def test_an_arxiv_form_doi_resolves_through_the_arxiv_client(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, cas, _ = setup

    async def main() -> tuple[Any, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, PDF)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            engine = _engine(
                setup,
                Stubs(
                    doi=ARXIV_DOI,
                    openalex=_openalex_record(doi=ARXIV_DOI, location=None),  # record, no copy
                    unpaywall=None,
                    arxiv_links=(ARXIV_URL,),
                ),
            )
            row = await engine.acquire(ARXIV_DOI, run_id=RUN_ID)
            return row, server.connections

    with run_scope(RUN_ID):
        row, connections = asyncio.run(main())
    assert row.state == "inbox_job_created"
    assert row.doi == ARXIV_DOI and row.resolver == "arxiv"
    assert row.license is None  # an explicit null: the arXiv answer carries no license field
    assert row.oa_status == "green"  # captured from the openalex record, asked in order
    assert connections == 1
    job = read_inbox_jobs_for_run(database, RUN_ID)[0]
    assert job.resolver == "arxiv" and job.oa_location.host == HOST
    assert cas.get(job.sha256) == PDF


# --------------------------------------------------------------------------- fetch faults


def test_a_location_that_answers_a_non_2xx_status_is_a_fault_not_a_skip(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, cas, _ = setup

    async def main() -> tuple[list[str], int]:
        lookups = _resolver(monkeypatch)
        async with StubServer([Answer(404, b"")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            engine = _engine(
                setup,
                Stubs(
                    unpaywall=_unpaywall_location(),
                    openalex=_openalex_record(location=_alt_location()),
                ),
                robots=_robots(),
            )
            with pytest.raises(DependencyUnavailable):
                await engine.acquire(DOI, run_id=RUN_ID)
            return lookups, server.connections

    with run_scope(RUN_ID):
        lookups, connections = asyncio.run(main())
    assert lookups == [HOST]  # only the dead location was attempted; no silent fall-through
    assert connections == 1
    assert read_inbox_jobs_for_run(database, RUN_ID) == []
    assert not Path(cas.root).exists()

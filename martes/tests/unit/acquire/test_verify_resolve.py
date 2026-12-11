"""The non-fetching verify-and-resolve path.

Loopback only, and the point is the negative: a recording ``StubServer`` is bound at the DOI's
advertised location host and would answer a PDF if the engine fetched one. ``verify_and_resolve``
must leave it untouched -- zero requests is the assertion, not a reading of the code. Every stub
value is martes-authored; no live provider is called.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import pytest
from egress_support import audit_writer
from egress_tls import ADDRESS, HOST, Answer, StubServer, make_certificate, route_wire

from martes.acquire import AcquisitionEngine, DoiVerification
from martes.contracts._canonical import canonical_digest
from martes.contracts.provider import DoiRecord, OaLocation
from martes.egress import load_package_policy
from martes.egress.services import OpenAlexWork, UnpaywallRecord
from martes.evidence.cas import ContentStore
from martes.state import (
    Database,
    RunStart,
    ensure_runs,
    prepare_data_directory,
    read_inbox_jobs_for_run,
    start_run,
)

# The egress helpers' path comes from this directory's conftest.py.

DOI: Final = "10.1234/s29.stub"
RUN_ID: Final = "s29verify1"
LOCATION_URL: Final = f"https://{HOST}/paper.pdf"
TITLE: Final = "provider title text canary"
ABSTRACT: Final = "<jats:p>provider abstract text canary</jats:p>"
PDF: Final = b"%PDF-1.7 a fetched body this path must never ask for"


def _now_ms() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"


def _resolver(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Pin the location host to its global literal; record every lookup."""

    async def resolve(host: str, port: int, *, service: str) -> tuple[Any, ...]:
        calls.append(host)
        return (ipaddress.ip_address(ADDRESS),)

    calls: list[str] = []
    monkeypatch.setattr("martes.egress.transport.resolve", resolve)
    return calls


class StubCrossref:
    def __init__(self, record: DoiRecord | None, calls: list[str]) -> None:
        self._record = record
        self.calls = calls

    async def work(self, doi: str) -> DoiRecord | None:
        self.calls.append("crossref.work")
        return self._record

    async def agency(self, doi: str) -> str | None:
        self.calls.append("crossref.agency")
        return "Crossref" if self._record is not None else None

    async def aclose(self) -> None: ...


class StubOpenAlex:
    openalex_usd = 0.0

    def __init__(self, work: OpenAlexWork | None, calls: list[str]) -> None:
        self._work = work
        self.calls = calls

    async def work(self, doi: str) -> OpenAlexWork | None:
        self.calls.append("openalex.work")
        return self._work

    async def aclose(self) -> None: ...


class StubUnpaywall:
    def __init__(self, record: UnpaywallRecord | None, calls: list[str]) -> None:
        self._record = record
        self.calls = calls

    async def work(self, doi: str) -> UnpaywallRecord | None:
        self.calls.append("unpaywall.work")
        return self._record

    async def aclose(self) -> None: ...


class StubArxiv:
    def __init__(self, links: Sequence[str], calls: list[str]) -> None:
        self._links = tuple(links)
        self.calls = calls

    async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]:
        self.calls.append("arxiv.pdf_links")
        return self._links

    async def aclose(self) -> None: ...


async def _allow(_fetch: Any, _url: Any) -> None:
    """A permissive robots decision; this path never reaches the robots hook."""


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
    audit = audit_writer(database, tmp_path / "keys" / "audit.key", tmp_path / "data")
    return database, cas, audit, []


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, ...]:
    return make_certificate(tmp_path_factory.mktemp("s29-certificates"), [HOST])


def _engine(
    setup: tuple[Database, ContentStore, Any, list[str]],
    *,
    crossref: DoiRecord | None,
    openalex: OpenAlexWork | None = None,
    unpaywall: UnpaywallRecord | None = None,
    arxiv_links: Sequence[str] = (),
) -> tuple[AcquisitionEngine, list[str]]:
    database, cas, audit, calls = setup
    engine = AcquisitionEngine(
        policy=load_package_policy(),
        audit=audit,
        robots=_allow,
        crossref=StubCrossref(crossref, calls),
        openalex=StubOpenAlex(openalex, calls),
        unpaywall=StubUnpaywall(unpaywall, calls),
        arxiv=StubArxiv(arxiv_links, calls),
        cas=cas,
        database=database,
    )
    return engine, calls


def _crossref_record() -> DoiRecord:
    return DoiRecord(
        doi=DOI,
        verified_by="crossref",
        title_sha256=canonical_digest(TITLE),
        abstract_sha256=canonical_digest(ABSTRACT),
    )


def _unpaywall_location() -> UnpaywallRecord:
    return UnpaywallRecord(
        is_oa=True,
        oa_status="green",
        host_type="repository",
        location=OaLocation(url=LOCATION_URL, host=HOST, license="cc-by-4.0"),
    )


def test_the_advertised_location_is_never_called(
    setup: tuple[Database, ContentStore, Any, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    database, cas, _, _ = setup

    async def main() -> tuple[DoiVerification, int, list[bytes]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, PDF)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            engine, _calls = _engine(
                setup, crossref=_crossref_record(), unpaywall=_unpaywall_location()
            )
            result = await engine.verify_and_resolve(DOI)
            return result, server.connections, list(server.requests)

    result, connections, requests = asyncio.run(main())

    assert result.verified and result.verified_by == "crossref"
    assert result.title_sha256 == canonical_digest(TITLE)
    assert result.abstract_sha256 == canonical_digest(ABSTRACT)
    assert result.oa_status == "green"
    assert result.resolver == "unpaywall" and result.location is not None
    assert result.location.url == LOCATION_URL
    # The criterion: zero call to the OA file location, and no content written.
    assert connections == 0 and requests == []
    assert read_inbox_jobs_for_run(database, RUN_ID) == []
    assert not Path(cas.root).exists()


def test_an_unknown_doi_is_unverified_and_no_resolver_is_asked(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    engine, calls = _engine(setup, crossref=None)

    result = asyncio.run(engine.verify_and_resolve(DOI))

    assert result.verified is False and result.verified_by is None
    assert result.title_sha256 is None and result.abstract_sha256 is None
    assert "unpaywall.work" not in calls  # a rejected nomination asks no resolver
    assert "arxiv.pdf_links" not in calls


def test_an_openalex_record_without_digests_carries_none(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    work = OpenAlexWork(
        record=DoiRecord(doi=DOI, verified_by="openalex", oa_status="green"), location=None
    )
    engine, _calls = _engine(setup, crossref=None, openalex=work)

    result = asyncio.run(engine.verify_and_resolve(DOI))

    assert result.verified_by == "openalex"
    assert result.oa_status == "green"
    # Neither provider carried a digest; absence is honest, never invented.
    assert result.title_sha256 is None and result.abstract_sha256 is None


def test_an_openalex_only_verification_carries_its_own_digests(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    """Crossref absent: the OpenAlex record's canonical digests are used."""
    work = OpenAlexWork(
        record=DoiRecord(
            doi=DOI,
            verified_by="openalex",
            oa_status="green",
            title_sha256=canonical_digest(TITLE),
            abstract_sha256=canonical_digest(ABSTRACT),
        ),
        location=None,
    )
    engine, _calls = _engine(setup, crossref=None, openalex=work)

    result = asyncio.run(engine.verify_and_resolve(DOI))

    assert result.title_sha256 == canonical_digest(TITLE)
    assert result.abstract_sha256 == canonical_digest(ABSTRACT)


def test_the_returned_facts_carry_digests_and_no_provider_text(
    setup: tuple[Database, ContentStore, Any, list[str]],
) -> None:
    engine, _calls = _engine(setup, crossref=_crossref_record(), unpaywall=_unpaywall_location())

    result = asyncio.run(engine.verify_and_resolve(DOI))

    rendered = repr(result)
    assert TITLE not in rendered and "canary" not in rendered
    assert canonical_digest(TITLE) in rendered

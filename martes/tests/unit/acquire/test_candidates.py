"""The widened resolver candidate surface (S58; G2 amendment 20 §2 and §6).

Offline throughout: the two record adapters are driven over the loopback TLS stub with a
synthetic provider body (never a captured response, never a live provider), and the
``acquire``-zone exchange is a fake installed over ``martes.acquire.engine.AcquireFetch``. No
socket leaves the machine and nothing is billed.

The frozen line these tests hold: ``pdf_url`` orders candidates; it never excuses a check. A
provider-labelled PDF whose bytes are HTML is refused at the door and the next candidate is
tried (W8).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

import pytest
from egress_support import audit_writer
from egress_tls import ADDRESS, Answer, StubServer, make_certificate, overlay, route_wire, rule

from martes.acquire import AcquireContentRefused, AcquisitionEngine
from martes.contracts.provider import DoiRecord, OaLocation
from martes.egress import load_package_policy
from martes.egress.services import (
    OpenAlexClient,
    OpenAlexWork,
    UnpaywallClient,
    UnpaywallRecord,
)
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

DOI: Final = "10.1234/s58.stub"
RUN_ID: Final = "s58test1"
KEY: Final = "CANARY-s58-service-key-0123456789abcdef"
CONTACT: Final = "martes-contact@example.test"

OPENALEX_HOST: Final = "api.openalex.org"
UNPAYWALL_HOST: Final = "api.unpaywall.org"
CERTIFICATE_HOSTS: Final = (OPENALEX_HOST, UNPAYWALL_HOST)

LANDING_HOST: Final = "landing.stub.test"  # a synthetic best-location landing page
PMC_HOST: Final = "pmc.stub.test"  # a synthetic PMC-shaped PDF host
LANDING_URL: Final = f"https://{LANDING_HOST}/article"
OTHER_LANDING_URL: Final = f"https://{LANDING_HOST}/other"
PDF_URL: Final = f"https://{PMC_HOST}/pdf/article.pdf"
PDF_URL_TWO: Final = f"https://{PMC_HOST}/pdf/article-two.pdf"

HTML: Final = b"<!DOCTYPE html><html><body>a synthetic landing page, not a paper</body></html>"
PDF: Final = b"%PDF-1.7 a synthetic canary PDF"

REASON: Final = "acquire_pdf_signature_invalid"


def _now_ms() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"


# --------------------------------------------------------------- synthetic provider bodies


def _entry(
    adapter: str,
    *,
    pdf: str | None = None,
    landing: str | None = None,
    is_oa: bool | None = None,
    license: str | None = None,
) -> dict[str, Any]:
    """One location object in the adapter's own field naming."""
    if adapter == "openalex":
        entry: dict[str, Any] = {
            "pdf_url": pdf,
            "landing_page_url": landing,
            "license": license,
        }
    else:
        entry = {
            "url_for_pdf": pdf,
            "url_for_landing_page": landing,
            "url": landing,
            "license": license,
            "host_type": "repository",
        }
    if is_oa is not None:
        entry["is_oa"] = is_oa
    return entry


def _body(
    adapter: str, *, best: dict[str, Any], entries: Sequence[dict[str, Any]]
) -> dict[str, Any]:
    """A synthetic provider body for the adapter's record shape."""
    if adapter == "openalex":
        return {
            "open_access": {"is_oa": True, "oa_status": "green"},
            "best_oa_location": best,
            "locations": list(entries),
        }
    return {
        "is_oa": True,
        "oa_status": "green",
        "best_oa_location": best,
        "oa_locations": list(entries),
    }


_ADAPTERS: Final = ("openalex", "unpaywall")
_HOSTS: Final = {"openalex": OPENALEX_HOST, "unpaywall": UNPAYWALL_HOST}


# ------------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("s58-certificates"), CERTIFICATE_HOSTS)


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


def _record(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    adapter: str,
    body: dict[str, Any],
) -> Any:
    """One adapter's ``work`` over the loopback stub: a synthetic body in, a record out."""
    _, _, audit = setup

    async def main() -> Any:
        async with StubServer(
            [Answer(200, json.dumps(body).encode())], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            policy = overlay(load_package_policy(), [rule(_HOSTS[adapter])], service=adapter)
            client = (
                OpenAlexClient(policy=policy, audit=audit, api_key=KEY)
                if adapter == "openalex"
                else UnpaywallClient(policy=policy, audit=audit, email=CONTACT)
            )
            try:
                return await client.work(DOI)
            finally:
                await client.aclose()

    return asyncio.run(main())


@pytest.fixture
def exchange(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], list[str]]:
    """The ``acquire``-zone exchange: one scripted answer per URL, no wire, no socket.

    Every ``fetch`` is recorded, so a candidate fetched twice is visible even though the
    provenance set is a ``frozenset``.
    """
    answers: dict[str, Any] = {}
    fetched: list[str] = []

    class _Exchange:
        def __init__(
            self,
            doi: str,
            urls: frozenset[str],
            *,
            policy: Any,
            audit: Any,
            robots: Any,
        ) -> None:
            self._urls = urls

        async def fetch(self, url: str) -> bytes:
            fetched.append(url)
            answer = answers[url]
            if isinstance(answer, BaseException):
                raise answer
            assert isinstance(answer, bytes)
            return answer

        async def aclose(self) -> None: ...

    monkeypatch.setattr("martes.acquire.engine.AcquireFetch", _Exchange)
    return answers, fetched


# ----------------------------------------------------------------------------- stub clients


class _Crossref:
    async def work(self, doi: str) -> DoiRecord:
        return DoiRecord(doi=doi, verified_by="crossref")

    async def agency(self, doi: str) -> str:
        return "Crossref"

    async def aclose(self) -> None: ...


class _OpenAlexClient:
    def __init__(self, work: Any) -> None:
        self._work = work

    async def work(self, doi: str) -> Any:
        return self._work

    async def aclose(self) -> None: ...


class _UnpaywallClient:
    def __init__(self, record: Any) -> None:
        self._record = record

    async def work(self, doi: str) -> Any:
        return self._record

    async def aclose(self) -> None: ...


class _ArxivClient:
    async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]:
        return ()

    async def aclose(self) -> None: ...


async def _allow(_fetch: Any, _url: Any) -> None:
    """A permissive robots decision; the refusal machinery's tests live in ``test_fetch.py``."""


def _engine(
    setup: tuple[Database, ContentStore, Any],
    *,
    openalex: Any = None,
    unpaywall: Any = None,
) -> AcquisitionEngine:
    database, cas, audit = setup
    return AcquisitionEngine(
        policy=load_package_policy(),
        audit=audit,
        robots=_allow,
        crossref=_Crossref(),
        openalex=_OpenAlexClient(openalex),
        unpaywall=_UnpaywallClient(unpaywall),
        arxiv=_ArxivClient(),
        cas=cas,
        database=database,
    )


def _engine_for(
    setup: tuple[Database, ContentStore, Any], adapter: str, record: Any
) -> AcquisitionEngine:
    return (
        _engine(setup, openalex=record)
        if adapter == "openalex"
        else _engine(setup, unpaywall=record)
    )


def _acquire(engine: AcquisitionEngine) -> Any:
    return asyncio.run(engine.acquire(DOI, run_id=RUN_ID))


def _candidates(engine: AcquisitionEngine, adapter: str, record: Any) -> list[str]:
    candidates, _status = asyncio.run(
        engine._candidates(
            DOI,
            record if adapter == "unpaywall" else None,
            record if adapter == "openalex" else None,
        )
    )
    return [candidate.location.url for candidate in candidates]


def _oa_location(url: str) -> OaLocation:
    return OaLocation(url=url, host=urlsplit(url).hostname or "", license=None)


# ------------------------------------------------------------------------- W1: the fetch


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_a_pdf_below_the_best_landing_location_is_fetched(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    exchange: tuple[dict[str, Any], list[str]],
    adapter: str,
) -> None:
    """W1. The best location is a landing page; the array below it carries the PDF.

    Both adapters are exercised because they differ exactly in the fields the rule reads. The
    mutation -- keep reading ``best_oa_location`` only -- leaves the landing URL as the first
    (and only) candidate, which S57's door refuses.
    """
    answers, fetched = exchange
    answers[LANDING_URL] = HTML  # the advertised best location serves a page
    answers[PDF_URL] = PDF  # the below-best array entry serves the file
    best = _entry(adapter, landing=LANDING_URL, license="cc-by", is_oa=True)
    array = [best, _entry(adapter, pdf=PDF_URL, license="cc-by-nc", is_oa=True)]
    record = _record(
        setup, monkeypatch, certificate, adapter, _body(adapter, best=best, entries=array)
    )
    engine = _engine_for(setup, adapter, record)

    assert record.location is not None
    assert record.location.url == PDF_URL  # the singular field is the first ordered location
    assert _candidates(engine, adapter, record) == [PDF_URL, LANDING_URL]

    row = _acquire(engine)

    assert row.state == "inbox_job_created"
    assert row.resolver == adapter
    assert row.sha256 == hashlib.sha256(PDF).hexdigest()
    rows = read_inbox_jobs_for_run(setup[0], RUN_ID)
    assert len(rows) == 1
    assert rows[0].oa_location.host == PMC_HOST  # the file's candidate, not the landing page
    assert rows[0].license == "cc-by-nc"
    assert fetched == [PDF_URL]  # the landing page was never reached


# ------------------------------------------------------------------------- W2: terminal


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_every_location_non_pdf_is_a_terminal_refusal(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    exchange: tuple[dict[str, Any], list[str]],
    adapter: str,
) -> None:
    """W2. No entry carries a PDF URL and every landing page serves HTML.

    The mutation -- drop the door's fall-through -- writes the page as ``kind="pdf"`` a second
    time. A non-best landing-only entry is no candidate (FU-M3-51), so exactly one page is
    fetched.
    """
    answers, fetched = exchange
    answers[LANDING_URL] = HTML
    answers[OTHER_LANDING_URL] = HTML
    best = _entry(adapter, landing=LANDING_URL, is_oa=True)
    other = _entry(adapter, landing=OTHER_LANDING_URL, is_oa=True)
    record = _record(
        setup, monkeypatch, certificate, adapter, _body(adapter, best=best, entries=[best, other])
    )
    engine = _engine_for(setup, adapter, record)

    with pytest.raises(AcquireContentRefused) as caught:
        _acquire(engine)

    assert caught.value.reason_code == REASON
    assert caught.value.reason_codes == (REASON,)  # one page reached the door
    assert fetched == [LANDING_URL]
    assert not Path(setup[1].root).exists()  # no CAS object
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []  # no inbox row


# --------------------------------------------------------------------------- W4: dedupe


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_one_url_appears_once(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    exchange: tuple[dict[str, Any], list[str]],
    adapter: str,
) -> None:
    """W4. The same URL in the best location and in the array is one candidate.

    The shared URL serves a non-PDF body, so without the dedupe the engine would fetch it a
    second time -- the call count shows what the provenance ``frozenset`` hides.
    """
    answers, fetched = exchange
    answers[PDF_URL] = HTML
    entry = _entry(adapter, pdf=PDF_URL, is_oa=True)
    record = _record(
        setup, monkeypatch, certificate, adapter, _body(adapter, best=entry, entries=[entry])
    )
    engine = _engine_for(setup, adapter, record)

    assert _candidates(engine, adapter, record) == [PDF_URL]

    with pytest.raises(AcquireContentRefused) as caught:
        _acquire(engine)

    assert caught.value.reason_codes == (REASON,)  # one refusal, not two
    assert fetched == [PDF_URL]  # one fetch, hence one audit row
    assert not Path(setup[1].root).exists()


# ------------------------------------------------------------------------- W6: fallback


def test_a_singular_record_still_yields_one_candidate(
    setup: tuple[Database, ContentStore, Any],
) -> None:
    """W6. A record built with ``location=`` only -- the eleven existing sites' shape.

    The mutation -- drop the singular fallback -- leaves every one of those sites with zero
    candidates. ``verify_and_resolve`` still names the singular location.
    """
    unpaywall_url = "https://unpaywall.stub.test/a.pdf"
    openalex_url = "https://openalex.stub.test/b.pdf"
    unpaywall = UnpaywallRecord(
        is_oa=True,
        oa_status="green",
        host_type="repository",
        location=_oa_location(unpaywall_url),
    )
    openalex = OpenAlexWork(
        record=DoiRecord(doi=DOI, verified_by="openalex", oa_status="green"),
        location=_oa_location(openalex_url),
    )

    both = _engine(setup, openalex=openalex, unpaywall=unpaywall)
    candidates, _status = asyncio.run(both._candidates(DOI, unpaywall, openalex))
    assert [(candidate.resolver, candidate.location.url) for candidate in candidates] == [
        ("unpaywall", unpaywall_url),
        ("openalex", openalex_url),
    ]
    only_unpaywall, _ = asyncio.run(
        _engine(setup, unpaywall=unpaywall)._candidates(DOI, unpaywall, None)
    )
    only_openalex, _ = asyncio.run(
        _engine(setup, openalex=openalex)._candidates(DOI, None, openalex)
    )
    assert [candidate.location.url for candidate in only_unpaywall] == [unpaywall_url]
    assert [candidate.location.url for candidate in only_openalex] == [openalex_url]

    result = asyncio.run(_engine(setup, unpaywall=unpaywall).verify_and_resolve(DOI))
    assert result.resolver == "unpaywall"
    assert result.location is not None and result.location.url == unpaywall_url


# ------------------------------------------------------------ W8: the frozen line, held


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_a_pdf_labelled_candidate_whose_bytes_are_html_is_refused(
    setup: tuple[Database, ContentStore, Any],
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    exchange: tuple[dict[str, Any], list[str]],
    adapter: str,
) -> None:
    """W8. ``pdf_url`` orders candidates; it never excuses a check.

    The first candidate carries a ``pdf_url`` whose bytes are a page. The door refuses it and
    the next candidate is tried; no CAS object is written for the page. The mutation -- let a
    PDF-labelled candidate bypass ``is_pdf_bytes`` -- stores the page again (the S54 defect).
    """
    answers, fetched = exchange
    answers[PDF_URL] = HTML  # labelled a PDF, served as a page
    answers[PDF_URL_TWO] = PDF
    best = _entry(adapter, pdf=PDF_URL, is_oa=True)
    array = [best, _entry(adapter, pdf=PDF_URL_TWO, is_oa=True)]
    record = _record(
        setup, monkeypatch, certificate, adapter, _body(adapter, best=best, entries=array)
    )
    engine = _engine_for(setup, adapter, record)

    assert _candidates(engine, adapter, record) == [PDF_URL, PDF_URL_TWO]

    row = _acquire(engine)

    assert fetched == [PDF_URL, PDF_URL_TWO]  # the page was refused and the next was tried
    assert row.sha256 == hashlib.sha256(PDF).hexdigest()
    assert not setup[1].has(hashlib.sha256(HTML).hexdigest())  # the page was never stored
    assert len(read_inbox_jobs_for_run(setup[0], RUN_ID)) == 1

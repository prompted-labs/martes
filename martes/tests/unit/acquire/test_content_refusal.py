"""The DOI acquisition lane's PDF door-check (S57).

Offline throughout: the verify/resolve clients are in-memory stubs and the ``acquire``-zone
exchange is a fake installed over ``martes.acquire.engine.AcquireFetch``, so no socket is
opened, no provider is called and nothing is billed. Every byte string here is synthetic.

The door-check reads ``%PDF-`` at the door, before ``_record`` writes the CAS object, so a web
page served at a ``/paper.pdf`` URL is refused rather than stored as ``kind="pdf"``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import pytest
from egress_support import audit_writer

from martes.acquire import AcquireContentRefused, AcquirePolicyRefused, AcquisitionEngine
from martes.contracts.provider import DoiRecord, OaLocation
from martes.egress import load_package_policy
from martes.egress.errors import EgressRefused
from martes.egress.services import OpenAlexWork, UnpaywallRecord
from martes.evidence.cas import ContentStore
from martes.obs.log import MARTES_FIELDS_ATTR
from martes.state import (
    Database,
    RunStart,
    ensure_runs,
    prepare_data_directory,
    read_inbox_jobs_for_run,
    start_run,
)

# The egress helpers' path comes from this directory's conftest.py.

DOI: Final = "10.1234/s57.stub"
RUN_ID: Final = "s57test1"
HOST: Final = "location.stub.test"  # a synthetic location host; nothing is fetched here
URL_ONE: Final = f"https://{HOST}/paper.pdf"
URL_TWO: Final = f"https://{HOST}/paper-two.pdf"
REASON: Final = "acquire_pdf_signature_invalid"
# A web page served at a ``.pdf`` URL -- the shape the pre-fix lane stored as ``kind="pdf"``.
# ``AcquireFetch.fetch`` returns the response bytes only, so a server-declared ``Content-Type``
# never reaches this seam: it is not a gate, and the bytes are what the door-check reads.
HTML: Final = b"<!DOCTYPE html><html><body>a synthetic web page, not a paper</body></html>"
PDF: Final = b"%PDF-1.7 a synthetic canary PDF"
# ``%PDF-``-prefixed garbage: a PDF container to the door, unparseable to the parser.
PDF_GARBAGE: Final = b"%PDF-1.7\nthis is not a parseable PDF body"


def _now_ms() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"


def _unpaywall(*, url: str = URL_ONE, status: str = "green") -> UnpaywallRecord:
    return UnpaywallRecord(
        is_oa=True,
        oa_status=status,
        host_type="repository",
        location=OaLocation(url=url, host=HOST, license="cc-by-4.0"),
    )


def _openalex(*, url: str = URL_TWO) -> OpenAlexWork:
    return OpenAlexWork(
        record=DoiRecord(doi=DOI, verified_by="openalex"),
        location=OaLocation(url=url, host=HOST, license=None),
    )


class _Crossref:
    async def work(self, doi: str) -> DoiRecord:
        return DoiRecord(doi=doi, verified_by="crossref")

    async def agency(self, doi: str) -> str:
        return "Crossref"

    async def aclose(self) -> None: ...


class _OpenAlexClient:
    openalex_usd = 0.0

    def __init__(self, work: OpenAlexWork | None) -> None:
        self._work = work

    async def work(self, doi: str) -> OpenAlexWork | None:
        return self._work

    async def aclose(self) -> None: ...


class _UnpaywallClient:
    def __init__(self, record: UnpaywallRecord | None) -> None:
        self._record = record

    async def work(self, doi: str) -> UnpaywallRecord | None:
        return self._record

    async def aclose(self) -> None: ...


class _ArxivClient:
    async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]:
        return ()

    async def aclose(self) -> None: ...


async def _allow(_fetch: Any, _url: Any) -> None:
    """A permissive robots decision; the transport's own tests live in ``test_fetch.py``."""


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


@pytest.fixture
def exchange(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The ``acquire``-zone exchange: one scripted answer per URL, no wire, no socket."""
    answers: dict[str, Any] = {}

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
            answer = answers[url]
            if isinstance(answer, BaseException):
                raise answer
            return answer

        async def aclose(self) -> None: ...

    monkeypatch.setattr("martes.acquire.engine.AcquireFetch", _Exchange)
    return answers


def _engine(
    setup: tuple[Database, ContentStore, Any],
    *,
    unpaywall: UnpaywallRecord | None,
    openalex: OpenAlexWork | None = None,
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


def _acquire(engine: AcquisitionEngine) -> Any:
    return asyncio.run(engine.acquire(DOI, run_id=RUN_ID))


def test_the_html_fixture_is_accepted_without_the_door_check(
    setup: tuple[Database, ContentStore, Any],
    exchange: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ordering assertion, written first: the fixture itself is not what is refused.

    With the signature predicate disabled -- the pre-fix lane, whose ``_record`` wrote
    ``kind="pdf"`` unconditionally -- these exact bytes reach the CAS and the inbox. So the
    door-check, not the fixture's shape, is the thing under test.
    """
    monkeypatch.setattr("martes.acquire.engine.is_pdf_bytes", lambda _blob: True)
    exchange[URL_ONE] = HTML
    engine = _engine(setup, unpaywall=_unpaywall())

    row = _acquire(engine)

    assert row.state == "inbox_job_created"
    assert row.sha256 == hashlib.sha256(HTML).hexdigest()
    assert setup[1].get(row.sha256) == HTML  # the web page stored as kind="pdf"
    assert len(read_inbox_jobs_for_run(setup[0], RUN_ID)) == 1


def test_html_at_a_pdf_url_is_refused_before_the_cas_write(
    setup: tuple[Database, ContentStore, Any], exchange: dict[str, Any]
) -> None:
    exchange[URL_ONE] = HTML
    engine = _engine(setup, unpaywall=_unpaywall())

    with pytest.raises(AcquireContentRefused) as caught:
        _acquire(engine)

    assert caught.value.reason_code == REASON
    assert caught.value.doi == DOI
    assert caught.value.reason_codes == (REASON,)
    assert not Path(setup[1].root).exists()  # no CAS object
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []  # no inbox row


def test_a_real_pdf_is_accepted_and_recorded(
    setup: tuple[Database, ContentStore, Any], exchange: dict[str, Any]
) -> None:
    exchange[URL_ONE] = PDF
    engine = _engine(setup, unpaywall=_unpaywall())

    row = _acquire(engine)

    assert row.state == "inbox_job_created"
    assert row.sha256 == hashlib.sha256(PDF).hexdigest()
    assert setup[1].has(row.sha256) and setup[1].get(row.sha256) == PDF
    rows = read_inbox_jobs_for_run(setup[0], RUN_ID)
    assert len(rows) == 1 and rows[0].sha256 == row.sha256


def test_a_non_pdf_candidate_falls_through_to_a_pdf_candidate(
    setup: tuple[Database, ContentStore, Any], exchange: dict[str, Any]
) -> None:
    exchange[URL_ONE] = HTML
    exchange[URL_TWO] = PDF
    engine = _engine(setup, unpaywall=_unpaywall(), openalex=_openalex())

    row = _acquire(engine)

    assert row.sha256 == hashlib.sha256(PDF).hexdigest()
    assert row.resolver == "openalex"  # the second resolver-returned location was used
    assert setup[1].has(row.sha256)
    assert not setup[1].has(hashlib.sha256(HTML).hexdigest())  # the web page was never stored
    assert len(read_inbox_jobs_for_run(setup[0], RUN_ID)) == 1


def test_all_candidates_html_is_the_content_refusal(
    setup: tuple[Database, ContentStore, Any], exchange: dict[str, Any]
) -> None:
    exchange[URL_ONE] = HTML
    exchange[URL_TWO] = HTML
    engine = _engine(setup, unpaywall=_unpaywall(), openalex=_openalex())

    with pytest.raises(AcquireContentRefused) as caught:
        _acquire(engine)

    assert not isinstance(caught.value, AcquirePolicyRefused)
    assert caught.value.reason_codes == (REASON, REASON)  # one per refused location
    assert not Path(setup[1].root).exists()
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []


def test_an_all_refused_doi_is_still_the_policy_refusal(
    setup: tuple[Database, ContentStore, Any], exchange: dict[str, Any]
) -> None:
    """The policy refusal is unchanged: no content refusal occurred, so the old class."""
    exchange[URL_ONE] = EgressRefused("robots_disallowed", zone="acquire")
    engine = _engine(setup, unpaywall=_unpaywall())

    with pytest.raises(AcquirePolicyRefused) as caught:
        _acquire(engine)

    assert not isinstance(caught.value, AcquireContentRefused)
    assert caught.value.reason_codes == ("robots_disallowed",)
    assert read_inbox_jobs_for_run(setup[0], RUN_ID) == []


def test_a_pdf_prefixed_garbage_passes_acquisition_and_fails_the_parser(
    setup: tuple[Database, ContentStore, Any], exchange: dict[str, Any], tmp_path: Path
) -> None:
    """The accepted residual: the door checks the container, the parser checks the content."""
    pytest.importorskip("pymupdf")
    from martes.contracts.parse_job import ParseCaps
    from martes.orchestrate.failure import exit_for_reason
    from martes.parse.worker import ParseFailure, parse_document

    exchange[URL_ONE] = PDF_GARBAGE
    engine = _engine(setup, unpaywall=_unpaywall())

    row = _acquire(engine)

    assert row.state == "inbox_job_created"  # the door admits a PDF container
    path = tmp_path / "garbage.pdf"
    path.write_bytes(PDF_GARBAGE)
    with pytest.raises(ParseFailure) as caught:
        parse_document(
            path,
            publication_id="pub_" + "a" * 32,
            pdf_sha256=hashlib.sha256(PDF_GARBAGE).hexdigest(),
            caps=ParseCaps(
                pdf_bytes=16_777_216,
                pages=500,
                wall_clock_s=300,
                spans=200_000,
                decoded_px_per_page=40_000_000,
                decompression_ratio=200,
                out_bytes=67_108_864,
                crops=256,
            ),
        )
    assert caught.value.reason_code == "pdf_unreadable"
    assert exit_for_reason("pdf_unreadable") == 4


def test_the_refusal_log_carries_the_reason_and_nothing_else(
    setup: tuple[Database, ContentStore, Any],
    exchange: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger="martes.acquire")
    exchange[URL_ONE] = HTML
    exchange[URL_TWO] = HTML
    engine = _engine(setup, unpaywall=_unpaywall(), openalex=_openalex())

    with pytest.raises(AcquireContentRefused):
        _acquire(engine)

    records = [record for record in caplog.records if record.msg == "acquire_content_refused"]
    assert len(records) == 2  # one line per refused location: the count
    for record in records:
        # The closed field map is the reason and nothing else: no url, no content type, no
        # provider text, no body. ``martes.log/1`` admits no other field.
        assert getattr(record, MARTES_FIELDS_ATTR) == {"reason_code": REASON}
    assert HOST not in caplog.text


def test_the_pdf_signature_is_one_shared_predicate() -> None:
    from martes.acquire import engine as acquire_engine
    from martes.evidence import signature
    from martes.orchestrate import ingest as ingest_lane

    assert acquire_engine.is_pdf_bytes is signature.is_pdf_bytes
    assert ingest_lane.is_pdf_bytes is signature.is_pdf_bytes
    assert ingest_lane.PDF_SIGNATURE is signature.PDF_SIGNATURE
    # No second magic literal anywhere under ``src/martes``: the predicate is the one rule.
    source_root = Path(__file__).resolve().parents[3] / "src" / "martes"
    hits = sorted(
        path.name
        for path in source_root.rglob("*.py")
        if 'b"%PDF-"' in path.read_text(encoding="utf-8")
    )
    assert hits == ["signature.py"]

"""The C-09 DOI/OA acquisition engine (design C-09).

One DOI's path through the frozen five-member terminal set: **verify** (Crossref with the
registration agency checked, and/or OpenAlex -- a DOI found in neither is
``nomination_rejected``), **resolve** (Unpaywall → OpenAlex → arXiv, in that order), **fetch**
(only through the ``acquire`` zone, only a URL a resolver returned for this DOI) and the CAS
object + ``martes.inbox/2`` row for a DOI that reached the inbox. The engine returns one
:class:`AcquisitionRow` per call or raises; it never invents a terminal state:

- no resolver returned a fetchable location → ``abstract_only`` -- "no OA copy exists";
- every returned location was refused by the zone → :class:`AcquirePolicyRefused` (the
  caller records ``gap(acquire_refused_by_policy)`` and maps ``ingest --doi`` to exit 6) --
  "copies existed and policy forbade them". The two are never
  collapsed: a refusal that surfaced as ``abstract_only`` would hide it;
- no returned location yielded PDF bytes → :class:`AcquireContentRefused`, reason
  ``acquire_pdf_signature_invalid`` (the same gap disposition and exit 6): the ``kind="pdf"``
  label is only truthful for bytes that begin ``%PDF-``.

**Resolve order.** Candidates accumulate in resolver priority order -- Unpaywall, then
OpenAlex, then any arXiv entry link -- and the fetch follows that order. One resolver
contributes its whole **location array**: ``best_oa_location`` in full plus every other entry
carrying a PDF URL, the PDF-bearing candidates first in encounter order (the best location
first when it carries a file, then the array's own order) and ``best_oa_location``'s landing
URL last, only when its best carried no file. A non-best entry with no PDF URL is no
candidate; an entry with explicit ``is_oa: false`` is skipped, the best included; duplicate
URLs appear once. The order is a pure function of the resolver payload -- no set orders it. A
location refused by the zone is skipped and the **next** resolver-returned location for the
same DOI is tried, so the full list is built before the first fetch.
arXiv is asked only where it can answer: a DOI of the arXiv form
``10.48550/arXiv.<id>`` (its ``<id>`` validated against the documented arXiv id shapes), whose
``title="pdf"`` Atom links are the resolver-returned locations for that DOI. No client is
asked twice for the same DOI: OpenAlex's work record, already in hand from verification, is
reused for resolution.

**Only refusals fall through.** A location that answers a non-2xx status is an acquisition
fault (:class:`DependencyUnavailable` for ``acquire`` -- the caller's exit 3), never a
skipped candidate: the fallback is for the policy refusing a location, not for
dead links. A resolver fault (5xx, timeout, 429, auth) propagates as its typed
``Dependency*`` error. A resolution whose records carry a location but no open-access status
at all cannot make a valid ``martes.inbox/2`` row (the contract requires the status); that
is a loud :class:`AcquireResolutionError`, never a reshaped row.

**Fetch shape.** One ``acquire``-zone transport per DOI, built on the resolver-returned URL
set as that DOI's provenance; every hop re-checks it, so a non-resolver URL is refused
before any connect (``url_not_resolver_returned``). The request carries
``ACQUIRE_DOI_EXTENSION`` naming the DOI. The fetched URL is exactly the one the resolver
returned -- its query string is not stripped for the wire, because a stripped URL is a URL
the resolver did not return. The recorded location is the sanitised one (query and fragment
dropped, ``location_query_stripped: true`` for a dropped query), per manifest C1 /
``martes.inbox/2``. The robots decision is the caller's ``RobotsHook``: a refusal it raises
surfaces here as the location's ``EgressRefused``.

**Records.** The acquired bytes go to CAS (kind ``pdf``, ``tainted=False`` explicit -- the
store refuses request-derived content at the door); the row carries the content ``sha256``,
``byte_length``, ``fetch_run_id`` = the run's id, a deterministic content-addressed
``evidence_id`` and ``job_id``, and the timestamp. The bytes reach CAS only after the
``%PDF-`` signature check (``martes.evidence.signature``), so ``kind="pdf"`` is never written
for a web page. Any disposition recording beyond the contracts (the coverage report, the gap
row) is the result assembly's, not this package's.
"""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal, Protocol

from martes.audit import AuditWriter
from martes.contracts._base import ContractInvalid
from martes.contracts.inbox_job import CONTRACT_ID as INBOX_CONTRACT_ID
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.provider import DoiRecord, OaLocation
from martes.contracts.result_v2 import AcquisitionRow, Resolver
from martes.egress.errors import DependencyUnavailable, EgressRefused
from martes.egress.rules import EgressPolicy
from martes.egress.services import (
    CROSSREF_SERVICE_ID,
    OpenAlexWork,
    UnpaywallRecord,
    parse_returnable_url,
)
from martes.egress.transport import (
    ACQUIRE_DOI_EXTENSION,
    AcquireZone,
    EgressTransport,
    RobotsHook,
    egress_client,
)
from martes.evidence.cas import ContentStore
from martes.evidence.signature import is_pdf_bytes
from martes.obs import get_logger
from martes.state import Database, ensure_inbox_schema, insert_inbox_job, read_inbox_jobs_for_run

from .errors import (
    AcquireContentRefused,
    AcquirePolicyRefused,
    AcquireRefused,
    AcquireResolutionError,
)

__all__ = [
    "ACQUIRE_SERVICE_ID",
    "AcquireContentRefused",
    "AcquireFetch",
    "AcquirePolicyRefused",
    "AcquireRefused",
    "AcquireResolutionError",
    "AcquisitionEngine",
    "DoiVerification",
    "VerifiedBy",
    "arxiv_id_of",
    "format_utc",
    "sanitised_location",
]

_log = get_logger("martes.acquire")

VerifiedBy = Literal["crossref", "openalex"]

ACQUIRE_SERVICE_ID: Final = "acquire"

# A DOI of the arXiv form: ``10.48550/arXiv.<arxiv id>``. The captured id must be one of the
# two documented arXiv id shapes (mirroring ``services._ARXIV_ID`` so no other shape enters
# ``id_list``), optionally versioned -- the DOI's own copy stands in for the version here.
_ARXIV_DOI: Final = re.compile(
    r"^10\.48550/ar[Xx][Ii][Vv]\.((?:[A-Za-z\-]+(?:\.[A-Za-z]{2})?/\d{7}|\d{4}\.\d{4,5})(?:v\d+)?)$"
)


def arxiv_id_of(doi: str) -> str | None:
    """The arXiv id of a DOI in the arXiv DOI form, validated as one; ``None`` otherwise.

    ``None`` means "not an arXiv DOI" -- arXiv is simply not a resolver for that DOI (its
    export API answers ids, not DOIs). A suffix inside the prefix but outside the id shapes
    never matches the pattern, so it is ``None`` for the caller and the DOI resolves -- to
    what the record resolvers say -- through the ordinary path.
    """
    match = _ARXIV_DOI.fullmatch(doi) if isinstance(doi, str) else None
    if match is None:
        return None
    return match.group(1)


# --------------------------------------------------------------------- the client surfaces


class CrossrefClient_(Protocol):
    """The verify-side Crossref surface (``CrossrefClient`` satisfies it)."""

    async def work(self, doi: str) -> DoiRecord | None: ...

    async def agency(self, doi: str) -> str | None: ...

    async def aclose(self) -> None: ...


class OpenAlexClient_(Protocol):
    """The verify-and-resolve-side OpenAlex surface (``OpenAlexClient`` satisfies it)."""

    @property
    def openalex_usd(self) -> float: ...

    async def work(self, doi: str) -> OpenAlexWork | None: ...

    async def aclose(self) -> None: ...


class UnpaywallClient_(Protocol):
    """The resolve-side Unpaywall surface (``UnpaywallClient`` satisfies it)."""

    async def work(self, doi: str) -> UnpaywallRecord | None: ...

    async def aclose(self) -> None: ...


class ArxivClient_(Protocol):
    """The resolve-side arXiv surface (``ArxivClient`` satisfies it)."""

    async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]: ...

    async def aclose(self) -> None: ...


@dataclass(frozen=True)
class _Candidate:
    """One resolver-returned location, in priority order."""

    resolver: Resolver
    location: OaLocation


@dataclass(frozen=True)
class DoiVerification:
    """One DOI's verification and resolution facts, in memory, with **no fetch performed**.

    ``verified_by`` is the primary verifier (the one ``martes.inbox`` names) and is ``None``
    when neither verifier found the DOI. ``resolver``/``location`` are the highest-priority
    resolver-returned location -- the location the DOI record advertises -- or ``None`` when
    no resolver returned a fetchable one; nothing is downloaded and no CAS object or inbox
    row is written. ``title_sha256``/``abstract_sha256`` are the Crossref record's canonical
    digests (``contracts/_canonical.py``), never the title or abstract text.
    """

    doi: str
    verified_by: VerifiedBy | None
    oa_status: str | None = None
    resolver: Resolver | None = None
    location: OaLocation | None = None
    title_sha256: str | None = None
    abstract_sha256: str | None = None

    @property
    def verified(self) -> bool:
        return self.verified_by is not None


# --------------------------------------------------------------------- the fetch seam


class AcquireFetch:
    """One DOI's ``acquire``-zone fetch exchange.

    The zone's provenance set is exactly ``resolver_urls`` -- the URLs the run's resolvers
    returned for ``doi`` in this exchange -- so a URL outside it is refused before any
    connect. ``fetch(url)`` GETs ``url`` with the ``ACQUIRE_DOI_EXTENSION`` naming the DOI
    and returns the body bytes; a 2xx status is the only usable answer (a dead location is
    an acquisition fault, never a skipped candidate). The engine holds one exchange per DOI
    and closes the transport with it.
    """

    def __init__(
        self,
        doi: str,
        resolver_urls: frozenset[str],
        *,
        policy: EgressPolicy,
        audit: AuditWriter,
        robots: RobotsHook,
    ) -> None:
        if not resolver_urls:
            raise ValueError("the resolver-returned URL set is empty")
        self._doi = doi
        self._transport = EgressTransport(
            policy=policy,
            zone=AcquireZone({doi: resolver_urls}, robots),
            audit=audit,
        )

    async def fetch(self, url: str) -> bytes:
        async with egress_client(self._transport) as client:
            response = await client.get(url, extensions={ACQUIRE_DOI_EXTENSION: self._doi})
        if response.status_code != 200:
            raise DependencyUnavailable(ACQUIRE_SERVICE_ID, "acquisition_fetch_failed")
        return response.content

    async def aclose(self) -> None:
        await self._transport.aclose()


# --------------------------------------------------------------------- the engine


class AcquisitionEngine:
    """The acquisition of one run's DOIs.

    Inputs are wired by the caller (no configuration is read here): the four
    service clients each owning their own ``service``-zone transport, the run's robots
    decision for the ``acquire`` zone, the content store and the run's database (the run row
    must already exist -- inbox rows reference it by ``fetch_run_id``).
    """

    def __init__(
        self,
        *,
        policy: EgressPolicy,
        audit: AuditWriter,
        robots: RobotsHook,
        crossref: CrossrefClient_,
        openalex: OpenAlexClient_,
        unpaywall: UnpaywallClient_,
        arxiv: ArxivClient_,
        cas: ContentStore,
        database: Database,
    ) -> None:
        # The once-per-run guard reads the inbox table on every verified DOI; the schema is
        # ensured here (idempotent) so the guard's read always works.
        ensure_inbox_schema(database)
        self._policy = policy
        self._audit = audit
        self._robots = robots
        self._crossref = crossref
        self._openalex = openalex
        self._unpaywall = unpaywall
        self._arxiv = arxiv
        self._cas = cas
        self._database = database

    @property
    def openalex_usd(self) -> float:
        """The OpenAlex USD spent so far: the client's accumulated per-request cost."""
        return self._openalex.openalex_usd

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> AcquisitionRow:
        """Acquire ``doi`` for the run, returning its one terminal ``AcquisitionRow``.

        Raises :class:`AcquireRefused` -- :class:`AcquirePolicyRefused` when every
        resolver-returned location is refused by the zone, :class:`AcquireContentRefused`
        when none yields PDF bytes -- the typed ``Dependency*`` errors when a service faulted,
        a location fetch failed, or an ``ArxivClient`` exchange was rate limited past its cap;
        and :class:`AcquireResolutionError` when the resolution's facts cannot be recorded
        under the frozen contracts.
        """
        verified_by, _crossref_record, openalex_work = await self._verify(doi)
        if not verified_by:
            # Found in neither verifier: a rejected nomination, before any resolver is asked.
            return AcquisitionRow(doi=doi, state="nomination_rejected")
        self._guard_once_per_run(doi, run_id)
        unpaywall_record = await self._unpaywall.work(doi)
        candidates, oa_status = await self._candidates(doi, unpaywall_record, openalex_work)
        if not candidates:
            # No OA copy exists (or none is fetchable): the explicit recorded state.
            return AcquisitionRow(
                doi=doi,
                state="abstract_only",
                doi_verified_by=verified_by,
                license=None,
                oa_status=oa_status,
            )
        if oa_status is None:
            raise AcquireResolutionError("resolver_status_missing")
        candidate, content = await self._fetch(doi, candidates)
        return self._record(doi, run_id, verified_by, candidate, content, oa_status, clock=clock)

    # ------------------------------------------------------------------ verify

    async def _verify(
        self, doi: str
    ) -> tuple[list[VerifiedBy], DoiRecord | None, OpenAlexWork | None]:
        """The DOI verification: every verifier that answered 2xx, the Crossref record (whose
        canonical title/abstract digests are the DOI side of the admission compare), and the
        OpenAlex work (reused for resolution). A DOI found in neither leaves ``verified_by``
        empty."""
        verified: list[VerifiedBy] = []
        crossref_record = await self._crossref.work(doi)
        if crossref_record is not None:
            # The registration agency is checked: the route is read to a usable label, so a
            # malformed label (a fault) or an unknown-DOI answer behind a known work fails
            # closed -- the check is load-bearing, whatever the label itself may be.
            agency = await self._crossref.agency(doi)
            if agency is None:
                raise DependencyUnavailable(CROSSREF_SERVICE_ID, "dependency_response_invalid")
            del agency  # no provider-shaped text is recorded from the verification
            verified.append("crossref")
        openalex_work = await self._openalex.work(doi)
        if openalex_work is not None:
            verified.append("openalex")
        return verified, crossref_record, openalex_work

    @staticmethod
    def _digest_preference(crossref: str | None, openalex: str | None) -> str | None:
        """Crossref's digest when it exists, else OpenAlex's, else ``None``."""
        return crossref if crossref is not None else openalex

    async def verify_and_resolve(self, doi: str) -> DoiVerification:
        """Verify ``doi`` and resolve its OA location **without fetching any content**.

        The DOI record and the resolvers are read; no ``acquire``-zone exchange is built and
        no location is downloaded, so an operator-supplied file can be admitted against the
        DOI's own facts (C-09 step 1) before any file access. Each client reduces its own title
        and abstract to canonical digests before the body is dropped, so no provider text
        crosses this method. The Crossref digest is preferred; the OpenAlex digest is the
        fallback when Crossref is absent, and ``None`` stands only when neither carries it.
        ``acquire()`` is unchanged.
        """
        verified, crossref_record, openalex_work = await self._verify(doi)
        if not verified:
            return DoiVerification(doi=doi, verified_by=None)
        unpaywall_record = await self._unpaywall.work(doi)
        candidates, oa_status = await self._candidates(doi, unpaywall_record, openalex_work)
        first = candidates[0] if candidates else None
        return DoiVerification(
            doi=doi,
            verified_by=verified[0],
            oa_status=oa_status,
            resolver=first.resolver if first is not None else None,
            location=first.location if first is not None else None,
            # Crossref first; the OpenAlex record's own canonical digest when Crossref is
            # absent. Both clients hash through the same
            # ``canonical_digest``, so the value is provider-independent.
            title_sha256=self._digest_preference(
                crossref_record.title_sha256 if crossref_record is not None else None,
                openalex_work.record.title_sha256 if openalex_work is not None else None,
            ),
            abstract_sha256=self._digest_preference(
                crossref_record.abstract_sha256 if crossref_record is not None else None,
                openalex_work.record.abstract_sha256 if openalex_work is not None else None,
            ),
        )

    # ------------------------------------------------------------------ resolve

    async def _candidates(
        self,
        doi: str,
        unpaywall_record: UnpaywallRecord | None,
        openalex_work: OpenAlexWork | None,
    ) -> tuple[tuple[_Candidate, ...], str | None]:
        """The resolver-returned locations in priority order (Unpaywall → OpenAlex → arXiv),
        and the open-access status captured from the records."""
        candidates: list[_Candidate] = []
        oa_status: str | None = None
        if unpaywall_record is not None:
            for location in _record_locations(
                unpaywall_record.location, unpaywall_record.locations
            ):
                candidates.append(_Candidate("unpaywall", location))
            oa_status = unpaywall_record.oa_status
        if openalex_work is not None:
            for location in _record_locations(openalex_work.location, openalex_work.locations):
                candidates.append(_Candidate("openalex", location))
            if oa_status is None:
                oa_status = openalex_work.record.oa_status
        for url in await self._arxiv_locations(doi):
            candidates.append(_Candidate("arxiv", _arxiv_location(url)))
        return tuple(candidates), oa_status

    async def _arxiv_locations(self, doi: str) -> tuple[str, ...]:
        """The URLs arXiv returned for ``doi`` -- arXiv is asked only for a DOI of the arXiv
        form (``arxiv_id_of``), never as a fallback search over another DOI."""
        arxiv_id = arxiv_id_of(doi)
        if arxiv_id is None:
            return ()
        return await self._arxiv.pdf_links([arxiv_id])

    # ------------------------------------------------------------------ fetch and record

    async def _fetch(
        self, doi: str, candidates: tuple[_Candidate, ...]
    ) -> tuple[_Candidate, bytes]:
        """Fetch the first location the zone admits **and whose bytes are a PDF**.

        A location refused by the zone is skipped, and so is a location that answers with
        bytes that do not begin ``%PDF-``: the CAS object is labelled ``kind="pdf"``, so the
        signature is checked at the door, before :meth:`_record` writes it. Every returned
        location refused is the :class:`AcquirePolicyRefused` exit, and every returned
        location non-PDF (with at least one such refusal) is the
        :class:`AcquireContentRefused` exit; a location whose exchange fails any other way
        raises, and the run fails loudly (the fallback covers refusals only). No CAS
        object and no inbox row exist behind either refusal.
        """
        refusals: list[str] = []
        content_refusals: list[str] = []
        exchange = AcquireFetch(
            doi,
            frozenset(candidate.location.url for candidate in candidates),
            policy=self._policy,
            audit=self._audit,
            robots=self._robots,
        )
        try:
            for candidate in candidates:
                try:
                    content = await exchange.fetch(candidate.location.url)
                except EgressRefused as refused:
                    # Amendment 1 § 3.2: skipped, never recorded ``abstract_only``.
                    refusals.append(refused.reason_code)
                    continue
                if not is_pdf_bytes(content):
                    # The ``kind="pdf"`` label would be a lie: skip the candidate exactly as an
                    # ``EgressRefused`` is skipped, and record the closed reason only -- no URL,
                    # no content type, no provider text, no body. One line per refused location
                    # is the count; ``martes.log/1`` has no count field.
                    content_refusals.append(AcquireContentRefused.reason_code)
                    _log.warning(
                        "acquire_content_refused",
                        reason_code=AcquireContentRefused.reason_code,
                    )
                    continue
                return candidate, content
        finally:
            await exchange.aclose()
        if content_refusals:
            raise AcquireContentRefused(doi, tuple(content_refusals))
        raise AcquirePolicyRefused(doi, tuple(refusals))

    def _record(
        self,
        doi: str,
        run_id: str,
        verified_by: list[VerifiedBy],
        candidate: _Candidate,
        content: bytes,
        oa_status: str,
        *,
        clock: float | None,
    ) -> AcquisitionRow:
        """CAS and the one inbox row, from the admitted location's facts."""
        digest = self._cas.put(content, kind="pdf", tainted=False)
        location, query_stripped = sanitised_location(candidate.location)
        job_id, evidence_id = _record_ids(run_id, digest)
        insert_inbox_job(
            self._database,
            InboxJob(
                job_id=job_id,
                doi=doi,
                doi_verified_by=verified_by[0],  # the inbox contract names one: the primary
                resolver=candidate.resolver,
                license=candidate.location.license,  # a string, or an explicit null
                oa_status=oa_status,
                oa_location=location,
                location_query_stripped=query_stripped,
                sha256=digest,
                byte_length=len(content),
                digest_source="oa_location",  # the bytes were fetched from oa_location_url
                fetch_run_id=run_id,
                evidence_id=evidence_id,
                created_at=format_utc(time.time() if clock is None else clock),
                contract_version=INBOX_CONTRACT_ID,
            ),
        )
        _log.info("acquire_inbox_row_written", endpoint_id=ACQUIRE_SERVICE_ID)
        return AcquisitionRow(
            doi=doi,
            state="inbox_job_created",
            doi_verified_by=verified_by,
            resolver=candidate.resolver,
            license=candidate.location.license,
            oa_status=oa_status,
            sha256=digest,
            byte_length=len(content),
            evidence_id=evidence_id,
            inbox_job_id=job_id,
        )

    def _guard_once_per_run(self, doi: str, run_id: str) -> None:
        """One row per acquired DOI per run (manifest C1): a repeated acquisition for a DOI
        the run already recorded fails loudly, before any fetch and primary-key trip."""
        for row in read_inbox_jobs_for_run(self._database, run_id):
            if row.doi == doi:
                raise AcquireResolutionError("inbox_row_exists")


def _record_locations(
    location: OaLocation | None, locations: tuple[OaLocation, ...]
) -> tuple[OaLocation, ...]:
    """One record's resolver-returned locations. The ordered ``locations`` tuple is the
    widened shape; the singular ``location`` is the pre-widening fallback every existing
    construction site still uses (FU-M3-52 deletes it once they all populate ``locations``)."""
    return locations or ((location,) if location is not None else ())


def _arxiv_location(url: str) -> OaLocation:
    """One resolver-returned arXiv link as an ``OaLocation``: exactly the returned URL with
    the host derived from it (mirrors ``services._oa_location``). An unusable link is a
    fault, never a skipped candidate."""
    parsed = parse_returnable_url(url, service="arxiv")
    if parsed.scheme not in ("http", "https") or not parsed.host or parsed.userinfo:
        raise DependencyUnavailable("arxiv", "dependency_response_invalid")
    try:
        return OaLocation.from_untrusted({"url": url, "host": parsed.host})
    except ContractInvalid:
        raise DependencyUnavailable("arxiv", "dependency_response_invalid") from None


def sanitised_location(location: OaLocation) -> tuple[InboxOaLocation, bool]:
    """The recorded location: query and fragment dropped, the drop of a query flagged
    (manifest C1 -- the wire URL keeps everything the resolver returned)."""
    raw = parse_returnable_url(location.url, service="acquire")
    scheme: Literal["https", "http"]
    if raw.scheme == "https":
        scheme = "https"
    elif raw.scheme == "http":
        scheme = "http"
    else:  # fail closed: the zone admits no other scheme onto the record
        raise DependencyUnavailable("acquire", "dependency_response_invalid")
    return (
        InboxOaLocation(
            host=location.host,
            scheme=scheme,
            url_without_query_or_fragment=raw.without_query_or_fragment,
        ),
        "?" in location.url,  # a dropped query is flagged (manifest C1)
    )


def _record_ids(run_id: str, digest: str) -> tuple[str, str]:
    """The row ids, derived from the run id and the content hash -- deterministic, no clock,
    no provider text: ``job-<run>-<16 hex>`` and ``ev-acquire-<16 hex>``."""
    return f"job-{run_id}-{digest[:16]}", f"ev-acquire-{digest[:16]}"


def format_utc(clock: float) -> str:
    """The UTC second-precision timestamp an inbox row carries (``martes.inbox/2``)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock))

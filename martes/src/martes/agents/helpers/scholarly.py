"""The scholarly search: one Crossref works-by-query call per invocation (plan S-94; delta
note 2; manifest B2).

``scholarly_search`` is the helper tool whose scholarly records carry a DOI and a title (the
helper templates' requirement for every ``scholarly`` entry): per delta note 2, it performs
**one outbound works-by-query call per invocation** against **Crossref** — the only approved
provider that returns DOI-plus-title works, and the provider whose DOIs the acquisition lane
consumes. The audit row is exactly one, ``provider: "crossref"``.

The call rides the shipped egress machinery and nothing beside it: this module owns one
``EgressTransport`` bound to the existing ``crossref`` service group (the shipped host list,
the shipped zone rules) through ``egress_client``, exactly as every S-93 client does. Nothing
here reads configuration: the polite-pool contact address is an input, as for the S-93
``CrossrefClient``. The documented request is ``GET /v1/works`` with ``query`` (the filtered
vocabulary terms, joined), ``rows`` and ``mailto``; the polite-pool identity is also in the
User-Agent. The response's ``message.items`` are the only thing read, and only a record's
``DOI`` and ``title`` survive into the in-run value: a record's other fields are never read.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from pydantic import TypeAdapter

from martes.agents.helpers.audit import mint_query_id
from martes.audit import AuditWriter
from martes.contracts import Doi, HelperQuery
from martes.egress.errors import DependencyUnavailable
from martes.egress.rules import EgressPolicy
from martes.egress.services import (
    CROSSREF_BASE_URL,
    CROSSREF_SERVICE_ID,
    CROSSREF_WORKS_PREFIX,
    check_status,
)
from martes.egress.transport import (
    REDIRECT_HOPS_EXTENSION,
    EgressTransport,
    ServiceZone,
    egress_client,
)
from martes.egress.useragent import MARTES_USER_AGENT

if TYPE_CHECKING:
    import httpx2

__all__ = [
    "SCHOLARLY_ROWS_MAX",
    "ScholarlyRecord",
    "ScholarlyWorksClient",
    "ScholarlyWorksPage",
]

# The documented ``rows`` bound: the per-page result-count bound, pinned like the Brave
# ``count`` pin (D15 §6.3 -- the request shape never widens). One invocation, one call, this
# many records at most.
SCHOLARLY_ROWS_MAX: Final = 5

# A DOI the record carries: validated against the contract's shape before anything is built
# from it (the same guard the S-93 clients apply at the path; here it guards the value).
_VALID_DOI: Final = TypeAdapter(Doi)


@dataclass(frozen=True, slots=True)
class ScholarlyRecord:
    """One works record's facts, in-run state only: its DOI and its title."""

    doi: str
    title: str


@dataclass(frozen=True, slots=True)
class ScholarlyWorksPage:
    """One scholarly search's outcome: the martes-minted query id and the records returned."""

    # The client's own marker; the ``helper_query`` row never reads it (the row carries the mint).
    query_id: str
    records: tuple[ScholarlyRecord, ...]


def _record_of(item: Mapping[str, Any]) -> ScholarlyRecord | None:
    """One usable record from one works item, or ``None`` when the item cannot be one.

    A record needs a DOI of the documented shape and a non-empty title: the helper's
    ``scholarly`` input requires both. An item missing either is dropped -- one unusable
    record never makes an otherwise usable response a provider fault (F9). The
    response-level floor in ``_records`` still reports a response with no usable record.
    """
    doi_raw = item.get("DOI")
    if not isinstance(doi_raw, str) or not doi_raw:
        return None
    try:
        doi = str(_VALID_DOI.validate_python(doi_raw))
    except ValueError:
        return None
    title_field = item.get("title")
    title = title_field[0] if isinstance(title_field, list) and title_field else None
    if not isinstance(title, str) or not title:
        return None
    return ScholarlyRecord(doi=doi, title=title)


class ScholarlyWorksClient:
    """The Crossref works-by-query client for the helper tool (``service`` zone ``crossref``)."""

    def __init__(self, *, policy: EgressPolicy, audit: AuditWriter, contact: str) -> None:
        if (
            not isinstance(contact, str)
            or not contact
            or not contact.isascii()
            or any(ch.isspace() for ch in contact)
        ):
            raise ValueError("the polite-pool contact address is an ascii, whitespace-free string")
        self._contact = contact
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(CROSSREF_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=CROSSREF_BASE_URL)
        self._headers = {"User-Agent": f"{MARTES_USER_AGENT} (mailto:{contact})"}

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    def _params(self, query: HelperQuery, *, rows: int) -> dict[str, str]:
        """The documented request of one works search: terms, page bound, polite pool."""
        if not isinstance(query, HelperQuery):
            raise TypeError("the query is a HelperQuery value")
        if (
            isinstance(rows, bool)
            or not isinstance(rows, int)
            or not 1 <= rows <= SCHOLARLY_ROWS_MAX
        ):
            raise ValueError(f"rows is 1..{SCHOLARLY_ROWS_MAX}")
        return {"query": " ".join(query.terms), "rows": str(rows), "mailto": self._contact}

    async def search(
        self, query: HelperQuery, *, rows: int = SCHOLARLY_ROWS_MAX
    ) -> ScholarlyWorksPage:
        """One works search over ``query``: the martes-minted query id and the records.

        ``query_id`` is the audit row's own mint (``audit.mint_query_id``): 32 lowercase hex
        drawn at random per call, never derived from the terms.
        """
        params = self._params(query, rows=rows)
        response = await self._client.get(
            CROSSREF_WORKS_PREFIX, params=params, headers=self._headers
        )
        return ScholarlyWorksPage(query_id=mint_query_id(), records=self._records(response))

    def _records(self, response: httpx2.Response) -> tuple[ScholarlyRecord, ...]:
        """``message.items`` as ``ScholarlyRecord`` values, in provider order.

        Two tiers, and only two. The **envelope** -- the status, the body, ``message``,
        ``items``, and any item that is not an object -- is fatal when it is not the documented
        shape. A **record** is one mapping's ``DOI`` and ``title``; an item that yields no usable
        record (a missing or malformed DOI, an absent or empty title) is dropped, never a
        response-level fault, so one malformed item cannot abort an otherwise usable response.
        A response whose every item is dropped is still a provider-shape fault: the floor below
        raises rather than returning a silent nothing. A record may hold more fields; nothing
        but ``DOI`` and ``title`` is read.
        """
        service = CROSSREF_SERVICE_ID
        check_status(
            service,
            response.status_code,
            redirect_hops=response.extensions.get(REDIRECT_HOPS_EXTENSION),
        )
        try:
            parsed: Any = json.loads(response.content)
        except (ValueError, UnicodeDecodeError):
            raise DependencyUnavailable(service, "dependency_response_invalid") from None
        message = parsed.get("message") if isinstance(parsed, dict) else None
        items = message.get("items") if isinstance(message, Mapping) else None
        if not isinstance(items, list) or not items:
            # A works search that answers with no items is an unusable response shape, not an
            # empty result: the caller records the provider fault, never a silent nothing.
            raise DependencyUnavailable(service, "dependency_response_invalid")
        records: list[ScholarlyRecord] = []
        for item in items:
            if not isinstance(item, Mapping):
                # An item that is not an object is an envelope-shape fault, not a
                # record-field defect: the response is not the documented shape.
                raise DependencyUnavailable(service, "dependency_response_invalid")
            record = _record_of(item)
            if record is not None:
                records.append(record)
        if not records:
            # A works search whose items are all unusable is an unusable response, not an
            # empty result: the caller records the provider fault, never a silent nothing.
            raise DependencyUnavailable(service, "dependency_response_invalid")
        return tuple(records)

    async def aclose(self) -> None:
        await self._client.aclose()

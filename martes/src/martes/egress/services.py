"""Thin ``service``-zone clients: Materials Project and OPTIMADE (design T-4).

Each client owns one ``EgressTransport`` bound to its service, so every request it makes passes
the zone rules. Each has an availability or credential check plus one query:

* ``MaterialsProjectClient`` -- host ``api.materialsproject.org``. The key is attached per
  request in the ``x-api-key`` header (S-01 item 4), by this client only. ``check_auth`` makes one
  keyed summary request for one id; ``summary`` filters by elements, excluded elements and
  property ranges (``elements``, ``exclude_elements``, ``<name>_min`` / ``<name>_max``), selects
  fields (``_fields``) and pages with ``_skip`` / ``_limit`` up to a bounded total, in a stable
  ``_sort_fields=material_id`` order; ``database_version`` reads ``/heartbeat``.
* ``OptimadeClient`` -- one provider's structures base URL (``<base>/v1/...``), no credential.
  ``check`` reads ``/v1/info``; ``structures`` runs the filter
  ``elements HAS ALL ... AND nelements=N [AND NOT elements HAS ...]`` with ``page_limit`` and
  ``response_fields`` and follows ``links.next`` up to a bounded total (S-43p).

**Pushdown (S-43p).** Both filters are built from closed values only: element symbols checked
against the symbol pattern, and registry range names checked against the field pattern. No
request text reaches a query string; the OPTIMADE string literal is also quoted and escaped per
the v1 grammar, as a second line. A bound that would exceed the total ``MAX_RECORDS`` is refused.

Status mapping (T-4 "External interfaces"): 401 and 403 raise ``DependencyAuthFailed``, 429
raises ``DependencyRateLimited``, any other non-2xx status or an unusable body raises
``DependencyUnavailable``. Retries are the caller's (C-06 and the runs own their bounded
retries). Nothing here reads configuration: the key, the base URL and the policy are inputs.

A 5xx ``DependencyUnavailable`` carries ``redirect_followed``, read from the transport's
``REDIRECT_HOPS_EXTENSION``: ``False`` only for an int hop count of exactly 0; absent or anything
else reads as followed (fail closed). ``info_probe_degraded`` and ``OptimadeClient.probe`` are the
one place that evidence may become doctor's ``degraded``: an OPTIMADE ``/v1/info`` probe only.
Everything else stays a hard failure.

**M2 clients (seam manifest rows B1-B5).** Five further ``service``-zone clients --
Brave Search API v1 ``web_search``, Crossref REST, OpenAlex, Unpaywall and the arXiv export API --
follow the same pattern, each building **only its documented path and parameters** (a DOI entering
a path is validated against the contract's shape first, so no path is assembled from raw caller
text). Where a provider's own semantics differ from the generic status mapping, the method says
so: a Crossref / OpenAlex / Unpaywall unknown-DOI ``404`` is the not-found outcome (a rejected
nomination), an OpenAlex ``429`` carries the provider's documented reason, and the arXiv exchange
runs under the machine-scoped rate budget's held lease (completion → start). No client stores
provider result text, and the search exchange is bound with the request-derived taint for its
whole call (``persist_text: never``), so the capture tool refuses it -- no proving run can promote
a captured provider response.
"""

from __future__ import annotations

import json
import math
import re
import secrets
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Final

import httpx2
from pydantic import TypeAdapter, ValidationError

from martes.audit import AuditWriter
from martes.contracts import Doi, DoiRecord, HelperQuery, OaLocation, OaStatus, WebSearchResult
from martes.contracts._base import ContractInvalid
from martes.contracts._canonical import canonical_digest
from martes.egress.errors import (
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressError,
    EgressPolicyInvalid,
)
from martes.egress.ratelimit import MachineRateBudget
from martes.egress.rules import EgressPolicy, RateBudgets
from martes.egress.transport import (
    REDIRECT_HOPS_EXTENSION,
    EgressTransport,
    ServiceZone,
    egress_client,
)
from martes.egress.useragent import MARTES_USER_AGENT

__all__ = [
    "MP_BASE_URL",
    "MP_KEY_HEADER",
    "MP_SERVICE_ID",
    "MAX_LIMIT",
    "MAX_RECORDS",
    "MP_ELEMENT_LIST_CHARS",
    "MaterialsProjectClient",
    "MaterialsProjectPage",
    "DEGRADED_TIMEOUT_PHASES",
    "InfoProbe",
    "OptimadeClient",
    "OptimadePage",
    "PropertyBound",
    "ReturnableUrl",
    "SearchResults",
    "ARXIV_BASE_HOST",
    "ARXIV_BASE_URL",
    "ARXIV_QUERY_PATH",
    "ARXIV_SERVICE_ID",
    "BRAVE_BASE_URL",
    "BRAVE_KEY_HEADER",
    "BRAVE_SEARCH_PATH",
    "BRAVE_SERVICE_ID",
    "CROSSREF_BASE_URL",
    "CROSSREF_SERVICE_ID",
    "CROSSREF_WORKS_PREFIX",
    "OPENALEX_BASE_URL",
    "OPENALEX_RATE_REASONS",
    "OPENALEX_SERVICE_ID",
    "UNPAYWALL_BASE_URL",
    "UNPAYWALL_SERVICE_ID",
    "UNPAYWALL_WORK_PREFIX",
    "ArxivClient",
    "BraveSearchClient",
    "CrossrefClient",
    "OpenAlexClient",
    "OpenAlexWork",
    "UnpaywallClient",
    "UnpaywallRecord",
    "arxiv_machine_budget",
    "check_status",
    "info_probe_degraded",
    "optimade_filter",
    "optimade_service_id",
    "parse_returnable_url",
    "plain_decimal",
    "redirect_followed",
]

MP_SERVICE_ID: Final = "materials-project"
MP_BASE_URL: Final = "https://api.materialsproject.org"
MP_KEY_HEADER: Final = "x-api-key"
MP_SUMMARY_PATH: Final = "/materials/summary/"
MP_HEARTBEAT_PATH: Final = "/heartbeat"
MAX_LIMIT: Final = 1000  # the largest single page (MP ``_limit`` is "limited to 1000")
# The most records either client pages up to in one call, whatever the caller asks for. Each
# caller pins its own, smaller bound (``martes.evidence.fetch``); this is the backstop.
MAX_RECORDS: Final = 10_000
MAX_PAGES: Final = 200  # a hard stop on the pages one call follows, whatever the server says
# The MP OpenAPI spec limits ``elements`` and ``exclude_elements`` to 60 characters.
MP_ELEMENT_LIST_CHARS: Final = 60
MP_SORT_FIELDS: Final = "material_id"  # a stable order for ``_skip`` paging
MAX_RANGES: Final = 16
_MAX_DECIMAL_CHARS: Final = 32

_ELEMENT: Final = re.compile(r"[A-Z][a-z]{0,2}")
_FIELD: Final = re.compile(r"[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63})*")
_RANGE_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,47}")
_PROVIDER_ID: Final = re.compile(r"[a-z][a-z0-9]{0,31}")
_OPTIMADE_PREFIX: Final = "optimade-"
# The only timeout phases after a verified TLS session that are read or response timeouts.
DEGRADED_TIMEOUT_PHASES: Final = frozenset({"awaiting_response", "reading_body"})


def redirect_followed(hops: object) -> bool:
    """Whether a response's redirect evidence fails to prove that no redirect was followed.

    ``hops`` is the response's ``REDIRECT_HOPS_EXTENSION`` value. Only an ``int`` (not a
    ``bool``) equal to 0 proves it; absent (``None``) or anything else reads as followed.
    """
    return not (type(hops) is int and hops == 0)


def check_status(service: str, status: int, *, redirect_hops: object = None) -> None:
    """Map a non-2xx status to the named dependency error (T-4).

    ``redirect_hops`` is the response's ``REDIRECT_HOPS_EXTENSION`` value; a 5xx carries it as
    ``redirect_followed`` (``redirect_followed(redirect_hops)``, fail closed).

    ``service``'s own documented credential statuses (``_SERVICE_AUTH_STATUSES``) join the common
    401/403: Brave Search answers an invalid token with 422, so that status raises
    ``DependencyAuthFailed`` for ``search`` and stays an unexpected status everywhere else.
    """
    if 200 <= status < 300:
        return
    if status in (401, 403) or status in _SERVICE_AUTH_STATUSES.get(service, frozenset()):
        raise DependencyAuthFailed(service)
    if status == 429:
        raise DependencyRateLimited(service)
    if 500 <= status < 600:
        raise DependencyUnavailable(
            service,
            "dependency_server_error",
            redirect_followed=redirect_followed(redirect_hops),
        )
    raise DependencyUnavailable(service, "dependency_unexpected_status")


def _is_optimade_service(service: object) -> bool:
    if type(service) is not str or not service.startswith(_OPTIMADE_PREFIX):
        return False
    return _PROVIDER_ID.fullmatch(service.removeprefix(_OPTIMADE_PREFIX)) is not None


def info_probe_degraded(error: BaseException, *, service: str) -> bool:
    """Whether a failed OPTIMADE ``GET <base>/v1/info`` probe has the evidence for ``degraded``.

    Call it only for a failure of ``OptimadeClient.check`` (``OptimadeClient.probe`` does). True
    only when ``service`` is an OPTIMADE provider's id, ``error`` is a ``DependencyUnavailable``
    for that service, and either:

    * ``egress_timeout`` with ``timeout_phase`` in ``DEGRADED_TIMEOUT_PHASES``, ``tls_verified``
      true (``start_tls`` completed in that same hop) and ``hops`` exactly 0; or
    * ``dependency_server_error`` (a 5xx) with ``redirect_followed`` proven ``False``. The 5xx
      came over verified TLS from the rule host by construction (``service`` zone: https only,
      verified, same-host redirects only, SNI and hostname check against the rule host).

    Every other failure, every other service, and every other code is ``False`` (hard). The
    evidence is read from the closed-code attributes only, never from message text.
    """
    if not _is_optimade_service(service) or not isinstance(error, DependencyUnavailable):
        return False
    if error.service != service:
        return False
    if error.reason_code == "egress_timeout":
        return (
            error.timeout_phase in DEGRADED_TIMEOUT_PHASES
            and error.tls_verified is True
            and type(error.hops) is int
            and error.hops == 0
        )
    if error.reason_code == "dependency_server_error":
        return error.redirect_followed is False
    return False


@dataclass(frozen=True)
class InfoProbe:
    """One OPTIMADE ``/v1/info`` probe: the version on success, else the error and whether it
    may be reported ``degraded`` (``info_probe_degraded``)."""

    api_version: str | None
    error: EgressError | None
    degraded: bool


def _json_object(service: str, response: httpx2.Response) -> dict[str, Any]:
    check_status(
        service,
        response.status_code,
        redirect_hops=response.extensions.get(REDIRECT_HOPS_EXTENSION),
    )
    try:
        parsed = json.loads(response.content)
    except (ValueError, UnicodeDecodeError):
        raise DependencyUnavailable(service, "dependency_response_invalid") from None
    if not isinstance(parsed, dict):
        raise DependencyUnavailable(service, "dependency_response_invalid")
    return parsed


def _elements(elements: Sequence[str]) -> list[str]:
    chosen = list(elements)
    if (
        not chosen
        or len(chosen) > 16
        or len(set(chosen)) != len(chosen)
        or any(not isinstance(e, str) or _ELEMENT.fullmatch(e) is None for e in chosen)
    ):
        raise ValueError("elements are 1-16 distinct element symbols")
    return chosen


def _fields(fields: Sequence[str]) -> list[str]:
    chosen = list(fields)
    if (
        not chosen
        or len(chosen) > 64
        or any(not isinstance(f, str) or _FIELD.fullmatch(f) is None for f in chosen)
    ):
        raise ValueError("fields are 1-64 snake_case field names")
    return chosen


def _limit(limit: int) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be 1..{MAX_LIMIT}")
    return limit


def _total(total: int) -> int:
    if isinstance(total, bool) or not isinstance(total, int) or not 1 <= total <= MAX_RECORDS:
        raise ValueError(f"the record bound must be 1..{MAX_RECORDS}")
    return total


def _excluded(elements: Sequence[str]) -> list[str]:
    """Zero to 16 distinct element symbols to leave out (an empty list is the no-filter case)."""
    chosen = list(elements)
    if not chosen:
        return []
    return _elements(chosen)


def plain_decimal(value: float) -> str | None:
    """``value`` as a plain decimal numeral (no exponent), or ``None`` if it has none.

    ``None`` for a ``bool``, a non-number, a non-finite float or a numeral longer than 32
    characters. The Materials Project documents plain decimals only for its range parameters, so
    a bound with no such form is not pushed to a source (the ranker still applies it).
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    text = format(Decimal(repr(value)), "f")
    return text if len(text) <= _MAX_DECIMAL_CHARS else None


@dataclass(frozen=True)
class PropertyBound:
    """A range on one Materials Project summary property.

    ``name`` is the REST base name (``band_gap``, ``k_vrh``, ``nelements``, ...), sent as
    ``<name>_min`` and ``<name>_max`` (both inclusive). ``nelements`` and ``nsites`` take integers;
    the caller rounds a bound inward before it gets here.
    """

    name: str
    minimum: float | None = None
    maximum: float | None = None


def _bound_params(bounds: Sequence[PropertyBound]) -> dict[str, str]:
    chosen = list(bounds)
    if len(chosen) > MAX_RANGES:
        raise ValueError(f"at most {MAX_RANGES} ranges")
    params: dict[str, str] = {}
    for bound in chosen:
        if (
            not isinstance(bound, PropertyBound)
            or not isinstance(bound.name, str)
            or _RANGE_NAME.fullmatch(bound.name) is None
            or (bound.minimum is None and bound.maximum is None)
        ):
            raise ValueError("a range is a registry name with at least one bound")
        for suffix, value in (("min", bound.minimum), ("max", bound.maximum)):
            if value is None:
                continue
            numeral = plain_decimal(value)
            key = f"{bound.name}_{suffix}"
            if numeral is None or key in params:
                raise ValueError("a range bound is a plain decimal, given once")
            params[key] = numeral
    return params


def _is_new(record: Mapping[str, Any], seen: set[str]) -> bool:
    """Whether ``record`` is one not yet collected, by its ``material_id`` (no id: always new)."""
    record_id = record.get("material_id")
    if not isinstance(record_id, str):
        return True
    if record_id in seen:
        return False
    seen.add(record_id)
    return True


@dataclass(frozen=True)
class MaterialsProjectPage:
    """The summary records (every page read), the first page's total and the API version."""

    data: tuple[Mapping[str, Any], ...]
    total_doc: int | None
    api_version: str | None


class MaterialsProjectClient:
    """The Materials Project summary client (``service`` zone, ``materials-project``)."""

    def __init__(self, *, policy: EgressPolicy, audit: AuditWriter, api_key: str) -> None:
        if not isinstance(api_key, str) or not api_key or not api_key.isascii():
            raise EgressPolicyInvalid("materials_project_key_invalid")
        self._key = api_key
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(MP_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=MP_BASE_URL)

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    async def _get(self, path: str, params: Mapping[str, str]) -> dict[str, Any]:
        response = await self._client.get(path, params=params, headers={MP_KEY_HEADER: self._key})
        return _json_object(MP_SERVICE_ID, response)

    async def check_auth(self) -> None:
        """One keyed request for one id. 401/403 raise ``DependencyAuthFailed``."""
        body = await self._get(MP_SUMMARY_PATH, {"_limit": "1", "_fields": "material_id"})
        if not isinstance(body.get("data"), list):
            raise DependencyUnavailable(MP_SERVICE_ID, "dependency_response_invalid")

    async def summary(
        self,
        *,
        elements: Sequence[str],
        fields: Sequence[str],
        limit: int,
        exclude_elements: Sequence[str] = (),
        ranges: Sequence[PropertyBound] = (),
    ) -> MaterialsProjectPage:
        """Summary records containing all ``elements``, with only ``fields``, at most ``limit``.

        ``exclude_elements`` and ``ranges`` filter on the server. ``limit`` is the total bound
        (``1..MAX_RECORDS``): the client pages with ``_skip`` and ``_limit`` (pages of at most
        ``MAX_LIMIT``) until it has ``limit`` records, a short or empty page, a page with no new
        record (a server that ignored ``_skip``) or the reported ``total_doc``. ``total_doc`` is
        the first page's, so a caller can tell the bound cut the answer short.
        """
        params = {
            "elements": ",".join(_elements(elements)),
            "_fields": ",".join(_fields(fields)),
            "_sort_fields": MP_SORT_FIELDS,
        }
        excluded = _excluded(exclude_elements)
        if excluded:
            listed = ",".join(excluded)
            if len(listed) > MP_ELEMENT_LIST_CHARS:
                raise ValueError("the excluded elements list is too long")
            params["exclude_elements"] = listed
        params.update(_bound_params(ranges))
        bound = _total(limit)
        collected: list[Mapping[str, Any]] = []
        seen: set[str] = set()
        offset = 0  # records the server has handed over so far: the next ``_skip``
        total: int | None = None
        version: str | None = None
        for page_number in range(MAX_PAGES):
            size = min(MAX_LIMIT, bound - len(collected))
            page_params = {**params, "_limit": str(size)}
            if offset:
                page_params["_skip"] = str(offset)
            body = await self._get(MP_SUMMARY_PATH, page_params)
            data, meta = body.get("data"), body.get("meta")
            if not isinstance(data, list) or not all(isinstance(d, dict) for d in data):
                raise DependencyUnavailable(MP_SERVICE_ID, "dependency_response_invalid")
            meta = meta if isinstance(meta, dict) else {}
            if page_number == 0:
                reported = meta.get("total_doc")
                if isinstance(reported, int) and not isinstance(reported, bool):
                    total = reported
                reported_version = meta.get("api_version")
                version = reported_version if isinstance(reported_version, str) else None
            fresh = [d for d in data if _is_new(d, seen)]
            collected.extend(fresh)
            offset += len(data)
            if len(data) < size or not fresh or len(collected) >= bound:
                break
            if total is not None and offset >= total:
                break
        return MaterialsProjectPage(data=tuple(collected), total_doc=total, api_version=version)

    async def database_version(self) -> str:
        """The database version ``/heartbeat`` reports (PT-3 records it)."""
        body = await self._get(MP_HEARTBEAT_PATH, {})
        version = body.get("db_version")
        if not isinstance(version, str) or not version:
            raise DependencyUnavailable(MP_SERVICE_ID, "dependency_response_invalid")
        return version

    async def aclose(self) -> None:
        await self._client.aclose()


def optimade_service_id(provider_id: str) -> str:
    """The ``service`` zone id of one OPTIMADE provider: ``optimade-<provider_id>``."""
    if not isinstance(provider_id, str) or _PROVIDER_ID.fullmatch(provider_id) is None:
        raise ValueError("an OPTIMADE provider id is a short lowercase word")
    return f"optimade-{provider_id}"


def _quote(value: str) -> str:
    """An OPTIMADE v1 string literal: double-quoted, ``\\`` and ``"`` escaped (spec 1.3.0)."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def optimade_filter(
    elements: Sequence[str], nelements: int, exclude_elements: Sequence[str] = ()
) -> str:
    """``elements HAS ALL "A","B" AND nelements=N [AND NOT elements HAS "X"]`` (OPTIMADE v1).

    Built from validated element symbols only, each quoted and escaped. Leaving elements out uses
    ``NOT`` and ``HAS`` / ``HAS ANY``, the portable form: both are required by the spec, and
    ``HAS ONLY`` and any "none of" operator are not.
    """
    chosen = _elements(elements)
    if isinstance(nelements, bool) or not isinstance(nelements, int) or not 1 <= nelements <= 118:
        raise ValueError("nelements must be 1..118")
    if nelements < len(chosen):
        raise ValueError("nelements cannot be smaller than the number of required elements")
    text = f"elements HAS ALL {','.join(_quote(e) for e in chosen)} AND nelements={nelements}"
    excluded = _excluded(exclude_elements)
    if set(excluded) & set(chosen):
        raise ValueError("an element cannot be both required and excluded")
    if excluded:
        operator = "HAS ANY" if len(excluded) > 1 else "HAS"
        text += f" AND NOT elements {operator} {','.join(_quote(e) for e in excluded)}"
    return text


@dataclass(frozen=True)
class OptimadePage:
    """The structures read (every page followed) and the last response's ``meta`` object.

    ``meta["more_data_available"]`` is true when the provider said more remained (a ``next`` link
    or the flag), or when the bound cut the pages short.
    """

    data: tuple[Mapping[str, Any], ...]
    meta: Mapping[str, Any]


class OptimadeClient:
    """One OPTIMADE provider's structures endpoint (``service`` zone, ``optimade-<id>``)."""

    def __init__(
        self, *, provider_id: str, base_url: str, policy: EgressPolicy, audit: AuditWriter
    ) -> None:
        self.service_id = optimade_service_id(provider_id)
        try:
            base = httpx2.URL(base_url)
        except (httpx2.InvalidURL, TypeError):
            raise EgressPolicyInvalid("optimade_base_url_invalid") from None
        if base.scheme != "https" or base.query or base.fragment or base.userinfo:
            raise EgressPolicyInvalid("optimade_base_url_invalid")
        listed = {rule.host for rule in policy.service.rules_for(self.service_id)}
        if (base.host or "").lower() not in listed:
            raise EgressPolicyInvalid("optimade_base_url_not_listed")
        self._prefix = base.path.rstrip("/")
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(self.service_id), audit=audit
        )
        origin = f"https://{base.netloc.decode('ascii')}"
        self._origin = httpx2.URL(origin)
        self._client = egress_client(self._transport, base_url=origin)

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    async def check(self) -> str:
        """Read ``/v1/info`` and return the OPTIMADE ``api_version`` the provider reports."""
        response = await self._client.get(f"{self._prefix}/v1/info")
        body = _json_object(self.service_id, response)
        meta = body.get("meta")
        version = meta.get("api_version") if isinstance(meta, dict) else None
        if not isinstance(version, str) or not version:
            raise DependencyUnavailable(self.service_id, "dependency_response_invalid")
        return version

    async def probe(self) -> InfoProbe:
        """``check`` for doctor: an egress error is returned, classified, never raised.

        ``degraded`` is ``info_probe_degraded(error, service=self.service_id)``: this method is
        the ``/v1/info`` scope that function asks for. Any other exception propagates.
        """
        try:
            version = await self.check()
        except EgressError as error:
            return InfoProbe(
                api_version=None,
                error=error,
                degraded=info_probe_degraded(error, service=self.service_id),
            )
        return InfoProbe(api_version=version, error=None, degraded=False)

    async def structures(
        self,
        *,
        elements: Sequence[str],
        nelements: int,
        page_limit: int,
        response_fields: Sequence[str],
        exclude_elements: Sequence[str] = (),
        max_records: int | None = None,
    ) -> OptimadePage:
        """The structures query: all ``elements``, exactly ``nelements``, none of the excluded.

        Follows ``links.next`` until the provider has no more, ``max_records`` records are in hand
        (default: one page), a page is empty, a link repeats or ``MAX_PAGES`` pages were read. A
        ``next`` link must stay on this provider's host and structures path; any other is an
        unusable response. The records are cut to ``max_records``.
        """
        params = {
            "filter": optimade_filter(elements, nelements, exclude_elements),
            "page_limit": str(_limit(page_limit)),
            "response_fields": ",".join(_fields(response_fields)),
        }
        bound = page_limit if max_records is None else _total(max_records)
        path = f"{self._prefix}/v1/structures"
        collected: list[Mapping[str, Any]] = []
        visited: set[str] = set()
        target: str = path
        more = False
        meta: dict[str, Any] = {}
        for _ in range(MAX_PAGES):
            if target == path:
                response = await self._client.get(target, params=params)
            else:
                response = await self._client.get(target)
            body = _json_object(self.service_id, response)
            data, page_meta = body.get("data"), body.get("meta")
            if not isinstance(data, list) or not all(isinstance(d, dict) for d in data):
                raise DependencyUnavailable(self.service_id, "dependency_response_invalid")
            if not isinstance(page_meta, dict):
                raise DependencyUnavailable(self.service_id, "dependency_response_invalid")
            meta = page_meta
            collected.extend(data)
            following = self._next_target(body)
            more = following is not None or meta.get("more_data_available") is True
            if following is None or not data or len(collected) >= bound or following in visited:
                break
            visited.add(following)
            target = following
        if len(collected) > bound:
            del collected[bound:]
            more = True
        return OptimadePage(data=tuple(collected), meta={**meta, "more_data_available": more})

    def _next_target(self, body: Mapping[str, Any]) -> str | None:
        """The ``links.next`` URL of a response: ``None`` on the last page, else a checked URL."""
        links = body.get("links")
        if links is None:
            return None
        if not isinstance(links, dict):
            raise DependencyUnavailable(self.service_id, "dependency_response_invalid")
        link = links.get("next")
        if link is None:
            return None
        href = link.get("href") if isinstance(link, dict) else link
        if not isinstance(href, str) or not href:
            raise DependencyUnavailable(self.service_id, "dependency_response_invalid")
        try:
            url = self._origin.join(href)
        except (httpx2.InvalidURL, TypeError, ValueError):
            raise DependencyUnavailable(self.service_id, "dependency_response_invalid") from None
        if (
            url.scheme != "https"
            or url.userinfo
            or url.fragment
            or (url.host or "").lower() != (self._origin.host or "").lower()
            or url.port != self._origin.port
            or not url.path.startswith(f"{self._prefix}/v1/structures")
        ):
            raise DependencyUnavailable(self.service_id, "dependency_response_invalid")
        return str(url)

    async def aclose(self) -> None:
        await self._client.aclose()


# ------------------------------------------------------------------ M2 external service clients

# --- Brave Search API v1 web search (row B1) ---
BRAVE_SERVICE_ID: Final = "search"
BRAVE_BASE_URL: Final = "https://api.search.brave.com"
BRAVE_SEARCH_PATH: Final = "/res/v1/web/search"
BRAVE_KEY_HEADER: Final = "X-Subscription-Token"
BRAVE_COUNT_MAX: Final = 20  # the documented ``count`` maximum
BRAVE_OFFSET_MAX: Final = 9  # the documented ``offset`` maximum (a zero-based page index)

# --- Crossref REST (row B2) ---
CROSSREF_SERVICE_ID: Final = "crossref"
CROSSREF_BASE_URL: Final = "https://api.crossref.org"
CROSSREF_WORKS_PREFIX: Final = "/v1/works"
CROSSREF_AGENCY_SUFFIX: Final = "/agency"

# --- OpenAlex (row B3) ---
OPENALEX_SERVICE_ID: Final = "openalex"
OPENALEX_BASE_URL: Final = "https://api.openalex.org"
# The one call shape the metering covers: a singleton work lookup. ``OpenAlexClient.work`` reads
# each response's documented rate-limit cost header (``_rate_cost_usd``) into the client's
# accumulator. A future list or search call has a different cost shape and must route its
# response through the same meter, or a run's ``spend_used.openalex_usd`` silently reports zero
# (or a partial sum) for calls it did make.
OPENALEX_WORK_PREFIX: Final = "/works/doi:"
# The documented rate-limit headers a response carries its cost in (help.openalex.org,
# verified 2026-12-11): the request's USD charge, and its credit count as the fallback.
OPENALEX_COST_USD_HEADER: Final = "x-ratelimit-cost-usd"
OPENALEX_CREDITS_HEADER: Final = "x-ratelimit-credits-used"
# One OpenAlex credit is **$0.0001**. ``x-ratelimit-credits-used`` is an integer credit count,
# not USD, so the fallback multiplies by this value (help.openalex.org published rate table and
# ``openapi.json``, 2026-12-11; a live capture pairs ``credits-used: 1`` with
# ``cost-usd: 0.0001``). Reading the count 1:1 would overcount 10,000x.
OPENALEX_CREDIT_USD: Final = 1e-4
# The documented ``429`` reasons (help.openalex.org, verified 2026-12-03): the only reasons an
# OpenAlex rate-limit error carries, so no arbitrary provider string enters a ``reason_code``.
OPENALEX_RATE_REASONS: Final = frozenset(
    {
        "requests_per_second",
        "broad_boolean_query",
        "wide_or_filter",
        "semantic_search",
        "daily_budget",
    }
)

# --- Unpaywall (row B4) ---
UNPAYWALL_SERVICE_ID: Final = "unpaywall"
UNPAYWALL_BASE_URL: Final = "https://api.unpaywall.org"
UNPAYWALL_WORK_PREFIX: Final = "/v2"
UNPAYWALL_HOST_TYPES: Final = frozenset({"publisher", "repository"})

# --- the arXiv export API (row B5) ---
ARXIV_SERVICE_ID: Final = "arxiv"
ARXIV_BASE_HOST: Final = "export.arxiv.org"
ARXIV_BASE_URL: Final = f"https://{ARXIV_BASE_HOST}"
ARXIV_QUERY_PATH: Final = "/api/query"
# An arXiv id in one of the two documented shapes: ``2106.12345`` (optionally ``vN``) or the
# canonical old form ``hep-th/9901001`` / ``math.GT/0309136`` (optionally ``vN``). An id only
# reaches the query string once this has passed.
_ARXIV_ID: Final = re.compile(r"(?:[a-z\-]+(?:\.[A-Z]{2})?/\d{7}|\d{4}\.\d{4,5})(?:v\d+)?")
# The Atom 1.0 namespace of the export API's feed document.
_ATOM: Final = "{http://www.w3.org/2005/Atom}"

# Per-service statuses the service itself documents as a credential rejection, beyond the
# common 401/403. Brave Search answers an invalid subscription token with 422
# ``SUBSCRIPTION_TOKEN_INVALID`` (seam manifest B1), and its client validates every request
# parameter before dispatch (``BraveSearchClient._params``), so a 422 from ``search`` cannot
# be a malformed request. No other service has such a status; an unknown service id defaults
# to none, so 422 stays an unexpected status there (fail closed).
_SERVICE_AUTH_STATUSES: Final[dict[str, frozenset[int]]] = {
    BRAVE_SERVICE_ID: frozenset({422}),
}

_dois: Final = TypeAdapter(Doi)
_statuses: Final = TypeAdapter(OaStatus)


def _doi(value: str) -> str:
    """A DOI the client may build a path from: the contract's shape, with no query or fragment.

    The contract's pattern admits ``?`` and ``#``; a path built around either would smuggle
    something past the documented path, so a DOI holding one is refused here.
    """
    if not isinstance(value, str):
        raise ValueError("a doi is a 10.x/suffix identifier")
    try:
        doi: str = _dois.validate_python(value)
    except ValidationError:
        raise ValueError("a doi is a 10.x/suffix identifier") from None
    if "?" in doi or "#" in doi:
        raise ValueError("a doi carries no query or fragment")
    return doi


def _required_text(value: object, service: str) -> str:
    """A provider string field that must be present; anything else is an unusable response."""
    if not isinstance(value, str) or not value:
        raise DependencyUnavailable(service, "dependency_response_invalid")
    return value


def _provider_text(value: object, service: str) -> str | None:
    """A provider's text field, or ``None`` when absent.

    Crossref's documented ``message.title`` is an array of strings; a provider that answers a
    bare string is accepted too. Anything else (a number, an object, a mixed array) is an
    unusable response, never coerced to text. The returned value is hashed by the caller and
    is never stored.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return value or None
    if isinstance(value, list) and all(isinstance(part, str) for part in value):
        return " ".join(part for part in value if part) or None
    raise DependencyUnavailable(service, "dependency_response_invalid")


def _str_or_none(value: object, service: str) -> str | None:
    """A documented string-or-null field: null is ``None``, an empty string is absence, any
    other non-string is an unusable response."""
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise DependencyUnavailable(service, "dependency_response_invalid")
    return value


def _oa_status(value: object, service: str) -> str | None:
    """A documented open-access status, or ``None``; anything not a string is unusable, and a
    string outside the contract's shape fails closed (the value is never invented)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise DependencyUnavailable(service, "dependency_response_invalid")
    try:
        return _statuses.validate_python(value)
    except ValidationError:
        raise DependencyUnavailable(service, "dependency_response_invalid") from None


def _returnable_url(url: str, service: str) -> str:
    """The URL, safe to hand over: exactly the provider's own text, after one bound.

    It must parse as an absolute ``http``/``https`` URL with a host and no userinfo. Never
    rewritten, never re-derived from an id: a returned URL that stops being the returned URL
    stops being provable provenance.
    """
    try:
        origin = httpx2.URL(url)
    except (httpx2.InvalidURL, TypeError, ValueError):
        raise DependencyUnavailable(service, "dependency_response_invalid") from None
    if origin.scheme not in ("http", "https") or not origin.host or origin.userinfo:
        raise DependencyUnavailable(service, "dependency_response_invalid")
    return url


def _oa_location(url: str, license: str | None, service: str) -> OaLocation:
    """The resolver-returned OA location as the in-memory ``OaLocation`` value, with the host
    derived from the returned URL itself."""
    parsed = httpx2.URL(_returnable_url(url, service))
    host = (parsed.host or "").lower()
    if not host:
        raise DependencyUnavailable(service, "dependency_response_invalid")
    try:
        return OaLocation.from_untrusted({"url": url, "host": host, "license": license})
    except ContractInvalid:
        raise DependencyUnavailable(service, "dependency_response_invalid") from None


def _admits(entry: Mapping[str, Any], service: str) -> bool:
    """Whether one location enters the candidate set: an explicit ``is_oa: false`` excludes it,
    the best location included; an absent ``is_oa`` is unknown and admits. A present value that
    is not a boolean is an unusable response, never coerced."""
    value = entry.get("is_oa")
    if value is None:
        return True
    if not isinstance(value, bool):
        raise DependencyUnavailable(service, "dependency_response_invalid")
    return value


def _ordered_locations(
    best: object,
    entries: object,
    *,
    pdf_key: str,
    landing_keys: tuple[str, ...],
    service: str,
) -> tuple[OaLocation, ...]:
    """The one candidate-selection rule the OpenAlex and Unpaywall adapters share (S58).

    The candidate set is ``best_oa_location`` in full plus every other array entry carrying a
    PDF URL (``pdf_key``); a non-best entry with no PDF URL is no candidate. Candidates are
    ordered PDF-bearing first in encounter order -- the best location first when it carries a
    file, then the array's own order -- and the best location's landing URL follows last, only
    when its best carried no file. An entry with explicit ``is_oa: false`` is skipped, the best
    included; chosen URLs are deduped, first occurrence wins.

    The order is a pure function of the payload: ``seen`` is a membership set only, never an
    ordering input. An unusable URL in the candidate set is the service's
    ``dependency_response_invalid`` fault, exactly as ``_oa_location`` raises it -- never a
    silently discarded provider location.
    """
    best_entry = best if isinstance(best, Mapping) else None
    array = (
        entries if isinstance(entries, Sequence) and not isinstance(entries, (str, bytes)) else ()
    )

    ordered: list[tuple[str, str | None]] = []
    seen: set[str] = set()

    def take(url: str, licence: str | None) -> None:
        if url in seen:  # membership only: the append order is the order
            return
        seen.add(url)
        ordered.append((url, licence))

    landing: tuple[str, str | None] | None = None
    if best_entry is not None and _admits(best_entry, service):
        pdf = _str_or_none(best_entry.get(pdf_key), service)
        if pdf is not None:
            take(pdf, _str_or_none(best_entry.get("license"), service))
        else:
            for key in landing_keys:
                landing_url = _str_or_none(best_entry.get(key), service)
                if landing_url is not None:
                    landing = (landing_url, _str_or_none(best_entry.get("license"), service))
                    break
    for entry in array:
        if not isinstance(entry, Mapping):
            continue
        pdf = _str_or_none(entry.get(pdf_key), service)
        if pdf is None:
            continue  # a non-best entry without a PDF URL is not a candidate
        if not _admits(entry, service):
            continue
        take(pdf, _str_or_none(entry.get("license"), service))
    if landing is not None:
        take(*landing)
    return tuple(_oa_location(url, licence, service) for url, licence in ordered)


@dataclass(frozen=True)
class ReturnableUrl:
    """A provider-returned URL after C-04's provenance bound, parsed by C-04's own parser.

    ``host`` is lowercased and empty when the URL names no host; ``userinfo`` reports whether
    the URL carries userinfo. The caller applies its scheme/host/userinfo policy, exactly as
    ``_returnable_url`` does for the service clients.
    """

    scheme: str
    host: str
    userinfo: bool
    without_query_or_fragment: str


def parse_returnable_url(url: str, *, service: str) -> ReturnableUrl:
    """Parse ``url`` with C-04's parser; a parse failure is the service's invalid-response
    fault (``dependency_response_invalid``), never a raw client exception escaping C-04."""
    try:
        parsed = httpx2.URL(url)
    except (httpx2.InvalidURL, TypeError, ValueError):
        raise DependencyUnavailable(service, "dependency_response_invalid") from None
    return ReturnableUrl(
        scheme=parsed.scheme,
        host=(parsed.host or "").lower(),
        userinfo=bool(parsed.userinfo),
        without_query_or_fragment=str(parsed.copy_with(query=None, fragment=None)),
    )


@dataclass(frozen=True)
class SearchResults:
    """One web search's outcome: the martes-minted query id and the surviving results.

    A result on a blocklisted host is dropped whole before these values exist; the provider's
    echo of the query is never read, and no provider-issued identifier is stored. Nothing on
    one of these values enters a persisted sink (a row, a snapshot, a manifest or a log line).
    """

    query_id: str
    results: tuple[WebSearchResult, ...]


class BraveSearchClient:
    """The Brave Search API v1 web-search client (``service`` zone ``search``; row B1).

    One GET of the documented endpoint with the query's vocabulary terms and the pinned request
    shape: ``count`` (1..20 documented) and ``offset`` (0..9 documented), ``extra_snippets`` and
    ``text_decorations`` false (the request shape never widens). The endpoint is
    also documented for POST; the shipped service rules admit GET, so GET and these parameters
    only are built. No client reads configuration: the key is an input.

    The subscription key is the ``X-Subscription-Token`` header, attached by this client and to
    this host only: never in a URL or query string, never in an error, a log line or a returned
    value, and (transport ``CREDENTIAL_HEADERS``) stripped before any redirect hop.

    **The capture class is ``persist_text: never``**, bound as the request-derived taint for
    the whole exchange: the capture tool refuses every hop of a search call, so no proving run
    can promote a captured provider response.
    ``query.original``, Brave's echo of the query text, is never read -- the results are the
    provider's ``web.results``, hosted by the ``url`` each carries; a blocklisted host's result
    is dropped whole before the caller sees it.
    """

    def __init__(self, *, policy: EgressPolicy, audit: AuditWriter, api_key: str) -> None:
        if not isinstance(api_key, str) or not api_key or not api_key.isascii():
            raise EgressPolicyInvalid("search_key_invalid")
        self._key = api_key
        self._blocked = frozenset(policy.blocked_hosts)
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(BRAVE_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=BRAVE_BASE_URL)

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    @staticmethod
    def _params(query: HelperQuery, *, count: int, offset: int) -> dict[str, str]:
        """The documented request of one web search: the terms plus the pinned shape."""
        if not isinstance(query, HelperQuery):
            raise TypeError("the query is a HelperQuery value")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or not 1 <= count <= BRAVE_COUNT_MAX
        ):
            raise ValueError(f"count is 1..{BRAVE_COUNT_MAX}")
        if (
            isinstance(offset, bool)
            or not isinstance(offset, int)
            or not 0 <= offset <= BRAVE_OFFSET_MAX
        ):
            raise ValueError(f"offset is 0..{BRAVE_OFFSET_MAX}")
        return {
            "q": " ".join(query.terms),
            "count": str(count),
            "offset": str(offset),
            "extra_snippets": "false",
            "text_decorations": "false",
        }

    async def search(self, query: HelperQuery, *, count: int, offset: int = 0) -> SearchResults:
        """One web search over ``query``: the martes-minted query id and the surviving results."""
        params = self._params(query, count=count, offset=offset)
        # Deferred past the package import cycle (martes.evidence imports this module's
        # clients): this binding is what makes the capture tool refuse every hop of
        # the exchange (``persist_text: never`` / ``request_derived``).
        from martes.evidence.taint import FetchBody, fetch_scope

        with fetch_scope(FetchBody(service=BRAVE_SERVICE_ID, params=tuple(params.items()))):
            response = await self._client.get(
                BRAVE_SEARCH_PATH, params=params, headers={BRAVE_KEY_HEADER: self._key}
            )
        return SearchResults(query_id=secrets.token_hex(8), results=self._results(response))

    def _results(self, response: httpx2.Response) -> tuple[WebSearchResult, ...]:
        """The ``web.results`` of the response as ``WebSearchResult`` values; ``()`` when the
        search returned none. The nesting is the documented one; the query echo
        (``query.original``) is never read."""
        parsed = _json_object(BRAVE_SERVICE_ID, response)
        web = parsed.get("web")
        entries = web.get("results") if isinstance(web, dict) else None
        if entries is None:
            return ()
        if not isinstance(entries, list):
            raise DependencyUnavailable(BRAVE_SERVICE_ID, "dependency_response_invalid")
        results = [self._result(entry) for entry in entries]
        return tuple(result for result in results if result is not None)

    def _result(self, entry: object) -> WebSearchResult | None:
        """One documented result entry, or ``None`` when its host is blocklisted (dropped
        whole -- never half a result)."""
        if not isinstance(entry, dict):
            raise DependencyUnavailable(BRAVE_SERVICE_ID, "dependency_response_invalid")
        url = _required_text(entry.get("url"), BRAVE_SERVICE_ID)
        title = _str_or_none(entry.get("title"), BRAVE_SERVICE_ID)
        snippet = _str_or_none(entry.get("description"), BRAVE_SERVICE_ID)
        origin = httpx2.URL(_returnable_url(url, BRAVE_SERVICE_ID))
        host = (origin.host or "").lower()
        if not host:
            raise DependencyUnavailable(BRAVE_SERVICE_ID, "dependency_response_invalid")
        if host in self._blocked:
            return None
        try:
            return WebSearchResult.from_untrusted(
                {"url": url, "host": host, "title": title, "snippet": snippet}
            )
        except ContractInvalid:
            raise DependencyUnavailable(BRAVE_SERVICE_ID, "dependency_response_invalid") from None

    async def aclose(self) -> None:
        await self._client.aclose()


class CrossrefClient:
    """The Crossref REST work client (``service`` zone ``crossref``; row B2).

    Identity is the documented polite pool, twice: a ``?mailto=`` parameter on every request
    and a ``mailto:`` contact in the User-Agent (both HTTPS-only, both to Crossref only). The
    two documented paths are ``work`` and ``agency``. No credential exists.

    Crossref's unknown-DOI answer is an HTTP ``404``: both methods return ``None`` for it --
    the not-found outcome the caller treats as a rejected nomination, never an error.
    """

    def __init__(self, *, policy: EgressPolicy, audit: AuditWriter, contact: str) -> None:
        if (
            not isinstance(contact, str)
            or not contact
            or not contact.isascii()
            or any(ch.isspace() for ch in contact)
        ):
            raise EgressPolicyInvalid("crossref_contact_invalid")
        self._contact = contact
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(CROSSREF_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=CROSSREF_BASE_URL)
        self._headers = {"User-Agent": f"{MARTES_USER_AGENT} (mailto:{contact})"}

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    async def _works(self, doi: str, *, agency: bool) -> httpx2.Response:
        path = f"{CROSSREF_WORKS_PREFIX}/{_doi(doi)}"
        if agency:
            path += CROSSREF_AGENCY_SUFFIX
        return await self._client.get(path, params={"mailto": self._contact}, headers=self._headers)

    async def work(self, doi: str) -> DoiRecord | None:
        """The DOI verification: the work object of ``/v1/works/{doi}`` as a fact value.

        The title and abstract are reduced to their canonical digests before the body is
        dropped: no provider text is carried on the record, and no other method sees it.
        """
        response = await self._works(doi, agency=False)
        if response.status_code == 404:
            return None
        body = _json_object(CROSSREF_SERVICE_ID, response)
        message = body.get("message")
        if not isinstance(message, dict):
            raise DependencyUnavailable(CROSSREF_SERVICE_ID, "dependency_response_invalid")
        return DoiRecord(
            doi=_doi(doi),
            verified_by="crossref",
            title_sha256=canonical_digest(
                _provider_text(message.get("title"), CROSSREF_SERVICE_ID)
            ),
            abstract_sha256=canonical_digest(
                _provider_text(message.get("abstract"), CROSSREF_SERVICE_ID)
            ),
        )

    async def agency(self, doi: str) -> str | None:
        """The registration agency's label from ``/v1/works/{doi}/agency``, or ``None`` for
        Crossref's unknown-DOI answer. The label is the documented ``message.agency.label``."""
        response = await self._works(doi, agency=True)
        if response.status_code == 404:
            return None
        body = _json_object(CROSSREF_SERVICE_ID, response)
        message = body.get("message")
        agency = message.get("agency") if isinstance(message, dict) else None
        if not isinstance(agency, dict):
            raise DependencyUnavailable(CROSSREF_SERVICE_ID, "dependency_response_invalid")
        return _required_text(agency.get("label"), CROSSREF_SERVICE_ID)

    async def aclose(self) -> None:
        await self._client.aclose()


@dataclass(frozen=True)
class OpenAlexWork:
    """One DOI's verification facts and its ordered open-access locations, as one work record
    returned them. ``location`` is the first ordered location, or ``None``; ``locations`` is
    the whole candidate set (``_ordered_locations``)."""

    record: DoiRecord
    location: OaLocation | None
    locations: tuple[OaLocation, ...] = ()


def _rate_reason(response: httpx2.Response) -> str | None:
    """The documented rate-limit reason in a 429 body, or ``None``.

    Only the closed documented set (``OPENALEX_RATE_REASONS``) is carried; anything else falls
    back to the default code, so no arbitrary provider string can enter a ``reason_code``.
    """
    try:
        parsed = json.loads(response.content)
    except (ValueError, UnicodeDecodeError):
        return None
    reason = parsed.get("reason") if isinstance(parsed, dict) else None
    return reason if isinstance(reason, str) and reason in OPENALEX_RATE_REASONS else None


def _openalex_abstract(index: object) -> str | None:
    """OpenAlex's ``abstract_inverted_index`` rebuilt as text, or ``None`` when absent.

    The index maps each word to its positions. Only the canonical token multiset is hashed
    (``contracts/_canonical.py``), so the rebuilt word order does not affect the digest.
    """
    if not isinstance(index, dict):
        return None
    positions: dict[int, str] = {}
    for word, spots in index.items():
        if not isinstance(word, str) or not isinstance(spots, list):
            continue
        for spot in spots:
            if isinstance(spot, int):
                positions[spot] = word
    return " ".join(positions[key] for key in sorted(positions)) or None


def _rate_cost_usd(headers: Mapping[str, str]) -> float | None:
    """One response's USD cost from the documented rate-limit headers, or ``None``.

    ``x-ratelimit-cost-usd`` is read first as USD. When it is absent or unusable, the fallback
    reads ``x-ratelimit-credits-used`` -- an integer credit **count**, not USD -- and converts it
    at ``OPENALEX_CREDIT_USD`` (``1e-4`` USD per credit); a 1:1 read would overcount 10,000x. A
    value that is absent, unparseable, negative or non-finite from **both** headers yields
    ``None`` so the caller preserves its accumulator: an unusable header never resets the meter
    and never raises.
    """
    for name, multiplier in (
        (OPENALEX_COST_USD_HEADER, 1.0),
        (OPENALEX_CREDITS_HEADER, OPENALEX_CREDIT_USD),
    ):
        raw = headers.get(name)
        if raw is None:
            continue
        try:
            value = float(raw)
        except (TypeError, ValueError):
            continue
        if math.isfinite(value) and value >= 0.0:
            return value * multiplier
    return None


class OpenAlexClient:
    """The OpenAlex work client (``service`` zone ``openalex``; row B3).

    The key travels in the ``Authorization: Bearer`` header only -- never a ``?api_key=``
    parameter, which would put the key into a URL a record could log. The documented path is
    ``/works/doi:{doi}``, answered with the bare work object; a 404 is the unknown-DOI outcome
    (``None``). A 429 raises ``DependencyRateLimited`` with the provider's documented reason
    (``daily_budget`` and friends -- spend-visible per row B3).

    The location objects are the documented ones (``pdf_url``, ``landing_page_url``,
    ``license``; help.openalex.org, verified 2026-12-03). The whole ``locations`` array is
    read under the shared candidate rule (``_ordered_locations``): ``best_oa_location`` in
    full plus every other entry carrying a ``pdf_url``, PDF-bearing candidates first in
    encounter order and the best location's landing URL last only when its best carries no
    file; ``is_oa: false`` is skipped and chosen URLs are deduped. ``location`` is the first
    ordered location, with the host derived from each returned URL.

    **Cost metering.** ``openalex_usd`` accumulates the per-request USD each ``work`` response
    reports in ``x-ratelimit-cost-usd`` (falling back to ``x-ratelimit-credits-used`` -- an
    integer credit count -- converted to USD at ``OPENALEX_CREDIT_USD``, ``1e-4``). Only the
    singleton ``work`` call shape is metered (``OPENALEX_WORK_PREFIX``): a future list or search
    call must read its response through the same meter or the run silently under-reports.
    """

    def __init__(self, *, policy: EgressPolicy, audit: AuditWriter, api_key: str) -> None:
        if not isinstance(api_key, str) or not api_key or not api_key.isascii():
            raise EgressPolicyInvalid("openalex_key_invalid")
        self._key = api_key
        self._openalex_usd = 0.0
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(OPENALEX_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=OPENALEX_BASE_URL)

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    @property
    def openalex_usd(self) -> float:
        """The run's accumulated OpenAlex USD, read from each ``work`` response's cost header.

        A singleton-only run whose responses carry no cost stays ``0.0``; an absent or unusable
        header preserves the accumulated value (``_rate_cost_usd`` returns ``None``).
        """
        return self._openalex_usd

    async def work(self, doi: str) -> OpenAlexWork | None:
        """The work record of ``/works/doi:{doi}``: its verification facts and ordered
        locations."""
        validated = _doi(doi)
        response = await self._client.get(
            f"{OPENALEX_WORK_PREFIX}{validated}",
            headers={"Authorization": f"Bearer {self._key}"},
        )
        cost = _rate_cost_usd(response.headers)
        if cost is not None:
            self._openalex_usd += cost
        if response.status_code == 429:
            raise DependencyRateLimited(
                OPENALEX_SERVICE_ID, _rate_reason(response) or "dependency_rate_limited"
            )
        if response.status_code == 404:
            return None
        body = _json_object(OPENALEX_SERVICE_ID, response)
        access = body.get("open_access")
        # The two digests are canonicalised here, exactly as the Crossref client does, so the
        # admission compare has a provider-independent title/abstract even when Crossref is
        # unreachable or unconfigured. No provider text leaves
        # this method: only the digests are carried.
        title = body.get("title")
        if not isinstance(title, str) or not title.strip():
            title = body.get("display_name")
        record = DoiRecord(
            doi=validated,
            verified_by="openalex",
            oa_status=_oa_status(
                access.get("oa_status") if isinstance(access, dict) else None,
                OPENALEX_SERVICE_ID,
            ),
            title_sha256=canonical_digest(title if isinstance(title, str) else None),
            abstract_sha256=canonical_digest(
                _openalex_abstract(body.get("abstract_inverted_index"))
            ),
        )
        locations = self._locations(body)
        return OpenAlexWork(
            record=record,
            location=locations[0] if locations else None,
            locations=locations,
        )

    def _locations(self, body: Mapping[str, Any]) -> tuple[OaLocation, ...]:
        """The record's ordered candidate set under the shared rule (``_ordered_locations``)."""
        return _ordered_locations(
            body.get("best_oa_location"),
            body.get("locations"),
            pdf_key="pdf_url",
            landing_keys=("landing_page_url",),
            service=OPENALEX_SERVICE_ID,
        )

    async def aclose(self) -> None:
        await self._client.aclose()


@dataclass(frozen=True)
class UnpaywallRecord:
    """One DOI's open-access answer: the overall facts and the ordered locations carried.
    ``location`` is the first ordered location, or ``None``; ``locations`` is the whole
    candidate set (``_ordered_locations``)."""

    is_oa: bool
    oa_status: str | None
    host_type: str | None
    location: OaLocation | None
    locations: tuple[OaLocation, ...] = ()


class UnpaywallClient:
    """The Unpaywall DOI client (``service`` zone ``unpaywall``; row B4).

    One path only, the documented record lookup ``/v2/{doi}``, with the email parameter last
    (the service's only identity; never ``/v2/search``, retired 2026-09-18 with 410). No
    credential exists. No configuration is read: the contact address is an input.

    The location objects carry ``url_for_pdf`` / ``url_for_landing_page`` / ``url``,
    ``license`` and ``host_type`` (unpaywall.org/data-format, verified 2026-12-03). The whole
    ``oa_locations`` array is read under the shared candidate rule (``_ordered_locations``):
    ``best_oa_location`` in full plus every other entry carrying a ``url_for_pdf``,
    PDF-bearing candidates first in encounter order and the best location's landing URL last
    only when its best carries no file, the landing chain falling back to the entry's own
    ``url``; ``is_oa: false`` is skipped and chosen URLs are deduped. ``location`` is the first
    ordered location, with the host derived from each returned URL; ``host_type`` stays the
    best location's fact.
    """

    def __init__(self, *, policy: EgressPolicy, audit: AuditWriter, email: str) -> None:
        if (
            not isinstance(email, str)
            or not email
            or not email.isascii()
            or any(ch.isspace() for ch in email)
        ):
            raise EgressPolicyInvalid("unpaywall_email_invalid")
        self._email = email
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(UNPAYWALL_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=UNPAYWALL_BASE_URL)

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    async def work(self, doi: str) -> UnpaywallRecord | None:
        """The record of ``/v2/{doi}``: ``None`` is the unknown-DOI answer."""
        validated = _doi(doi)
        response = await self._client.get(
            f"{UNPAYWALL_WORK_PREFIX}/{validated}", params={"email": self._email}
        )
        if response.status_code == 404:
            return None
        body = _json_object(UNPAYWALL_SERVICE_ID, response)
        if not isinstance(body.get("is_oa"), bool):
            raise DependencyUnavailable(UNPAYWALL_SERVICE_ID, "dependency_response_invalid")
        is_oa: bool = body["is_oa"]
        best = body.get("best_oa_location")
        best = best if isinstance(best, dict) else None
        host_type = None
        if best is not None:
            named = _str_or_none(best.get("host_type"), UNPAYWALL_SERVICE_ID)
            if named is not None and named not in UNPAYWALL_HOST_TYPES:
                raise DependencyUnavailable(UNPAYWALL_SERVICE_ID, "dependency_response_invalid")
            host_type = named
        status = _oa_status(body.get("oa_status"), UNPAYWALL_SERVICE_ID)
        locations = self._locations(body)
        return UnpaywallRecord(
            is_oa=is_oa,
            oa_status=status,
            host_type=host_type,
            location=locations[0] if locations else None,
            locations=locations,
        )

    def _locations(self, body: Mapping[str, Any]) -> tuple[OaLocation, ...]:
        """The record's ordered candidate set under the shared rule (``_ordered_locations``)."""
        return _ordered_locations(
            body.get("best_oa_location"),
            body.get("oa_locations"),
            pdf_key="url_for_pdf",
            landing_keys=("url_for_landing_page", "url"),
            service=UNPAYWALL_SERVICE_ID,
        )

    async def aclose(self) -> None:
        await self._client.aclose()


def arxiv_machine_budget(budgets: RateBudgets, *, state_path: str) -> MachineRateBudget:
    """The machine-scoped budget the arXiv exchange draws on: the shipped ``arxiv`` budget's
    scope (both arXiv hosts, the loaded interval), with its one state file at ``state_path``
    under the run's data directory."""
    rate = budgets.budget_for_service(ARXIV_SERVICE_ID)
    if rate is None:
        raise EgressPolicyInvalid("arxiv_rate_budget_missing")
    return MachineRateBudget(
        service=ARXIV_SERVICE_ID,
        state_path=state_path,
        hosts=rate.hosts,
        min_interval_seconds=rate.min_interval_seconds,
    )


class ArxivClient:
    """The arXiv export API client (``service`` zone ``arxiv``; row B5).

    One documented path, the Atom ``query`` method, ``id_list``-keyed with the run's validated
    arXiv ids. The client holds the machine budget's lease across the **whole exchange** --
    admission (which may have waited out the recorded completion under the held lock) through
    the response and its parse, the lease released only once the result is in hand or the
    exchange failed -- so the budget measures the ToU's completion → start interval exactly
    and admits at most one request in flight (``MachineRateBudget``; the cross-machine half of
    the ToU is disclosed, not claimed). Wait too long for the budget and
    the exchange never starts: ``DependencyRateLimited``.

    The PDF link returned is **the URL the Atom response carried** (``title="pdf"``, in entry
    order), never one constructed from an id: constructing it is how a request stops matching
    what the provider authorised. Provider entry text (titles, abstracts) is never read.
    """

    def __init__(
        self, *, policy: EgressPolicy, audit: AuditWriter, budget: MachineRateBudget
    ) -> None:
        if not isinstance(budget, MachineRateBudget) or not budget.covers(ARXIV_BASE_HOST):
            raise EgressPolicyInvalid("arxiv_budget_host_mismatch")
        self._budget = budget
        self._wait_seconds = policy.service.limits.timeout_seconds
        self._transport = EgressTransport(
            policy=policy, zone=ServiceZone(ARXIV_SERVICE_ID), audit=audit
        )
        self._client = egress_client(self._transport, base_url=ARXIV_BASE_URL)

    @property
    def transport(self) -> EgressTransport:
        return self._transport

    async def pdf_links(self, ids: Sequence[str]) -> tuple[str, ...]:
        """The ``title="pdf"`` links the Atom response carries for ``ids``, in entry order --
        the resolver-returned URLs the ``acquire`` zone admits for these DOIs."""
        listed = _arxiv_ids(ids)
        lease = await self._budget.acquire(max_wait_seconds=self._wait_seconds)
        try:
            response = await self._client.get(
                ARXIV_QUERY_PATH, params={"id_list": ",".join(listed)}
            )
            return _arxiv_links(response)
        finally:
            lease.complete()

    async def aclose(self) -> None:
        await self._client.aclose()


def _arxiv_ids(ids: Sequence[str]) -> list[str]:
    """The id list's members, each in a documented arXiv id shape; at least one is given."""
    listed = list(ids)
    if not listed or any(
        not isinstance(id_, str) or _ARXIV_ID.fullmatch(id_) is None for id_ in listed
    ):
        raise ValueError("ids are documented arXiv ids, one or more")
    return listed


def _arxiv_links(response: httpx2.Response) -> tuple[str, ...]:
    """The ``title="pdf"`` links of an Atom response, in entry order (never constructed).

    A non-2xx status maps through ``check_status``; a body the Atom parser cannot read, or a
    document whose root is not a feed, is an unusable response.
    """
    check_status(
        ARXIV_SERVICE_ID,
        response.status_code,
        redirect_hops=response.extensions.get(REDIRECT_HOPS_EXTENSION),
    )
    try:
        # stdlib only (the budget step pinned no new dependency): the exchange runs over the
        # pinned ``https`` service host with a size-capped body, and only a provider-controlled
        # document reaching this parser is the residual -- a DoS, never a sink. Disclosed.
        root = ET.fromstring(response.content)  # noqa: S314 - see the comment above
    except ET.ParseError:
        raise DependencyUnavailable(ARXIV_SERVICE_ID, "dependency_response_invalid") from None
    if root.tag != f"{_ATOM}feed":
        raise DependencyUnavailable(ARXIV_SERVICE_ID, "dependency_response_invalid")
    links: list[str] = []
    for entry in root.findall(f"{_ATOM}entry"):
        for link in entry.findall(f"{_ATOM}link"):
            if link.attrib.get("title") != "pdf":
                continue
            links.append(
                _returnable_url(
                    _required_text(link.attrib.get("href"), ARXIV_SERVICE_ID), ARXIV_SERVICE_ID
                )
            )
    return tuple(links)

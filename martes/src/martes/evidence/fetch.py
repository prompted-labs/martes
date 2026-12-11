"""The database fetch: Materials Project plus every listed OPTIMADE provider (design C-07;
plan S-43).

``EvidenceFetcher.fetch`` plans the queries from a ``QuerySpec`` (``martes.evidence.plan``), asks
each source through its ``service``-zone client (C-04: the zone rules, the rate limits and the
audit rows all apply, because the clients own the transport), normalises what comes back into
evidence rows (``martes.evidence.normalize``) and appends them to the evidence table under the
run's id. Nothing of a response is kept beyond the normalised fields and a hash.

**Required and optional sources.** The Materials Project is required, and so is any OPTIMADE
provider listed with ``required=True``: a failure raises the client's own named error
(``DependencyUnavailable``, ``DependencyAuthFailed`` or ``DependencyRateLimited``) and the run
fails; no later source is asked. An optional provider that fails is listed ``unavailable`` with
the error's closed reason code, and **none** of its rows are kept (a half-read provider would make
the source list say more than the evidence holds).

**Taint (A21, MF-14).** Every outbound call is built from the tainted ``QuerySpec``, so each runs
inside ``fetch_scope(FetchBody(...))``: a capture tool reads ``fetch_taint_refusal()`` and refuses.
No query term is logged, put on a span or used as a counter label.

**Pushdown and bounds (S-43p).** The plan's excluded elements and verified property ranges go to
the sources as server-side filters (``martes.evidence.plan``), and the clients page up to a bound
per query: ``DEFAULT_MP_LIMIT`` Materials Project records, ``DEFAULT_OPTIMADE_MAX_RECORDS`` per
provider and element count. **Honest limits:** ``truncated`` says a source reported more than the
bound let through. Every hard filter is still applied by the ranker, so a filter a source does not
take (``FetchPlan.unpushed_ranges``, formula filters, OPTIMADE property ranges) is applied there.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal, Protocol

from pydantic import TypeAdapter, ValidationError

from martes.contracts._types import VersionLabel
from martes.contracts.query_spec import QuerySpec
from martes.egress.errors import DependencyError, DependencyUnavailable
from martes.egress.services import (
    MP_SERVICE_ID,
    MaterialsProjectPage,
    OptimadePage,
    PropertyBound,
    optimade_service_id,
)
from martes.evidence.normalize import (
    MP_FORMULA_FIELD,
    MP_ID_FIELD,
    MP_PROVIDER,
    MP_SYMMETRY_FIELD,
    OPTIMADE_FORMULA_FIELD,
    materials_project_rows,
    optimade_rows,
    space_groups_of,
)
from martes.evidence.plan import FetchPlan, plan_fetch
from martes.evidence.taint import FetchBody, fetch_scope
from martes.obs import counter, get_logger, span
from martes.state.database import Database
from martes.state.evidence_schema import StoredEvidence, insert_evidence

__all__ = [
    "DEFAULT_MP_LIMIT",
    "DEFAULT_OPTIMADE_MAX_RECORDS",
    "DEFAULT_OPTIMADE_PAGE_LIMIT",
    "EvidenceFetcher",
    "FetchOutcome",
    "MaterialsProjectSource",
    "OptimadeQuerySource",
    "OptimadeSource",
    "SourceStatus",
]

# The most Materials Project records one fetch pages up to (the client reads 1000 per page, so
# five requests, well inside the 25 requests per second the API allows). With the plan's
# server-side filters a query that reaches it is a broad one; ``truncated`` then says so.
DEFAULT_MP_LIMIT: Final = 5000
# The most records read per OPTIMADE provider and element count: 20 pages of the default page
# size below. One query per element count and provider, up to six counts, keeps a run's worst case
# near 360 small requests, and a provider that holds more is reported ``truncated``.
DEFAULT_OPTIMADE_MAX_RECORDS: Final = 400
# The OPTIMADE reference implementation's default page size. A provider answers 403 (which the
# client reads as an auth failure) to a page_limit above its cap, and no provider's cap is
# documented, so the default stays at a size every server accepts.
DEFAULT_OPTIMADE_PAGE_LIMIT: Final = 20
_VERSION: Final = TypeAdapter(VersionLabel)
_log = get_logger("martes.evidence")


class MaterialsProjectSource(Protocol):
    """The Materials Project calls the fetch makes (``MaterialsProjectClient`` satisfies it)."""

    async def summary(
        self,
        *,
        elements: Sequence[str],
        fields: Sequence[str],
        limit: int,
        exclude_elements: Sequence[str],
        ranges: Sequence[PropertyBound],
    ) -> MaterialsProjectPage: ...

    async def database_version(self) -> str: ...


class OptimadeQuerySource(Protocol):
    """The OPTIMADE call the fetch makes (``OptimadeClient`` satisfies it)."""

    async def structures(
        self,
        *,
        elements: Sequence[str],
        nelements: int,
        page_limit: int,
        response_fields: Sequence[str],
        exclude_elements: Sequence[str],
        max_records: int,
    ) -> OptimadePage: ...


@dataclass(frozen=True)
class OptimadeSource:
    """One OPTIMADE provider to read: its id, its client, its public base URL and whether the
    run needs it. ``base_url`` is the provider's public structures base (citation links)."""

    provider_id: str
    client: OptimadeQuerySource
    base_url: str
    required: bool = False


@dataclass(frozen=True)
class SourceStatus:
    """What one source did in one fetch: the ``sources[]`` facts the master result reports."""

    provider: str
    required: bool
    status: Literal["ok", "unavailable"]
    reason_code: str | None
    database_version: str | None
    record_count: int
    truncated: bool


@dataclass(frozen=True)
class FetchOutcome:
    """The result of one fetch: every source's status, the number of evidence rows written and
    the ``(provider, source_record_id) -> space group`` mapping of the rows that carry one (the
    ``space_groups`` the dossier builder takes)."""

    run_id: str
    sources: tuple[SourceStatus, ...]
    evidence_count: int
    space_groups: Mapping[tuple[str, str], int] = field(default_factory=dict)


def _retrieved_at(clock: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock))


def _term(value: Sequence[str] | str | int) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    return ",".join(value)


def _ranges_term(ranges: Sequence[PropertyBound]) -> str:
    return ",".join(f"{r.name}:{r.minimum}:{r.maximum}" for r in ranges)


def _body(service: str, params: Mapping[str, Sequence[str] | str | int]) -> FetchBody:
    return FetchBody(service=service, params=tuple((k, _term(params[k])) for k in sorted(params)))


def _count_skips(provider: str, skipped: Mapping[str, int]) -> None:
    for reason, count in sorted(skipped.items()):
        counter("evidence_records_skipped_count").add(count, provider=provider, reason_code=reason)


class EvidenceFetcher:
    """Reads the sources for one run and writes the evidence rows."""

    def __init__(
        self,
        *,
        materials_project: MaterialsProjectSource,
        optimade: Sequence[OptimadeSource] = (),
        mp_limit: int = DEFAULT_MP_LIMIT,
        optimade_page_limit: int = DEFAULT_OPTIMADE_PAGE_LIMIT,
        optimade_max_records: int = DEFAULT_OPTIMADE_MAX_RECORDS,
    ) -> None:
        providers = [optimade_service_id(source.provider_id) for source in optimade]
        if len(set(providers)) != len(providers):
            raise ValueError("an OPTIMADE provider is listed once")
        self._mp = materials_project
        self._optimade = tuple(sorted(optimade, key=lambda s: s.provider_id))
        self._mp_limit = mp_limit
        self._page_limit = optimade_page_limit
        self._optimade_max = optimade_max_records

    async def fetch(
        self,
        spec: QuerySpec,
        *,
        run_id: str,
        database: Database,
        preset_required_elements: Sequence[str] = (),
        clock: float | None = None,
    ) -> FetchOutcome:
        """Fetch evidence for ``spec`` into ``database`` under ``run_id`` (its run row exists)."""
        plan = plan_fetch(spec, preset_required_elements=preset_required_elements)
        retrieved_at = _retrieved_at(time.time() if clock is None else clock)
        statuses: list[SourceStatus] = []
        stored: list[StoredEvidence] = []
        total = 0
        status, rows = await self._materials_project(plan, run_id, retrieved_at)
        total += self._store(database, rows, status.provider)
        stored.extend(rows)
        statuses.append(status)
        for source in self._optimade:
            status, rows = await self._optimade_source(source, plan, run_id, retrieved_at)
            total += self._store(database, rows, status.provider)
            stored.extend(rows)
            statuses.append(status)
        return FetchOutcome(
            run_id=run_id,
            sources=tuple(statuses),
            evidence_count=total,
            space_groups=space_groups_of(stored),
        )

    @staticmethod
    def _store(database: Database, rows: Sequence[StoredEvidence], provider: str) -> int:
        if not rows:
            return 0
        written = insert_evidence(database, rows)
        counter("evidence_records_written_count").add(written, provider=provider)
        return written

    async def _materials_project(
        self, plan: FetchPlan, run_id: str, retrieved_at: str
    ) -> tuple[SourceStatus, list[StoredEvidence]]:
        fields = (
            MP_ID_FIELD,
            MP_FORMULA_FIELD,
            MP_SYMMETRY_FIELD,
            *plan.fields_for("materials_project"),
        )
        excluded = plan.mp_excluded_elements
        body = _body(
            MP_SERVICE_ID,
            {
                "elements": plan.elements,
                "exclude_elements": excluded,
                "fields": fields,
                "limit": self._mp_limit,
                "ranges": _ranges_term(plan.mp_ranges),
            },
        )
        with span("evidence_fetch_materials_project", stage="fetch"):
            try:
                with fetch_scope(body):
                    version = await self._mp.database_version()
                    if not _valid_version(version):
                        raise DependencyUnavailable(MP_SERVICE_ID, "dependency_response_invalid")
                    page = await self._mp.summary(
                        elements=plan.elements,
                        fields=fields,
                        limit=self._mp_limit,
                        exclude_elements=excluded,
                        ranges=plan.mp_ranges,
                    )
            except DependencyError as error:
                counter("evidence_source_count").add(
                    provider=MP_PROVIDER, outcome="failed", reason_code=error.reason_code
                )
                _log.exception_event(
                    "evidence_source_failed", error, reason_code="evidence_source_failed"
                )
                raise
        rows, skipped = materials_project_rows(
            page.data,
            run_id=run_id,
            properties=plan.properties,
            database_version=version,
            retrieved_at=retrieved_at,
        )
        _count_skips(MP_PROVIDER, skipped)
        truncated = (
            page.total_doc > len(page.data)
            if page.total_doc is not None
            else len(page.data) >= self._mp_limit
        )
        counter("evidence_source_count").add(provider=MP_PROVIDER, outcome="ok", reason_code="none")
        return (
            SourceStatus(
                provider=MP_PROVIDER,
                required=True,
                status="ok",
                reason_code=None,
                database_version=version,
                record_count=len(rows),
                truncated=truncated,
            ),
            rows,
        )

    async def _optimade_source(
        self, source: OptimadeSource, plan: FetchPlan, run_id: str, retrieved_at: str
    ) -> tuple[SourceStatus, list[StoredEvidence]]:
        provider = source.provider_id
        service = optimade_service_id(provider)
        fields = (OPTIMADE_FORMULA_FIELD, *plan.fields_for("optimade"))
        rows: dict[str, StoredEvidence] = {}
        skipped_total: dict[str, int] = {}
        truncated = False
        with span(f"evidence_fetch_{provider}", stage="fetch"):
            try:
                for nelements in plan.nelements_values:
                    body = _body(
                        service,
                        {
                            "elements": plan.elements,
                            "exclude_elements": plan.excluded_elements,
                            "max_records": self._optimade_max,
                            "nelements": nelements,
                            "page_limit": self._page_limit,
                            "response_fields": fields,
                        },
                    )
                    with fetch_scope(body):
                        page = await source.client.structures(
                            elements=plan.elements,
                            nelements=nelements,
                            page_limit=self._page_limit,
                            response_fields=fields,
                            exclude_elements=plan.excluded_elements,
                            max_records=self._optimade_max,
                        )
                    found, skipped = optimade_rows(
                        page.data,
                        provider=provider,
                        base_url=source.base_url,
                        run_id=run_id,
                        properties=plan.properties,
                        retrieved_at=retrieved_at,
                    )
                    for row in found:
                        rows[row.record.evidence_id] = row
                    for reason, count in skipped.items():
                        skipped_total[reason] = skipped_total.get(reason, 0) + count
                    truncated = truncated or page.meta.get("more_data_available") is True
            except DependencyError as error:
                counter("evidence_source_count").add(
                    provider=provider, outcome="failed", reason_code=error.reason_code
                )
                if source.required:
                    _log.exception_event(
                        "evidence_source_failed", error, reason_code="evidence_source_failed"
                    )
                    raise
                _log.warning("evidence_source_unavailable", reason_code=error.reason_code)
                return (
                    SourceStatus(
                        provider=provider,
                        required=False,
                        status="unavailable",
                        reason_code=error.reason_code,
                        database_version=None,
                        record_count=0,
                        truncated=False,
                    ),
                    [],
                )
        _count_skips(provider, skipped_total)
        counter("evidence_source_count").add(provider=provider, outcome="ok", reason_code="none")
        return (
            SourceStatus(
                provider=provider,
                required=source.required,
                status="ok",
                reason_code=None,
                database_version=None,
                record_count=len(rows),
                truncated=truncated,
            ),
            list(rows.values()),
        )


def _valid_version(version: Any) -> bool:
    try:
        _VERSION.validate_python(version, strict=True)
    except ValidationError:
        return False
    return True

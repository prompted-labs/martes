"""The helper run state and the web fetch (plan S-94; design C-08).

``HelperRunState`` is the in-run container the helper tools share: the run's admitted web
results (every ``web_search`` URL, in-run state only — never persisted), the fetched pages,
the scholarly records and per-angle vocabularies. Nothing here is a sink: provider results
live in process memory for the run (Brave ruling §3(b)(i)) and leave it only through the tools'
own returns to the model and through the brief's DOI list.

**The web fetch.** ``fetch_page`` runs over **one durable transport for the run** (the
driver's rule (a) adjudication of the S-91 seam): the S-91 once-per-run host pinning and the
per-host rate budget stay meaningful across every fetch, while the zone's admitted set is
held **live** — it grows only through ``admit_provider_results``, the one narrow path fed
by the search client's own returned results, and the transport consults it per request, so
a URL a later search returned is admitted by the already-bound zone (the growth is proven-
ance-checked: the negative test beside the flow pins that a URL no search returned is
refused after every growth). The primary admission is this module's own rule (the URL is
a same-run provider result — a URL martes never saw from a search is refused before any
transport exists); the zone binding re-checks it at every hop, and the caller's
``RobotsDecision`` is shared across the run, so a robots refusal's cache and every
crawl-delay hold survive across fetches. ``aclose()`` closes the transport at run end (the
wiring's call, S-97).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from martes.agents.helpers.errors import HelperRefused
from martes.agents.helpers.pages import page_text
from martes.agents.helpers.scholarly import ScholarlyRecord, ScholarlyWorksClient
from martes.agents.helpers.templates import RegisteredTemplate
from martes.agents.helpers.vocabulary import HelperVocabulary
from martes.audit import AuditWriter
from martes.egress.errors import DependencyUnavailable
from martes.egress.rules import EgressPolicy
from martes.egress.services import BraveSearchClient
from martes.egress.transport import (
    EgressTransport,
    LiveProviderResults,
    RobotsHook,
    WebZone,
    egress_client,
)

__all__ = ["HelperRunState"]


@dataclass(slots=True)
class HelperRunState:
    """One research run's helper-side in-run state and the clients the tools call.

    Wired by the caller (plan S-97; no configuration is read here): the egress policy, the
    run's audit writer and run id, the robots decision for the ``web`` zone, the search and
    scholarly clients, the shared query vocabulary pieces, and the pinned request shape
    (``search_count`` is the configured ``search.max_results`` value).
    """

    run_id: str
    policy: EgressPolicy
    audit: AuditWriter
    robots: RobotsHook
    braves: BraveSearchClient
    scholarly: ScholarlyWorksClient
    shared_terms: frozenset[str]
    formulas: frozenset[str]
    element_symbols: frozenset[str]
    search_count: int

    _admitted: LiveProviderResults = field(default_factory=LiveProviderResults, repr=False)
    pages: list[tuple[str, str]] = field(default_factory=list)
    scholarly_records: list[ScholarlyRecord] = field(default_factory=list)
    _page_ordinal: int = 0
    _web_transport: EgressTransport | None = field(default=None, init=False, repr=False)

    @property
    def provider_results(self) -> frozenset[str]:
        """The run's admitted web URLs, raw, read-only: grew only through
        ``admit_provider_results`` (in-run state, never persisted — Brave ruling §3(b))."""
        return self._admitted.urls

    def admit_provider_results(self, urls: Iterable[str]) -> None:
        """The admitted set's one growth path (the driver's rule (a) adjudication): only the
        search client's own returned results pass here — nothing else in the run can add a
        URL, so growth cannot become an open-web fetcher. A value that fails the zone's
        fail-closed URL shape refuses here too."""
        for url in urls:
            self._admitted.admit(url)

    async def aclose(self) -> None:
        """Close the run's durable web transport (the wiring calls this at run end)."""
        if self._web_transport is not None:
            await self._web_transport.aclose()
            self._web_transport = None

    def vocabulary_for(self, template: RegisteredTemplate) -> HelperVocabulary:
        """The angle's query vocabulary: the shared run vocabulary plus the template's own
        keywords."""
        return HelperVocabulary(
            shared_terms=self.shared_terms,
            formulas=self.formulas,
            element_symbols=self.element_symbols,
            angle_keywords=template.keywords,
        )

    def next_page(self, text: str) -> str:
        """Record one fetched page; return its martes-minted page id (``page-<ordinal>``
        from this run's own counter, never a provider value)."""
        self._page_ordinal += 1
        page_id = f"page-{self._page_ordinal}"
        self.pages.append((page_id, text))
        return page_id

    async def fetch_page_bytes(self, url: str) -> str:
        """One ``web``-zone exchange over the run's durable transport: the page's visible
        text, or the refusal.

        The helper-layer admission comes first — the URL must be one this run's searches
        returned — then the zone binding re-checks every hop's provenance, robots and caps.
        A non-2xx answer or an unreadable body is an unusable page (the row's ``counts`` is
        0 — the caller owns the row), never a half-page.
        """
        if url not in self.provider_results:
            raise HelperRefused("url_not_provider_returned")
        if self._web_transport is None:
            self._web_transport = EgressTransport(
                policy=self.policy,
                zone=WebZone(provider_results=self._admitted, robots=self.robots),
                audit=self.audit,
            )
        transport = self._web_transport
        async with egress_client(transport) as client:
            response = await client.get(url)
        if response.status_code != 200:
            raise DependencyUnavailable("web", "page_fetch_unusable")
        try:
            return page_text(response.content)
        except Exception:  # noqa: BLE001 - an unreadable body is an unusable page
            raise DependencyUnavailable("web", "page_fetch_unusable") from None

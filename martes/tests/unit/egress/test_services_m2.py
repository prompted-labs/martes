"""The five M2 external service clients over a loopback stub provider.

Recorded-style answers only: a scripted TLS server on loopback stands in for each provider, the
real ``EgressTransport`` carries every request, and the request lines the server saw are the
evidence. Every provider body in this file is martes-authored and synthetic -- canary-marked
fixtures, never a captured provider response. No live provider is called (probes are S-99's).

One ``route_wire`` per test, like the other TLS-loopback suites; a test with several client
exchanges scripts them in one stub sequence.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from egress_support import denials
from egress_tls import (
    ADDRESS,
    SILENT,
    Answer,
    StubServer,
    make_certificate,
    overlay,
    route_wire,
    rule,
)

from capture import CaptureRefused, Provenance, capture_calls, utc_stamp
from martes.audit import AuditWriter
from martes.contracts import HelperQuery
from martes.contracts._canonical import canonical_digest
from martes.egress import (
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    EgressPolicyInvalid,
    MachineRateBudget,
    extend_policy,
    load_package_rate_budgets,
)
from martes.egress.rules import RateBudgets
from martes.egress.services import (
    ARXIV_BASE_HOST,
    ARXIV_QUERY_PATH,
    ARXIV_SERVICE_ID,
    BRAVE_BASE_URL,
    BRAVE_KEY_HEADER,
    BRAVE_SEARCH_PATH,
    BRAVE_SERVICE_ID,
    CROSSREF_BASE_URL,
    CROSSREF_WORKS_PREFIX,
    OPENALEX_BASE_URL,
    OPENALEX_COST_USD_HEADER,
    OPENALEX_CREDITS_HEADER,
    OPENALEX_RATE_REASONS,  # noqa: F401 -- pinned below
    OPENALEX_WORK_PREFIX,
    UNPAYWALL_BASE_URL,
    UNPAYWALL_WORK_PREFIX,
    ArxivClient,
    BraveSearchClient,
    CrossrefClient,
    OpenAlexClient,
    UnpaywallClient,
    arxiv_machine_budget,
)
from martes.evidence.taint import FetchBody, fetch_scope, fetch_taint_refusal
from martes.state import Database

# --- Synthetic, martes-authored values (never a real key, contact address, IP or request text).

KEY = "CANARY-s93-service-key-0123456789abcdef"
CONTACT = "martes-contact@example.test"
DOI = "10.1234/s93.stub"
ARXIV_ID = "2106.12345v1"
ARXIV_OLD_ID = "hep-th/9901001v1"
QUERY_ECHO = "query-echo-canary"  # Brave's ``query.original`` echo of the terms
TITLE = "result-title-canary"
PROVIDER_ID = "provider-issued-id-canary"
BLOCKED_HOST = "blocked.example.test"
RESULT_HOST = "result.example.test"
URL_PATH = "url-path-canary"

BRAVE_HOST = "api.search.brave.com"
CROSSREF_HOST = "api.crossref.org"
OPENALEX_HOST = "api.openalex.org"
UNPAYWALL_HOST = "api.unpaywall.org"
ARXIV_HOST = "export.arxiv.org"

CERTIFICATE_HOSTS = (BRAVE_HOST, CROSSREF_HOST, OPENALEX_HOST, UNPAYWALL_HOST, ARXIV_HOST)

# --- Synthetic provider bodies, martes-authored, canary-marked.

_BRAVE_BODY: dict[str, Any] = {
    "type": "search",
    "query": {"original": QUERY_ECHO},
    "web": {
        "results": [
            {
                "id": PROVIDER_ID,
                "title": TITLE,
                "url": f"https://{RESULT_HOST}/{URL_PATH}",
                "description": "A result description.",
            },
            {
                "title": "A blocked result",
                "url": f"https://{BLOCKED_HOST}/doc",
                "description": "Blocked.",
            },
        ]
    },
}

_CROSSREF_BODY: dict[str, Any] = {
    "status": "ok",
    "message-type": "work",
    "message": {"doi": DOI, "publisher": "Stub"},
}
_CROSSREF_AGENCY_BODY: dict[str, Any] = {
    "status": "ok",
    "message-type": "work-agency",
    "message": {"agency": {"id": "crossref", "label": "Crossref"}},
}

_OPENALEX_BODY: dict[str, Any] = {
    "id": "https://openalex.test/works/W1",
    "open_access": {"is_oa": True, "oa_status": "gold", "oa_url": "https://o.example.test/x"},
    "best_oa_location": {
        "pdf_url": "https://pdf.example.test/a.pdf",
        "landing_page_url": "https://lp.example.test/",
        "license": "cc-by",
    },
}

_UNPAYWALL_BODY: dict[str, Any] = {
    "is_oa": True,
    "oa_status": "gold",
    "best_oa_location": {
        "url_for_pdf": "https://pdf.example.test/a.pdf",
        "url_for_landing_page": "https://lp.example.test/",
        "url": "https://u.example.test/a",
        "license": "cc-by-nc",
        "host_type": "publisher",
    },
}

# Three Atom entries; the third one's ``pdf`` link is deliberately not derivable from its own
# id, so a returned link can only have come from the response, never from construction.
_ATOM_DOC = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<feed xmlns="http://www.w3.org/2005/Atom">\n'
    "  <title>ArXiv Query Feed</title>\n"
    "  <entry>\n"
    f"    <title>{TITLE} one</title>\n"
    f"    <summary>Entry summary {TITLE} is never read.</summary>\n"
    f"    <id>http://arxiv.org/abs/{ARXIV_ID}</id>\n"
    f'    <link href="http://arxiv.org/abs/{ARXIV_ID}" rel="alternate" type="text/html"/>\n'
    f'    <link href="http://arxiv.org/pdf/{ARXIV_ID}" title="pdf" type="application/pdf"/>\n'
    "  </entry>\n"
    "  <entry>\n"
    f"    <title>{TITLE} two</title>\n"
    f"    <id>http://arxiv.org/abs/{ARXIV_OLD_ID}</id>\n"
    f'    <link href="http://arxiv.org/pdf/{ARXIV_OLD_ID}" title="pdf" type="application/pdf"/>\n'
    "  </entry>\n"
    "  <entry>\n"
    f"    <title>{TITLE} three</title>\n"
    "    <id>http://arxiv.org/abs/1809.11111v2</id>\n"
    '    <link href="http://arxiv.org/pdf/1809.99999v3" title="pdf" type="application/pdf"/>\n'
    "  </entry>\n"
    "</feed>"
).encode()

Call = Callable[[Any], Coroutine[Any, Any, Any]]
Build = Callable[[EgressPolicy, AuditWriter], Any]


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("s93-certificates"), CERTIFICATE_HOSTS)


def _query() -> HelperQuery:
    return HelperQuery.model_validate({"terms": ["LiFePO4", "bandgap"]})


def _provenance(run: str) -> Provenance:
    on, at = utc_stamp()
    return Provenance(
        service="m2-services",
        zone="service",
        step_id="S-93",
        run_id=run,
        captured_on=on,
        captured_at=at,
        version="stub-0",
    )


def _arxiv_budget(tmp_path: Path, interval: float) -> MachineRateBudget:
    return MachineRateBudget(
        service=ARXIV_SERVICE_ID,
        state_path=str(tmp_path / "arxiv-budget.state"),
        hosts=(ARXIV_BASE_HOST, "arxiv.org"),
        min_interval_seconds=interval,
    )


def run_exchange(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    *,
    service: str,
    host: str,
    actions: list[Any],
    build: Build,
    call: Call,
    blocked: tuple[str, ...] = (),
    timeout: float = 0.6,
) -> tuple[Any, list[bytes]]:
    """One stub-backed session: every exchange ``call`` makes carries through the real
    transport, and the request heads the stub saw come back beside the last return value."""

    async def main() -> tuple[Any, list[bytes]]:
        async with StubServer(actions, certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            staged = overlay(policy, [rule(host)], service=service, timeout=timeout)
            if blocked:
                staged = extend_policy(staged, blocked_hosts=blocked)
            client = build(staged, audit)
            try:
                return await call(client), list(server.requests)
            finally:
                await client.aclose()

    return asyncio.run(main())


def request_target(head: bytes) -> str:
    return head.split(b"\r\n", 1)[0].split(b" ")[1].decode("ascii")


def query_of(head: bytes) -> dict[str, str]:
    parsed = parse_qs(urlsplit(request_target(head)).query, keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items()}


def headers_of(head: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in head.split(b"\r\n")[1:]:
        name, _, value = raw.decode("latin-1").partition(":")
        if name.strip():
            out[name.strip().lower()] = value.strip()
    return out


def _hex(value: str) -> bool:
    return len(value) == 16 and set(value) <= set("0123456789abcdef")


# ------------------------------------------------------------------ construction and scoping


def test_each_client_is_bound_to_its_documented_service(
    policy: EgressPolicy, audit: AuditWriter, tmp_path: Path
) -> None:
    brave = BraveSearchClient(policy=policy, audit=audit, api_key=KEY)
    crossref = CrossrefClient(policy=policy, audit=audit, contact=CONTACT)
    openalex = OpenAlexClient(policy=policy, audit=audit, api_key=KEY)
    unpaywall = UnpaywallClient(policy=policy, audit=audit, email=CONTACT)
    arxiv = ArxivClient(
        policy=policy, audit=audit, budget=_arxiv_budget(tmp_path, 3.0)
    )  # a state file never opened here: the budget is only bound
    assert brave.transport.service == BRAVE_SERVICE_ID == "search"
    assert crossref.transport.service == "crossref"
    assert openalex.transport.service == "openalex"
    assert unpaywall.transport.service == "unpaywall"
    assert arxiv.transport.service == ARXIV_SERVICE_ID
    for client in (brave, crossref, openalex, unpaywall, arxiv):
        assert client.transport.zone_name == "service"
        asyncio.run(client.aclose())
    # The documented endpoint constants, as pinned on the manifest rows.
    assert BRAVE_BASE_URL == "https://api.search.brave.com"
    assert BRAVE_SEARCH_PATH == "/res/v1/web/search"
    assert BRAVE_KEY_HEADER == "X-Subscription-Token"
    assert CROSSREF_BASE_URL == "https://api.crossref.org"
    assert CROSSREF_WORKS_PREFIX == "/v1/works"
    assert OPENALEX_BASE_URL == "https://api.openalex.org"
    assert OPENALEX_WORK_PREFIX == "/works/doi:"
    assert UNPAYWALL_BASE_URL == "https://api.unpaywall.org"
    assert UNPAYWALL_WORK_PREFIX == "/v2"
    assert ARXIV_BASE_HOST == ARXIV_HOST


def test_bad_keys_and_contacts_are_refused_at_construction(
    policy: EgressPolicy, audit: AuditWriter, tmp_path: Path
) -> None:
    for bad in ("", "kéy"):
        with pytest.raises(EgressPolicyInvalid):
            BraveSearchClient(policy=policy, audit=audit, api_key=bad)
        with pytest.raises(EgressPolicyInvalid):
            OpenAlexClient(policy=policy, audit=audit, api_key=bad)
    for bad in ("", "martes contact@example.test", "måil@example.test", "   "):
        with pytest.raises(EgressPolicyInvalid):
            CrossrefClient(policy=policy, audit=audit, contact=bad)
        with pytest.raises(EgressPolicyInvalid):
            UnpaywallClient(policy=policy, audit=audit, email=bad)
    # The arXiv budget must cover the client's host; anything else is refused, not ignored.
    other = MachineRateBudget(
        service="other",
        state_path=str(tmp_path / "other.state"),
        hosts=("example.org",),
        min_interval_seconds=3.0,
    )
    with pytest.raises(EgressPolicyInvalid):
        ArxivClient(policy=policy, audit=audit, budget=other)
    with pytest.raises(EgressPolicyInvalid):
        arxiv_machine_budget(RateBudgets(budgets={}), state_path=str(tmp_path / "x.state"))


def test_arxiv_machine_budget_uses_the_shipped_budget(
    policy: EgressPolicy,
    audit: AuditWriter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    loader = load_package_rate_budgets()
    rate = loader.budget_for_service(ARXIV_SERVICE_ID)
    assert rate is not None
    assert rate.min_interval_seconds == 3.0
    assert rate.covers(ARXIV_BASE_HOST) and rate.covers("arxiv.org")
    # The factory forwards the shipped scope into the machine budget: a completion recorded
    # just now makes the first exchange wait out the loaded interval -- refused past the
    # caller's cap, and no request is made.
    state = tmp_path / "arxiv-budget.state"
    state.write_text(f"{time.time():.6f}")
    budget = arxiv_machine_budget(loader, state_path=str(state))
    assert budget.covers(ARXIV_BASE_HOST) and budget.covers("arxiv.org")

    async def main() -> int:
        async with StubServer([Answer(200, _ATOM_DOC)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = ArxivClient(
                policy=overlay(policy, [rule(ARXIV_HOST)], service=ARXIV_SERVICE_ID, timeout=0.4),
                audit=audit,
                budget=budget,
            )
            try:
                with pytest.raises(DependencyRateLimited) as caught:
                    await client.pdf_links([ARXIV_ID])
                assert caught.value.reason_code == "egress_rate_limit_wait_too_long"
            finally:
                await client.aclose()
            return len(server.requests)

    assert asyncio.run(main()) == 0


# ------------------------------------------------------------------ Brave Search v1 (row B1)


def test_brave_search_builds_only_the_documented_request(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service=BRAVE_SERVICE_ID,
        host=BRAVE_HOST,
        actions=[Answer(200, json.dumps(_BRAVE_BODY).encode())],
        blocked=(BLOCKED_HOST,),
        build=lambda p, a: BraveSearchClient(policy=p, audit=a, api_key=KEY),
        call=lambda client: client.search(_query(), count=3, offset=1),
    )
    (head,) = requests
    assert request_target(head).startswith(f"{BRAVE_SEARCH_PATH}?")
    assert query_of(head) == {
        "q": "LiFePO4 bandgap",
        "count": "3",
        "offset": "1",
        "extra_snippets": "false",
        "text_decorations": "false",
    }
    headers = headers_of(head)
    lowered = head.decode("latin-1").lower()
    # The key appears exactly once in the exchange -- in the header, never in the URL.
    assert headers["x-subscription-token"] == KEY
    assert lowered.count(KEY.lower()) == 1
    assert KEY not in request_target(head)
    # The echo of the query is never read; the blocklisted host's result is dropped whole.
    assert QUERY_ECHO not in repr(page)
    assert "A blocked result" not in repr(page)
    assert PROVIDER_ID not in repr(page)  # a provider-issued field is ignored, never stored
    assert len(page.results) == 1
    result = page.results[0]
    assert (result.url, result.host) == (f"https://{RESULT_HOST}/{URL_PATH}", RESULT_HOST)
    assert result.title == TITLE
    assert _hex(page.query_id)  # martes-minted, never the provider's
    assert denials(database) == []  # the admitted exchange writes no audit row


def test_brave_key_and_query_echo_reach_no_error_or_log(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def main() -> Exception:
        async with StubServer([Answer(401)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = BraveSearchClient(
                policy=overlay(policy, [rule(BRAVE_HOST)], service=BRAVE_SERVICE_ID, timeout=5.0),
                audit=audit,
                api_key=KEY,
            )
            try:
                with pytest.raises(DependencyAuthFailed) as caught:
                    await client.search(_query(), count=1)
            finally:
                await client.aclose()
            assert server.requests  # the exchange happened; only the credential failed
            return caught.value

    with caplog.at_level(logging.DEBUG, logger="martes.egress"):
        error = asyncio.run(main())
    assert KEY not in str(error)
    assert QUERY_ECHO not in str(error)
    records = [str(record.getMessage()) + str(record.__dict__) for record in caplog.records]
    for secret in (KEY, QUERY_ECHO, TITLE, URL_PATH):
        assert all(secret not in line for line in records)


@pytest.mark.parametrize(
    ("status", "error", "reason"),
    [
        (401, DependencyAuthFailed, "dependency_auth_failed"),
        (403, DependencyAuthFailed, "dependency_auth_failed"),
        (422, DependencyAuthFailed, "dependency_auth_failed"),
        (429, DependencyRateLimited, "dependency_rate_limited"),
        (404, DependencyUnavailable, "dependency_unexpected_status"),
        (500, DependencyUnavailable, "dependency_server_error"),
        (503, DependencyUnavailable, "dependency_server_error"),
    ],
)
def test_brave_status_mapping(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    status: int,
    error: type[Exception],
    reason: str,
) -> None:
    with pytest.raises(error) as caught:
        run_exchange(
            policy,
            audit,
            monkeypatch,
            certificate,
            service=BRAVE_SERVICE_ID,
            host=BRAVE_HOST,
            actions=[Answer(status)],
            build=lambda p, a: BraveSearchClient(policy=p, audit=a, api_key=KEY),
            call=lambda client: client.search(_query(), count=1),
        )
    assert caught.value.reason_code == reason  # type: ignore[attr-defined]
    assert caught.value.service == BRAVE_SERVICE_ID  # type: ignore[attr-defined]
    assert KEY not in str(caught.value)


def test_brave_timeout_maps_to_dependency_unavailable(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    with pytest.raises(DependencyUnavailable) as caught:
        run_exchange(
            policy,
            audit,
            monkeypatch,
            certificate,
            service=BRAVE_SERVICE_ID,
            host=BRAVE_HOST,
            actions=[SILENT],
            build=lambda p, a: BraveSearchClient(policy=p, audit=a, api_key=KEY),
            call=lambda client: client.search(_query(), count=1),
            timeout=0.3,
        )
    assert caught.value.reason_code == "egress_timeout"
    assert caught.value.service == BRAVE_SERVICE_ID


def test_the_search_key_is_stripped_before_a_same_host_redirect_hop(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """Manifest row B1 pins the key header **stripped on redirect** (a C-04
    ``CREDENTIAL_HEADERS`` limb, not a new rule): a same-host 302 → 200 search exchange. The
    first request carries the token -- otherwise a build that never sends the credential
    would pass -- and the second request line and headers carry it nowhere, asserted on the
    raw stub bytes, not on a parsed object that could quietly drop it."""

    async def main() -> list[bytes]:
        actions = [
            Answer(302, headers=(("location", "/res/v1/web/search"),)),
            Answer(200, json.dumps({"type": "search", "web": {"results": []}}).encode()),
        ]
        async with StubServer(actions, certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = BraveSearchClient(
                policy=overlay(policy, [rule(BRAVE_HOST)], service=BRAVE_SERVICE_ID, timeout=5.0),
                audit=audit,
                api_key=KEY,
            )
            try:
                page = await client.search(_query(), count=1)
            finally:
                await client.aclose()
            assert page.results == ()
            assert len(server.requests) == 2
            return list(server.requests)

    first, second = asyncio.run(main())
    token = KEY.encode("latin-1")
    # The first request authorises the exchange; the redirect hop carries no credential at all.
    assert b"x-subscription-token:" in first.lower()
    assert token in first
    assert token not in second
    assert token not in second.lower()
    assert not any(
        line.lower().startswith(b"x-subscription-token:") for line in second.split(b"\r\n")
    )


def test_a_captured_search_call_is_refused_and_nothing_is_promoted(
    policy: EgressPolicy,
    audit: AuditWriter,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> None:
        async with StubServer(
            [Answer(200, json.dumps(_BRAVE_BODY).encode())], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = BraveSearchClient(
                policy=overlay(policy, [rule(BRAVE_HOST)], service=BRAVE_SERVICE_ID, timeout=5.0),
                audit=audit,
                api_key=KEY,
            )
            try:
                transport = client.transport
                with pytest.raises(CaptureRefused) as caught:
                    with capture_calls(
                        transport,
                        name="brave-search",
                        provenance=_provenance(run),
                        persist_text="allowed",
                        payload_class="fixture",
                        staging_root=tmp_path,
                    ):
                        await client.search(_query(), count=3)
                assert caught.value.reason_code == "request_derived"
                assert "_exchange" not in vars(transport)
            finally:
                await client.aclose()

    asyncio.run(main())
    assert not any(tmp_path.rglob("*.json"))  # nothing was promoted
    # The capture class the client binds for the exchange is the declared one:
    # ``persist_text: never`` / request-derived.
    assert FetchBody.persist_text == "never"
    assert FetchBody.payload_class == "request_derived"


def test_the_search_taint_scope_is_the_exchange_bound() -> None:
    """The refusal the capture tool sees is the request-derived taint the client binds for its
    whole exchange, observed directly on the scope."""
    body = FetchBody(service=BRAVE_SERVICE_ID, params=(("q", "terms"),))
    assert fetch_taint_refusal() is None
    with fetch_scope(body):
        assert fetch_taint_refusal() == "request_derived"
    assert fetch_taint_refusal() is None


def test_the_documented_openalex_rate_reasons_are_the_closed_set() -> None:
    assert OPENALEX_RATE_REASONS == frozenset(
        {
            "requests_per_second",
            "broad_boolean_query",
            "wide_or_filter",
            "semantic_search",
            "daily_budget",
        }
    )


# ------------------------------------------------------------------ Crossref REST (row B2)


def test_crossref_work_builds_the_documented_request(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="crossref",
        host=CROSSREF_HOST,
        actions=[Answer(200, json.dumps(_CROSSREF_BODY).encode())],
        build=lambda p, a: CrossrefClient(policy=p, audit=a, contact=CONTACT),
        call=lambda client: client.work(DOI),
    )
    (head,) = requests
    assert request_target(head).split("?", 1)[0] == f"/v1/works/{DOI}"
    assert query_of(head) == {"mailto": CONTACT}
    assert headers_of(head)["user-agent"].endswith(f"(mailto:{CONTACT})")
    assert page is not None
    assert page.verified_by == "crossref" and page.doi == DOI
    # A record with neither field leaves both digests absent; absence is never a made-up hash.
    assert page.title_sha256 is None and page.abstract_sha256 is None


def test_crossref_work_reduces_title_and_abstract_to_canonical_digests(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    title = "Canonical title canary"
    abstract = "<jats:p>An abstract <italic>canary</italic>.</jats:p>"
    body = {
        "status": "ok",
        "message-type": "work",
        # Crossref's documented ``title`` is an array; the client accepts it as one.
        "message": {"doi": DOI, "title": [title], "abstract": abstract},
    }
    page, _ = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="crossref",
        host=CROSSREF_HOST,
        actions=[Answer(200, json.dumps(body).encode())],
        build=lambda p, a: CrossrefClient(policy=p, audit=a, contact=CONTACT),
        call=lambda client: client.work(DOI),
    )
    assert page is not None
    assert page.title_sha256 == canonical_digest(title)
    assert page.abstract_sha256 == canonical_digest(abstract)
    # The digest is evidence only if the paper's own words did not survive on the record.
    assert title not in repr(page) and "canary" not in repr(page)


def test_crossref_agency_and_the_404_outcomes(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def call(client: CrossrefClient) -> tuple[Any, Any, Any]:
        agency = await client.agency(DOI)
        work = await client.work("10.9999/nowhere")
        agency_miss = await client.agency("10.9999/nowhere")
        return agency, work, agency_miss

    (agency, work, agency_miss), heads = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="crossref",
        host=CROSSREF_HOST,
        actions=[
            Answer(200, json.dumps(_CROSSREF_AGENCY_BODY).encode()),
            Answer(404),
            Answer(404),
        ],
        build=lambda p, a: CrossrefClient(policy=p, audit=a, contact=CONTACT),
        call=call,
        timeout=5.0,
    )
    assert agency == "Crossref"
    assert work is None and agency_miss is None  # unknown DOI is the not-found outcome
    assert urlsplit(request_target(heads[0])).path == f"/v1/works/{DOI}/agency"
    assert urlsplit(request_target(heads[1])).path == "/v1/works/10.9999/nowhere"
    assert urlsplit(request_target(heads[2])).path == "/v1/works/10.9999/nowhere/agency"
    for head in heads:
        assert query_of(head) == {"mailto": CONTACT}


def test_crossref_status_mapping_and_the_doi_guard(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    mapping = (
        (DependencyRateLimited, "dependency_rate_limited", 429),
        (DependencyAuthFailed, "dependency_auth_failed", 401),
        (DependencyUnavailable, "dependency_server_error", 500),
    )
    reasons: list[str] = []

    async def call(client: CrossrefClient) -> bytes:
        for error, _reason, _status in mapping:
            with pytest.raises(error) as caught:
                await client.work(DOI)
            reasons.append(caught.value.reason_code)
            assert caught.value.service == "crossref"
        # A DOI the caller supplies must never reach a path raw -- a malformed or
        # fragment-carrying one is refused before any request.
        for bad in ("not-a-doi", "10.1234/x?y=1", "10.1234/x#y", "10.abcd/x"):
            with pytest.raises(ValueError):
                await client.work(bad)
        return b""

    run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="crossref",
        host=CROSSREF_HOST,
        actions=[Answer(status) for _, _, status in mapping],
        build=lambda p, a: CrossrefClient(policy=p, audit=a, contact=CONTACT),
        call=call,
        timeout=5.0,
    )
    assert reasons == [reason for _, reason, _ in mapping]


# ------------------------------------------------------------------ OpenAlex (row B3)


def test_openalex_work_builds_the_documented_request(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[Answer(200, json.dumps(_OPENALEX_BODY).encode())],
        build=lambda p, a: OpenAlexClient(policy=p, audit=a, api_key=KEY),
        call=lambda client: client.work(DOI),
    )
    (head,) = requests
    assert request_target(head) == f"/works/doi:{DOI}"
    assert headers_of(head)["authorization"] == f"Bearer {KEY}"
    assert KEY not in request_target(head)  # never a keyed URL in a record
    assert page is not None
    assert page.record.verified_by == "openalex" and page.record.oa_status == "gold"
    assert page.location is not None
    assert (
        page.location.url,
        page.location.host,
        page.location.license,
    ) == ("https://pdf.example.test/a.pdf", "pdf.example.test", "cc-by")


def test_openalex_carries_canonical_title_and_abstract_digests(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """OpenAlex's title and inverted-index abstract are reduced to the same fold as Crossref."""
    body = dict(_OPENALEX_BODY)
    body["title"] = "A Study of Things"
    body["abstract_inverted_index"] = {"alpha": [0], "beta": [1]}
    page, _requests = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[Answer(200, json.dumps(body).encode())],
        build=lambda p, a: OpenAlexClient(policy=p, audit=a, api_key=KEY),
        call=lambda client: client.work(DOI),
    )
    assert page is not None
    assert page.record.title_sha256 == canonical_digest("A Study of Things")
    assert page.record.abstract_sha256 == canonical_digest("alpha beta")
    # No provider text is carried on the record; only the digests leave the client.
    assert "A Study of Things" not in page.record.model_dump_json()


def test_openalex_429_carries_only_the_documented_reason(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def call(client: OpenAlexClient) -> None:
        with pytest.raises(DependencyRateLimited) as documented:
            await client.work(DOI)
        with pytest.raises(DependencyRateLimited) as undocumented:
            await client.work(DOI)
        # The documented reason is carried as the code; an arbitrary provider string falls
        # back to the default code and is carried nowhere.
        assert documented.value.reason_code == "daily_budget"
        assert documented.value.service == "openalex"
        assert undocumented.value.reason_code == "dependency_rate_limited"
        assert "CANARY-unreason" not in str(undocumented.value)

    run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(429, json.dumps({"error": "x", "reason": "daily_budget"}).encode()),
            Answer(429, json.dumps({"error": "x", "reason": "CANARY-unreason"}).encode()),
        ],
        build=_openalex_builder(),
        call=call,
        timeout=5.0,
    )


def _openalex_builder() -> Build:
    def build(p: EgressPolicy, a: AuditWriter) -> OpenAlexClient:
        return OpenAlexClient(policy=p, audit=a, api_key=KEY)

    return build


def test_openalex_work_accumulates_the_cost_usd_header(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """S5 (v2 amendment §3.1): each ``work`` response's ``x-ratelimit-cost-usd`` is accumulated."""

    async def call(client: OpenAlexClient) -> float:
        await client.work(DOI)
        await client.work(DOI)
        return client.openalex_usd

    total, requests = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=((OPENALEX_COST_USD_HEADER, "0.0010"),),
            ),
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=((OPENALEX_COST_USD_HEADER, "0.0020"),),
            ),
        ],
        build=_openalex_builder(),
        call=call,
    )
    assert len(requests) == 2
    assert total == pytest.approx(0.0030)


def test_openalex_work_falls_back_to_the_credits_header(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """S5 (v3 amendment §2): the credits header is an integer count, converted to USD at 1e-4."""

    async def call(client: OpenAlexClient) -> float:
        await client.work(DOI)
        return client.openalex_usd

    total, _ = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=((OPENALEX_CREDITS_HEADER, "1"),),
            ),
        ],
        build=_openalex_builder(),
        call=call,
    )
    # One credit is $0.0001 (the documented live pair ``credits-used: 1`` / ``cost-usd: 0.0001``).
    assert total == pytest.approx(0.0001)


def test_openalex_credits_header_is_a_unit_tripwire(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """v3 amendment §4: a credit count at or above 1.0 bills a *fractional* USD cost.

    The count is 5, so the conversion bills $0.0005. A regression to a 1:1 read bills the raw
    count -- 5.0 USD -- and the ``total < 1.0`` bound (a per-call cost >= 1.0 is a unit error)
    makes that regression fail loudly.
    """

    async def call(client: OpenAlexClient) -> float:
        await client.work(DOI)
        return client.openalex_usd

    total, _ = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=((OPENALEX_CREDITS_HEADER, "5"),),
            ),
        ],
        build=_openalex_builder(),
        call=call,
    )
    assert total == pytest.approx(0.0005)
    assert 0.0 < total < 1.0


def test_openalex_cost_usd_header_wins_when_both_are_present(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """v3 amendment §1: the USD header is preferred, so the credit count is not added."""

    async def call(client: OpenAlexClient) -> float:
        await client.work(DOI)
        return client.openalex_usd

    total, _ = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=(
                    (OPENALEX_COST_USD_HEADER, "0.5000"),
                    (OPENALEX_CREDITS_HEADER, "3"),
                ),
            ),
        ],
        build=_openalex_builder(),
        call=call,
    )
    assert total == pytest.approx(0.5000)


def test_openalex_an_absent_or_unusable_cost_header_preserves_the_total(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """S5 (v2 amendment §3.2): an absent or unparseable header never resets or raises."""

    async def call(client: OpenAlexClient) -> float:
        await client.work(DOI)  # a real cost
        await client.work(DOI)  # no cost header at all
        await client.work(DOI)  # an unparseable cost header
        return client.openalex_usd

    total, _ = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=((OPENALEX_COST_USD_HEADER, "0.0042"),),
            ),
            Answer(200, json.dumps(_OPENALEX_BODY).encode()),
            Answer(
                200,
                json.dumps(_OPENALEX_BODY).encode(),
                headers=((OPENALEX_COST_USD_HEADER, "not-a-number"),),
            ),
        ],
        build=_openalex_builder(),
        call=call,
    )
    assert total == pytest.approx(0.0042)


def test_openalex_auth_unavailable_unusable_and_unknown_doi(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    reasons: list[str] = []

    async def call(client: OpenAlexClient) -> None:
        for error, reason in (
            (DependencyAuthFailed, "dependency_auth_failed"),
            (DependencyUnavailable, "dependency_server_error"),
            (DependencyUnavailable, "dependency_response_invalid"),
        ):
            with pytest.raises(error) as caught:
                await client.work(DOI)
            assert caught.value.service == "openalex"
            reasons.append(caught.value.reason_code)
            del reason
        # The unknown-DOI 404 is the not-found outcome, never an error.
        work = await client.work("10.9999/nowhere")
        assert work is None

    run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="openalex",
        host=OPENALEX_HOST,
        actions=[
            Answer(401),
            Answer(500),
            Answer(200, b"<not-json>"),
            Answer(404),
        ],
        build=_openalex_builder(),
        call=call,
        timeout=5.0,
    )
    assert reasons == [
        "dependency_auth_failed",
        "dependency_server_error",
        "dependency_response_invalid",
    ]


# ------------------------------------------------------------------ Unpaywall (row B4)


def test_unpaywall_work_builds_the_documented_request_with_the_email_last(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="unpaywall",
        host=UNPAYWALL_HOST,
        actions=[Answer(200, json.dumps(_UNPAYWALL_BODY).encode())],
        build=lambda p, a: UnpaywallClient(policy=p, audit=a, email=CONTACT),
        call=lambda client: client.work(DOI),
    )
    (head,) = requests
    target = request_target(head)
    assert target.split("?", 1)[0] == f"/v2/{DOI}"
    # The email parameter is the whole query string -- hence the final parameter -- and the
    # retired search path is never built.
    assert urlsplit(target).query == f"email={quote(CONTACT, safe='')}"
    assert "/v2/search" not in target
    assert page is not None
    assert page.is_oa is True and page.oa_status == "gold" and page.host_type == "publisher"
    assert page.location is not None
    assert (
        page.location.url,
        page.location.host,
        page.location.license,
    ) == ("https://pdf.example.test/a.pdf", "pdf.example.test", "cc-by-nc")


def test_unpaywall_404_and_status_mapping(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    missed: list[Any] = []
    reasons: list[str] = []

    async def call(client: UnpaywallClient) -> None:
        # The unknown-DOI 404 is the not-found outcome, never an error.
        missed.append(await client.work("10.9999/nowhere"))
        with pytest.raises(DependencyUnavailable) as unusable:
            await client.work(DOI)  # in this answer ``is_oa`` is not a bool
        reasons.append(unusable.value.reason_code)
        with pytest.raises(DependencyUnavailable) as down:
            await client.work(DOI)  # the 500
        reasons.append(down.value.reason_code)

    def build(p: EgressPolicy, a: AuditWriter) -> UnpaywallClient:
        return UnpaywallClient(policy=p, audit=a, email=CONTACT)

    run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service="unpaywall",
        host=UNPAYWALL_HOST,
        actions=[
            Answer(404),
            Answer(200, json.dumps({"is_oa": "yes"}).encode()),
            Answer(500),
        ],
        build=build,
        call=call,
        timeout=5.0,
    )
    assert missed == [None]
    assert reasons == ["dependency_response_invalid", "dependency_server_error"]


# ------------------------------------------------------------------ arXiv (row B5)


def test_arxiv_pdf_links_are_exactly_the_returned_urls(
    policy: EgressPolicy,
    audit: AuditWriter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> tuple[tuple[str, ...], list[bytes]]:
        async with StubServer([Answer(200, _ATOM_DOC)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = ArxivClient(
                policy=overlay(policy, [rule(ARXIV_HOST)], service=ARXIV_SERVICE_ID, timeout=5.0),
                audit=audit,
                budget=_arxiv_budget(tmp_path, 0.01),
            )
            try:
                links = await client.pdf_links([ARXIV_ID, ARXIV_OLD_ID])
            finally:
                await client.aclose()
            return links, list(server.requests)

    links, requests = asyncio.run(main())
    (head,) = requests
    assert request_target(head).split("?", 1)[0] == ARXIV_QUERY_PATH
    assert query_of(head) == {"id_list": f"{ARXIV_ID},{ARXIV_OLD_ID}"}
    # The links are the URLs the API returned -- verbatim, in entry order, http scheme kept,
    # and the third one deliberately not derivable from its own id. Entry text is never read.
    assert links == (
        f"http://arxiv.org/pdf/{ARXIV_ID}",
        f"http://arxiv.org/pdf/{ARXIV_OLD_ID}",
        "http://arxiv.org/pdf/1809.99999v3",
    )
    assert TITLE not in str(links)


def test_arxiv_exchange_holds_the_budget_lease_completion_to_start(
    policy: EgressPolicy,
    audit: AuditWriter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    budget = _arxiv_budget(tmp_path, 0.5)

    async def main() -> tuple[float, float, float, int]:
        async with StubServer([SILENT, Answer(200, _ATOM_DOC)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = ArxivClient(
                policy=overlay(policy, [rule(ARXIV_HOST)], service=ARXIV_SERVICE_ID, timeout=1.0),
                audit=audit,
                budget=budget,
            )
            try:
                # The first exchange runs a SILENT stub through to the 1 s zone cap and still
                # completes its lease: the recorded completion is the exchange's END, not its
                # start -- the discriminator for a lease held across the whole exchange.
                started = time.time()
                with pytest.raises(DependencyUnavailable):
                    await client.pdf_links([ARXIV_ID])
                completed = budget.last_completion()
                assert completed is not None
                # The second exchange waits out the remaining interval before its request.
                await client.pdf_links([ARXIV_ID])
                back = time.time()
            finally:
                await client.aclose()
            return started, completed, back, len(server.requests)

    started, completed, back, requests = asyncio.run(main())
    assert requests == 2  # both exchanges reached the stub
    assert completed - started >= 0.9  # the lease outlived the full timed-out exchange
    # The second exchange -- waiting out the remaining interval, then its own exchange -- is at
    # least a full interval after the first exchange's recorded completion: completion → start.
    assert back - completed >= 0.45


def test_arxiv_failure_completes_the_lease_and_a_long_wait_is_refused(
    policy: EgressPolicy,
    audit: AuditWriter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    # One budget and one client: the first exchange fails on a 5xx and still completes its
    # lease, so the second -- 30 seconds later measured completion → start -- is refused before
    # it starts, and the second request is never made.
    budget = _arxiv_budget(tmp_path, 30.0)

    async def main() -> tuple[str, str, int]:
        async with StubServer([Answer(500)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = ArxivClient(
                policy=overlay(policy, [rule(ARXIV_HOST)], service=ARXIV_SERVICE_ID, timeout=0.4),
                audit=audit,
                budget=budget,
            )
            try:
                with pytest.raises(DependencyUnavailable) as failed:
                    await client.pdf_links([ARXIV_ID])
                with pytest.raises(DependencyRateLimited) as refused:
                    await client.pdf_links([ARXIV_ID])
            finally:
                await client.aclose()
            return failed.value.reason_code, refused.value.reason_code, len(server.requests)

    failed_reason, refused_reason, requests = asyncio.run(main())
    assert failed_reason == "dependency_server_error"
    assert refused_reason == "egress_rate_limit_wait_too_long"
    assert requests == 1
    assert budget.last_completion() is not None  # the failed lease completed


def test_arxiv_ids_are_validated_before_any_request(
    policy: EgressPolicy,
    audit: AuditWriter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> list[bytes]:
        async with StubServer([Answer(200, _ATOM_DOC)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = ArxivClient(
                policy=overlay(policy, [rule(ARXIV_HOST)], service=ARXIV_SERVICE_ID, timeout=5.0),
                audit=audit,
                budget=_arxiv_budget(tmp_path, 0.01),
            )
            try:
                for bad in (["not an arxiv id"], [], [DOI, ARXIV_ID]):
                    with pytest.raises(ValueError):
                        await client.pdf_links(bad)
            finally:
                await client.aclose()
            return list(server.requests)

    assert asyncio.run(main()) == []


def test_arxiv_malformed_body_is_an_unusable_response(
    policy: EgressPolicy,
    audit: AuditWriter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def call(client: ArxivClient) -> None:
        for _body in (b"<html>not atom</html>", b"", _ATOM_DOC.replace(b"<feed", b"<nope", 1)):
            with pytest.raises(DependencyUnavailable) as caught:
                await client.pdf_links([ARXIV_ID])
            assert caught.value.reason_code == "dependency_response_invalid"
            assert caught.value.service == ARXIV_SERVICE_ID

    run_exchange(
        policy,
        audit,
        monkeypatch,
        certificate,
        service=ARXIV_SERVICE_ID,
        host=ARXIV_HOST,
        actions=[
            Answer(200, b"<html>not atom</html>"),
            Answer(200, b""),
            Answer(200, _ATOM_DOC.replace(b"<feed", b"<nope", 1)),
        ],
        build=lambda p, a: ArxivClient(policy=p, audit=a, budget=_arxiv_budget(tmp_path, 0.01)),
        call=call,
        timeout=5.0,
    )

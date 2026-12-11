"""The thin service clients: construction, query building, status mapping. No request is sent."""

from __future__ import annotations

import pytest

from martes.audit import AuditWriter
from martes.egress import (
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    EgressPolicyInvalid,
    EgressTransport,
    MaterialsProjectClient,
    OptimadeClient,
)
from martes.egress.services import (
    ARXIV_SERVICE_ID,
    BRAVE_SERVICE_ID,
    CROSSREF_SERVICE_ID,
    MP_BASE_URL,
    MP_KEY_HEADER,
    MP_SERVICE_ID,
    OPENALEX_SERVICE_ID,
    UNPAYWALL_SERVICE_ID,
    ReturnableUrl,
    check_status,
    optimade_filter,
    optimade_service_id,
    parse_returnable_url,
)


def test_materials_project_client_is_bound_to_its_service(
    policy: EgressPolicy, audit: AuditWriter
) -> None:
    client = MaterialsProjectClient(policy=policy, audit=audit, api_key="CANARY-unit-test-key")
    assert isinstance(client.transport, EgressTransport)
    assert client.transport.service == "materials-project"
    assert client.transport.zone_name == "service"
    assert MP_BASE_URL == "https://api.materialsproject.org"
    assert MP_KEY_HEADER == "x-api-key"
    for bad in ("", "kéy"):
        with pytest.raises(EgressPolicyInvalid):
            MaterialsProjectClient(policy=policy, audit=audit, api_key=bad)


@pytest.mark.parametrize(
    ("provider", "base"),
    [
        ("cod", "https://www.crystallography.net/cod/optimade"),
        ("oqmd", "https://oqmd.org/optimade/"),
        ("alexandria", "https://alexandria.icams.rub.de/pbe"),
    ],
)
def test_optimade_clients_take_a_listed_base_url(
    policy: EgressPolicy, audit: AuditWriter, provider: str, base: str
) -> None:
    client = OptimadeClient(provider_id=provider, base_url=base, policy=policy, audit=audit)
    assert client.service_id == f"optimade-{provider}"
    assert client.transport.service == client.service_id


@pytest.mark.parametrize(
    ("provider", "base"),
    [
        ("cod", "http://www.crystallography.net/cod/optimade"),
        ("cod", "https://oqmd.org/optimade"),
        ("cod", "https://www.crystallography.net/cod/optimade?x=1"),
        ("oqmd", "https://user@oqmd.org/optimade"),
        ("mp", "https://optimade.materialsproject.org"),
    ],
)
def test_optimade_clients_refuse_other_base_urls(
    policy: EgressPolicy, audit: AuditWriter, provider: str, base: str
) -> None:
    with pytest.raises(EgressPolicyInvalid):
        OptimadeClient(provider_id=provider, base_url=base, policy=policy, audit=audit)


def test_optimade_filter_uses_the_v1_grammar() -> None:
    assert optimade_filter(["Si", "O"], 2) == 'elements HAS ALL "Si","O" AND nelements=2'
    for elements, n in ((["si"], 1), (["Si", "Si"], 2), ([], 1), (['O" OR "1'], 1), (["O"], 0)):
        with pytest.raises(ValueError):
            optimade_filter(elements, n)
    with pytest.raises(ValueError):
        optimade_filter(["Si", "O", "N"], 2)
    with pytest.raises(ValueError):
        optimade_service_id("Bad-Id")


@pytest.mark.parametrize(
    ("status", "error", "reason"),
    [
        (401, DependencyAuthFailed, "dependency_auth_failed"),
        (403, DependencyAuthFailed, "dependency_auth_failed"),
        (429, DependencyRateLimited, "dependency_rate_limited"),
        (500, DependencyUnavailable, "dependency_server_error"),
        (503, DependencyUnavailable, "dependency_server_error"),
        (404, DependencyUnavailable, "dependency_unexpected_status"),
        (301, DependencyUnavailable, "dependency_unexpected_status"),
    ],
)
def test_status_mapping(status: int, error: type[Exception], reason: str) -> None:
    with pytest.raises(error) as caught:
        check_status("materials-project", status)
    assert caught.value.reason_code == reason  # type: ignore[attr-defined]
    assert caught.value.service == "materials-project"  # type: ignore[attr-defined]
    assert "materials" not in str(caught.value)  # fixed text, never the service or the URL


def test_only_the_search_service_treats_422_as_the_documented_credential_rejection() -> None:
    with pytest.raises(DependencyAuthFailed) as caught:
        check_status(BRAVE_SERVICE_ID, 422)
    assert caught.value.reason_code == "dependency_auth_failed"
    assert caught.value.service == BRAVE_SERVICE_ID
    assert "search" not in str(caught.value)  # fixed text, never the service
    # The leak proof: every real non-search service id, plus a dynamic OPTIMADE-shaped id,
    # keeps 422 an unexpected status. An unknown id defaults to no extra auth statuses, which
    # is what makes the lookup fail closed.
    for service in (
        MP_SERVICE_ID,
        CROSSREF_SERVICE_ID,
        OPENALEX_SERVICE_ID,
        UNPAYWALL_SERVICE_ID,
        ARXIV_SERVICE_ID,
        "optimade-oqmd",
    ):
        with pytest.raises(DependencyUnavailable) as other:
            check_status(service, 422)
        assert other.value.reason_code == "dependency_unexpected_status"


def test_2xx_passes() -> None:
    for status in (200, 201, 204):
        check_status("materials-project", status)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://host/x?q=1#f",
            ReturnableUrl("https", "host", False, "https://host/x"),
        ),
        (
            "http://user:pw@host/x",
            ReturnableUrl("http", "host", True, "http://user:pw@host/x"),
        ),
        ("ftp://host/x", ReturnableUrl("ftp", "host", False, "ftp://host/x")),
        ("http://", ReturnableUrl("http", "", False, "http:")),
    ],
)
def test_parse_returnable_url_reports_each_parsed_field(url: str, expected: ReturnableUrl) -> None:
    assert parse_returnable_url(url, service="crossref") == expected


def test_parse_returnable_url_maps_a_parse_failure_to_the_service_fault() -> None:
    with pytest.raises(DependencyUnavailable) as caught:
        parse_returnable_url("http://[::1", service="unpaywall")
    assert caught.value.service == "unpaywall"
    assert caught.value.reason_code == "dependency_response_invalid"

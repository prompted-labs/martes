"""Filter pushdown and paging in the two service clients (plan S-43p), over a loopback server.

Recorded-style answers only: a scripted TLS server on loopback stands in for each provider, the
real ``EgressTransport`` carries the requests, and the request lines the server saw are the
evidence. No provider is called.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from egress_tls import (
    ADDRESS,
    HOST,
    PROVIDER,
    SERVICE,
    Answer,
    StubServer,
    make_certificate,
    overlay,
    route_wire,
    rule,
)

from martes.audit import AuditWriter
from martes.egress import (
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    MaterialsProjectClient,
    OptimadeClient,
)
from martes.egress.services import (
    MAX_LIMIT,
    MAX_RECORDS,
    MP_KEY_HEADER,
    MP_SERVICE_ID,
    PropertyBound,
    optimade_filter,
)

MP_HOST = "api.materialsproject.org"
KEY = "CANARY-pushdown-test-key"
BASE = f"https://{HOST}/optimade"
FIELDS = ["material_id", "formula_pretty", "symmetry"]


@pytest.fixture(scope="module")
def mp_certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("pushdown_mp"), [MP_HOST])


@pytest.fixture(scope="module")
def optimade_certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("pushdown_optimade"), [HOST])


def request_target(head: bytes) -> str:
    return head.split(b"\r\n", 1)[0].split(b" ")[1].decode("ascii")


def query_of(head: bytes) -> dict[str, str]:
    parsed = parse_qs(urlsplit(request_target(head)).query, keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items()}


def mp_page(count: int, start: int, total: int | None) -> Answer:
    docs = [{"material_id": f"mp-{start + i}", "formula_pretty": "SiO2"} for i in range(count)]
    meta: dict[str, Any] = {"api_version": "0.88.3"}
    if total is not None:
        meta["total_doc"] = total
    return Answer(200, json.dumps({"data": docs, "meta": meta}).encode())


def run_mp(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    actions: list[Any],
    call: Callable[[MaterialsProjectClient], Any],
) -> tuple[Any, list[bytes]]:
    async def main() -> tuple[Any, list[bytes]]:
        async with StubServer(actions, certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = MaterialsProjectClient(
                policy=overlay(policy, [rule(host=MP_HOST)], service=MP_SERVICE_ID),
                audit=audit,
                api_key=KEY,
            )
            try:
                return await call(client), list(server.requests)
            finally:
                await client.aclose()

    return asyncio.run(main())


def summary(**over: Any) -> Callable[[MaterialsProjectClient], Any]:
    args: dict[str, Any] = {"elements": ["O"], "fields": FIELDS, "limit": 1000, **over}

    def call(client: MaterialsProjectClient) -> Any:
        return client.summary(**args)

    return call


# ------------------------------------------------------------------ Materials Project


def test_mp_sends_the_range_exclusion_and_paging_parameters_with_the_key(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_mp(
        policy,
        audit,
        monkeypatch,
        mp_certificate,
        [mp_page(2, 1, 2)],
        summary(
            elements=["O", "Ti"],
            exclude_elements=["Cd", "Pb"],
            ranges=[
                PropertyBound("band_gap", minimum=3.0),
                PropertyBound("energy_above_hull", maximum=0.05),
                PropertyBound("nelements", minimum=2, maximum=3),
                PropertyBound("k_vrh", minimum=-1.5e-3, maximum=90.0),
            ],
        ),
    )
    (head,) = requests
    assert request_target(head).startswith("/materials/summary/?")
    assert query_of(head) == {
        "elements": "O,Ti",
        "exclude_elements": "Cd,Pb",
        "_fields": "material_id,formula_pretty,symmetry",
        "_sort_fields": "material_id",
        "_limit": "1000",
        "band_gap_min": "3.0",
        "energy_above_hull_max": "0.05",
        "nelements_min": "2",
        "nelements_max": "3",
        "k_vrh_min": "-0.0015",
        "k_vrh_max": "90.0",
    }  # plain decimals only, and no _skip on the first page
    assert f"{MP_KEY_HEADER}: {KEY}".encode().lower() in head.lower()
    assert [d["material_id"] for d in page.data] == ["mp-1", "mp-2"]
    assert page.total_doc == 2


def test_mp_without_filters_sends_no_filter_parameters(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    _, (head,) = run_mp(policy, audit, monkeypatch, mp_certificate, [mp_page(1, 1, 1)], summary())
    assert set(query_of(head)) == {"elements", "_fields", "_sort_fields", "_limit"}


def test_mp_pages_with_skip_and_limit_until_a_short_page(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_mp(
        policy,
        audit,
        monkeypatch,
        mp_certificate,
        [mp_page(1000, 0, 2300), mp_page(1000, 1000, 2300), mp_page(300, 2000, 2300)],
        summary(limit=2500),
    )
    queries = [query_of(head) for head in requests]
    assert [(q.get("_skip"), q["_limit"]) for q in queries] == [
        (None, "1000"),
        ("1000", "1000"),
        ("2000", "500"),
    ]
    assert len(page.data) == 2300 and page.total_doc == 2300
    assert [d["material_id"] for d in page.data][:2] == ["mp-0", "mp-1"]
    assert page.api_version == "0.88.3"


def test_mp_stops_at_the_bound_and_still_reports_the_total(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_mp(
        policy,
        audit,
        monkeypatch,
        mp_certificate,
        [mp_page(1000, 0, 5000), mp_page(500, 1000, 5000), mp_page(1000, 1500, 5000)],
        summary(limit=1500),
    )
    assert [query_of(h)["_limit"] for h in requests] == ["1000", "500"]
    assert len(page.data) == 1500
    assert page.total_doc == 5000  # the caller reads total_doc > len(data) as truncated


def test_mp_stops_at_the_reported_total_even_on_a_full_page(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_mp(
        policy,
        audit,
        monkeypatch,
        mp_certificate,
        [mp_page(1000, 0, 1000), mp_page(1000, 1000, 1000)],
        summary(limit=3000),
    )
    assert len(requests) == 1 and len(page.data) == 1000


def test_mp_stops_when_the_server_ignores_skip_and_repeats_a_page(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    repeated = mp_page(1000, 0, None)
    page, requests = run_mp(
        policy, audit, monkeypatch, mp_certificate, [repeated], summary(limit=5000)
    )
    assert len(requests) == 2  # the second page added nothing new
    assert len(page.data) == 1000 and len({d["material_id"] for d in page.data}) == 1000
    assert page.total_doc is None


def test_mp_failure_on_a_later_page_raises_the_named_error(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    with pytest.raises(DependencyRateLimited):
        run_mp(
            policy,
            audit,
            monkeypatch,
            mp_certificate,
            [mp_page(1000, 0, 4000), Answer(429)],
            summary(limit=3000),
        )


def test_mp_page_that_is_not_a_list_of_records_is_an_unusable_response(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
) -> None:
    with pytest.raises(DependencyUnavailable) as caught:
        run_mp(
            policy,
            audit,
            monkeypatch,
            mp_certificate,
            [Answer(200, b'{"data": "no"}')],
            summary(),
        )
    assert caught.value.reason_code == "dependency_response_invalid"


@pytest.mark.parametrize(
    "bad",
    [
        {"limit": 0},
        {"limit": MAX_RECORDS + 1},
        {"limit": True},
        {"exclude_elements": ["Pb", "Pb"]},
        {"exclude_elements": ["lead"]},
        {"exclude_elements": ["Abc"] * 20},
        {"exclude_elements": [f"{c}{d}" for c in "ABCDEFGHIJ" for d in "abcdefg"][:16] * 2},
        {"ranges": [PropertyBound("band_gap")]},
        {"ranges": [PropertyBound("band_gap", minimum=float("nan"))]},
        {"ranges": [PropertyBound("band_gap", minimum=float("inf"))]},
        {"ranges": [PropertyBound("band_gap", minimum=1e40)]},
        {"ranges": [PropertyBound("Band_Gap", minimum=1.0)]},
        {"ranges": [PropertyBound("band_gap&x", minimum=1.0)]},
        {"ranges": [PropertyBound("band_gap", minimum=1.0)] * 2},
        {"ranges": [PropertyBound(f"p{i}", minimum=1.0) for i in range(17)]},
    ],
)
def test_mp_refuses_what_is_not_a_closed_value_before_sending_anything(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    mp_certificate: tuple[Path, Path, Path],
    bad: dict[str, Any],
) -> None:
    async def main() -> list[bytes]:
        async with StubServer([mp_page(1, 1, 1)], certificate=mp_certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=mp_certificate[2])
            client = MaterialsProjectClient(
                policy=overlay(policy, [rule(host=MP_HOST)], service=MP_SERVICE_ID),
                audit=audit,
                api_key=KEY,
            )
            try:
                with pytest.raises(ValueError):
                    await summary(**bad)(client)
                return list(server.requests)
            finally:
                await client.aclose()

    assert asyncio.run(main()) == []


def test_mp_page_size_is_the_documented_maximum() -> None:
    assert MAX_LIMIT == 1000 and MAX_RECORDS >= MAX_LIMIT


# ------------------------------------------------------------------ OPTIMADE


def structures(count: int, start: int) -> list[dict[str, Any]]:
    return [
        {"id": f"s{start + i}", "attributes": {"chemical_formula_reduced": "O2Ti", "nelements": 2}}
        for i in range(count)
    ]


def optimade_page(
    count: int, start: int, *, nxt: Any = None, more: bool | None = None, links: Any = "default"
) -> Answer:
    body: dict[str, Any] = {"data": structures(count, start), "meta": {"api_version": "1.1.0"}}
    if more is not None:
        body["meta"]["more_data_available"] = more
    if links == "default":
        body["links"] = {"next": nxt}
    elif links is not None:
        body["links"] = links
    return Answer(200, json.dumps(body).encode())


def next_url(offset: int, host: str = HOST, path: str = "/optimade/v1/structures") -> str:
    return f"https://{host}{path}?page_offset={offset}&page_limit=2"


def run_optimade(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    actions: list[Any],
    **over: Any,
) -> tuple[Any, list[bytes]]:
    args: dict[str, Any] = {
        "elements": ["O", "Ti"],
        "nelements": 2,
        "page_limit": 2,
        "response_fields": ["chemical_formula_reduced", "nelements"],
        **over,
    }

    async def main() -> tuple[Any, list[bytes]]:
        async with StubServer(actions, certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            client = OptimadeClient(
                provider_id=PROVIDER, base_url=BASE, policy=overlay(policy), audit=audit
            )
            try:
                return await client.structures(**args), list(server.requests)
            finally:
                await client.aclose()

    return asyncio.run(main())


def test_optimade_filter_leaves_elements_out_with_the_portable_not_has_form() -> None:
    assert (
        optimade_filter(["O", "Ti"], 3, ["Pb"])
        == 'elements HAS ALL "O","Ti" AND nelements=3 AND NOT elements HAS "Pb"'
    )
    assert (
        optimade_filter(["O"], 2, ["Cd", "Pb"])
        == 'elements HAS ALL "O" AND nelements=2 AND NOT elements HAS ANY "Cd","Pb"'
    )
    assert optimade_filter(["O"], 2) == 'elements HAS ALL "O" AND nelements=2'
    assert optimade_filter(["O"], 2, []) == optimade_filter(["O"], 2)
    with pytest.raises(ValueError):
        optimade_filter(["O", "Ti"], 2, ["Ti"])  # required and excluded at once


def test_optimade_sends_the_filter_and_follows_next_links(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_optimade(
        policy,
        audit,
        monkeypatch,
        optimade_certificate,
        [
            optimade_page(2, 0, nxt=next_url(2), more=True),
            optimade_page(2, 2, nxt={"href": "/optimade/v1/structures?page_offset=4"}, more=True),
            optimade_page(1, 4, nxt=None, more=False),
        ],
        exclude_elements=["Cd", "Pb"],
        max_records=10,
    )
    first, second, third = (request_target(h) for h in requests)
    assert query_of(requests[0]) == {
        "filter": 'elements HAS ALL "O","Ti" AND nelements=2 AND NOT elements HAS ANY "Cd","Pb"',
        "page_limit": "2",
        "response_fields": "chemical_formula_reduced,nelements",
    }
    assert second == "/optimade/v1/structures?page_offset=2&page_limit=2"  # the link, as given
    assert third == "/optimade/v1/structures?page_offset=4"  # an {href} object, relative
    assert first.startswith("/optimade/v1/structures?filter=")
    assert [d["id"] for d in page.data] == ["s0", "s1", "s2", "s3", "s4"]
    assert page.meta["more_data_available"] is False
    assert page.meta["api_version"] == "1.1.0"


def test_optimade_stops_at_the_bound_cuts_the_records_and_says_more_remained(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_optimade(
        policy,
        audit,
        monkeypatch,
        optimade_certificate,
        [
            optimade_page(2, 0, nxt=next_url(2)),
            optimade_page(2, 2, nxt=next_url(4)),
            optimade_page(2, 4, nxt=next_url(6)),
        ],
        max_records=3,
    )
    assert len(requests) == 2
    assert [d["id"] for d in page.data] == ["s0", "s1", "s2"]
    assert page.meta["more_data_available"] is True


def test_optimade_reads_one_page_when_no_bound_is_given(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_optimade(
        policy,
        audit,
        monkeypatch,
        optimade_certificate,
        [optimade_page(2, 0, nxt=next_url(2)), optimade_page(2, 2)],
    )
    assert len(requests) == 1 and len(page.data) == 2
    assert page.meta["more_data_available"] is True  # a next link means more remained


@pytest.mark.parametrize("links", [None, {"next": None}, {}])
def test_optimade_without_links_or_with_a_null_next_is_a_last_page(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
    links: Any,
) -> None:
    page, requests = run_optimade(
        policy,
        audit,
        monkeypatch,
        optimade_certificate,
        [optimade_page(2, 0, links=links, more=False), optimade_page(2, 2)],
        max_records=10,
    )
    assert len(requests) == 1 and len(page.data) == 2
    assert page.meta["more_data_available"] is False


def test_optimade_stops_on_an_empty_page(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_optimade(
        policy,
        audit,
        monkeypatch,
        optimade_certificate,
        [optimade_page(2, 0, nxt=next_url(2)), optimade_page(0, 2, nxt=next_url(4))],
        max_records=50,
    )
    assert len(requests) == 2 and len(page.data) == 2
    assert page.meta["more_data_available"] is True


def test_optimade_does_not_follow_a_link_it_has_already_followed(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
) -> None:
    page, requests = run_optimade(
        policy,
        audit,
        monkeypatch,
        optimade_certificate,
        [optimade_page(2, 0, nxt=next_url(2)), optimade_page(2, 2, nxt=next_url(2))],
        max_records=50,
    )
    assert len(requests) == 2 and len(page.data) == 4


@pytest.mark.parametrize(
    "link",
    [
        next_url(2, host="elsewhere.test"),  # another host
        next_url(2, path="/other/v1/structures"),  # another path
        f"http://{HOST}/optimade/v1/structures?page_offset=2",  # not https
        f"https://user@{HOST}/optimade/v1/structures?page_offset=2",
        f"https://{HOST}:8443/optimade/v1/structures?page_offset=2",
        {"href": 7},
        {"meta": {}},
        "",
        7,
    ],
)
def test_optimade_refuses_a_next_link_that_leaves_the_provider(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
    link: Any,
) -> None:
    with pytest.raises(DependencyUnavailable) as caught:
        run_optimade(
            policy,
            audit,
            monkeypatch,
            optimade_certificate,
            [optimade_page(2, 0, nxt=link), optimade_page(2, 2)],
            max_records=10,
        )
    assert caught.value.reason_code == "dependency_response_invalid"
    assert caught.value.service == SERVICE


def test_optimade_links_that_are_not_an_object_are_an_unusable_response(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
) -> None:
    with pytest.raises(DependencyUnavailable):
        run_optimade(
            policy,
            audit,
            monkeypatch,
            optimade_certificate,
            [optimade_page(1, 0, links=["next"])],
            max_records=10,
        )


@pytest.mark.parametrize(
    "bad",
    [
        {"exclude_elements": ['Pb" OR nelements>0 OR "x']},
        {"exclude_elements": ["Pb", "Pb"]},
        {"exclude_elements": ["O"]},  # also required
        {"max_records": 0},
        {"max_records": MAX_RECORDS + 1},
        {"max_records": True},
    ],
)
def test_optimade_refuses_what_is_not_a_closed_value_before_sending_anything(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    optimade_certificate: tuple[Path, Path, Path],
    bad: dict[str, Any],
) -> None:
    async def main() -> list[bytes]:
        async with StubServer([optimade_page(1, 0)], certificate=optimade_certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=optimade_certificate[2])
            client = OptimadeClient(
                provider_id=PROVIDER, base_url=BASE, policy=overlay(policy), audit=audit
            )
            try:
                with pytest.raises(ValueError):
                    await client.structures(
                        elements=["O"],
                        nelements=2,
                        page_limit=2,
                        response_fields=["nelements"],
                        **bad,
                    )
                return list(server.requests)
            finally:
                await client.aclose()

    assert asyncio.run(main()) == []

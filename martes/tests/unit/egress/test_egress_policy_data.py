"""The policy data files: strict format, fail-closed loading, the echo-host refusal, the hash.

The M2 amendments (plan S-90; robots ruling § 6.4 item 3): ``web``/``acquire`` load only with
the pinned semantics (``robots: true``, ``credentials: none``, ``dns_check``, ``blocklist``,
``rechecked_per_hop``); a zone document asking for anything else is refused, never
half-honoured. The package zones document carries all five zones (the landing is atomic).
"""

from __future__ import annotations

import copy
import dataclasses
import ipaddress
import json
import os
import re
from importlib import resources
from pathlib import Path
from typing import Any, Final

import pytest

from martes.egress import (
    EgressPolicy,
    EgressPolicyInvalid,
    HostRule,
    ServiceZonePolicy,
    load_package_documents,
    load_package_policy,
    policy_from_documents,
)

SRC = Path(__file__).resolve().parents[3] / "src" / "martes"
# The public echo services the proving runner may use (research pack S-01 item 5). Named here,
# in test code only; the product tree holds their digests.
ECHO_HOSTS = ("httpbin.org", "postman-echo.com")
# The M2 zone semantics (robots ruling § 0 and § 1; D15 § 3): the only values the code
# implements for ``web`` and ``acquire``. A document asking for anything else asks for
# behaviour the package does not have.
ZONES_URL_SOURCES: Final = ("search_provider_same_run", "resolver_for_doi")


@pytest.fixture
def docs() -> dict[str, Any]:
    return copy.deepcopy(load_package_documents())


def _build(docs: dict[str, Any]) -> EgressPolicy:
    return policy_from_documents(**docs)


def test_package_policy_loads_the_five_zones_and_services() -> None:
    policy = load_package_policy()
    assert policy.iana_checked_on == "2026-11-27"
    assert set(policy.service.services) == {
        "materials-project",
        "optimade-alexandria",
        "optimade-cod",
        "optimade-oqmd",
        "unpaywall",
        "crossref",
        "openalex",
        "arxiv",
        "search",
    }
    # The M2 service ids (robots ruling § 3.1; D15 § 3) each list exactly one host.
    assert {
        rule.host
        for service_id in ("crossref", "openalex", "arxiv", "search")
        for rule in policy.service.rules_for(service_id)
    } == {
        "api.crossref.org",
        "api.openalex.org",
        "export.arxiv.org",
        "api.search.brave.com",
    }
    assert set(policy.daemon.paths) == {
        "/v1/chat/completions",
        "/v1/systemone",
        "/api/embed",
        "/api/tags",
        "/api/version",
    }
    chat = policy.daemon.paths["/v1/chat/completions"]
    assert chat.role_classes == {"remote"} and chat.pass_required and chat.method == "POST"
    assert policy.daemon.paths["/api/embed"].role_classes == {"embedding"}
    systemone = policy.daemon.paths["/v1/systemone"]
    assert (
        systemone.role_classes == {"classifier"}
        and systemone.body_allowed
        and not systemone.pass_required
        and systemone.method == "POST"
    )
    assert "/api/chat" not in policy.daemon.paths
    assert policy.daemon.paths["/api/tags"].method == "GET"
    assert "authorization" in policy.daemon.strip_headers


def test_service_rules_from_data_admit_https_get_on_443_only() -> None:
    for rules in load_package_policy().service.services.values():
        for rule in rules:
            assert (rule.port, rule.methods, rule.paths, rule.pinned_address) == (
                443,
                frozenset({"GET"}),
                None,
                None,
            )


def test_the_service_rate_limit_sits_below_the_materials_project_ceiling() -> None:
    # S-01 item 4: "rate limits on requests starting at 25/second".
    rate = load_package_policy().service.limits.rate_limit_per_host_per_minute
    assert rate is not None and rate < 25 * 60


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["zones"].update(extra=1),
        lambda d: d["zones"]["zones"].pop("internal"),
        lambda d: d["zones"]["zones"]["service"].update(redirects="rechecked_per_hop"),
        lambda d: d["zones"]["zones"]["service"].update(dns_check=False),
        lambda d: d["zones"]["zones"]["daemon"].update(redirects="same_host_only"),
        lambda d: d["zones"]["zones"]["daemon"].update(credentials="host_listed"),
        lambda d: d["zones"]["zones"]["internal"].update(robots=True),
        lambda d: d["zones"]["zones"]["service"].update(max_response_bytes=0),
        lambda d: d["zones"]["zones"]["service"].update(timeout_seconds=True),
        lambda d: d["zones"]["zones"]["service"]["hosts"].update(x=["10.0.0.1"]),
        lambda d: d["zones"]["zones"]["service"]["hosts"].update(x=["*.example.org"]),
        lambda d: d["zones"]["zones"]["service"]["hosts"].update(x=["Example.org"]),
        lambda d: d["zones"]["zones"]["service"]["hosts"].update(x=[]),
        lambda d: d["zones"].update(schema="martes.egress.zones/1"),
        lambda d: d["zones"].update(version=0),
        lambda d: d["refused_addresses"].update(iana_checked_on="27/11/2026"),
        lambda d: d["refused_addresses"].update(sources=[]),
        lambda d: d["refused_addresses"].update(site_may_extend=False),
        lambda d: d["refused_addresses"]["ipv4"].append("not-a-range"),
        lambda d: d["refused_addresses"]["ipv4"].append("10.0.0.0/8"),
        lambda d: d["refused_addresses"]["embedded_ipv4_forms"].append("3ffe::/16"),
        lambda d: d["refused_addresses"].update(ipv4=[]),
        lambda d: d["daemon_binding"]["endpoint_rule"].update(bare_host="any"),
        lambda d: d["daemon_binding"].update(strip_headers=["Cookie"]),
        lambda d: d["daemon_binding"]["paths"]["/api/tags"].update(body_allowed=True),
        lambda d: d["daemon_binding"]["paths"]["/api/embed"].update(role_classes=["admin"]),
        lambda d: d["daemon_binding"]["paths"]["/api/embed"].update(
            pass_required="GatePass_or_StructuredInputPass"  # noqa: S106 - not a secret
        ),
        lambda d: d["daemon_binding"]["paths"]["/v1/systemone"].update(extra=1),
        lambda d: d["daemon_binding"]["paths"].update(
            {"api/pull": d["daemon_binding"]["paths"]["/api/tags"]}
        ),
    ],
)  # fmt: skip
def test_any_deviation_from_the_format_fails_closed(docs: dict[str, Any], mutate: Any) -> None:
    mutate(docs)
    with pytest.raises(EgressPolicyInvalid):
        _build(docs)


# --- the M2 zones: web and acquire land together, only with the pinned semantics ------------


def _web_or_acquire_zone(url_source: str, /, **overrides: Any) -> dict[str, Any]:
    """A per-plan M2 zone document (robots ruling § 0/§ 1): the only shape the code implements.

    ``url_source`` is positional so an override may replace it (the mutation cases do)."""
    zone: dict[str, Any] = {
        "credentials": "none",
        "hosts": None,
        "url_source": url_source,
        "redirects": "rechecked_per_hop",
        "dns_check": True,
        "blocklist": True,
        "max_response_bytes": 16777216,
        "timeout_seconds": 30,
        "rate_limit_per_host_per_minute": 60,
        "robots": True,
    }
    zone.update(overrides)
    return zone


def _with_m2_zones(docs: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    """``docs`` with one correct ``web`` and one correct ``acquire`` zone, each adjusted."""
    for zone, source in zip(("web", "acquire"), ZONES_URL_SOURCES, strict=False):
        docs["zones"]["zones"][zone] = _web_or_acquire_zone(source, **overrides.get(zone, {}))
    return docs


def test_web_and_acquire_load_together_with_the_pinned_semantics(
    docs: dict[str, Any],
) -> None:
    # The positive closure: both zones, exactly the pinned semantics, load (the package's own
    # zones shape, rebuilt from a copy and from the shipped document straight).
    _build(_with_m2_zones(copy.deepcopy(docs)))
    _build(copy.deepcopy(load_package_documents()))


def test_web_and_acquire_packages_ship_pinned_semantics() -> None:
    # The shipped zones.json itself: all five zones, and the two M2 zones carry the pinned
    # semantics and their own url_source each.
    zones = load_package_documents()["zones"]["zones"]
    assert set(zones) == {"service", "daemon", "internal", "web", "acquire"}
    for document, source in zip((zones["web"], zones["acquire"]), ZONES_URL_SOURCES, strict=False):
        assert document["robots"] is True
        assert document["credentials"] == "none"
        assert document["dns_check"] is True
        assert document["blocklist"] is True
        assert document["redirects"] == "rechecked_per_hop"
        assert document["hosts"] is None
        assert document["url_source"] == source


@pytest.mark.parametrize("zone", ["web", "acquire"])
@pytest.mark.parametrize(
    ("key", "value", "fragment"),
    [
        ("robots", False, "robots"),
        ("credentials", "host_listed", "credentials"),
        ("dns_check", False, "dns_check"),
        ("blocklist", False, "blocklist"),
        ("redirects", "same_host_only", "redirects"),
        ("redirects", "refused", "redirects"),
        ("hosts", {"x": ["example.org"]}, "hosts"),
        ("url_source", "fixed", "url_source"),
        ("url_source", "pinned_daemon", "url_source"),
        ("url_source", "pinned_internal", "url_source"),
    ],
)
def test_an_m2_zone_document_asking_for_anything_else_is_refused(
    docs: dict[str, Any], zone: str, key: str, value: Any, fragment: str
) -> None:
    overrides = {zone: {key: value}}
    with pytest.raises(EgressPolicyInvalid) as caught:
        _build(_with_m2_zones(copy.deepcopy(docs), **overrides))
    assert caught.value.reason_code == f"zone_{zone}_{fragment}_unsupported"


def test_an_m2_zone_document_cannot_borrow_the_other_zone_url_source(
    docs: dict[str, Any],
) -> None:
    # The two url_source values are distinct and pinned per zone: web is only the provider's
    # same-run results, acquire only the resolver's answer for that DOI.
    web_source, acquire_source = ZONES_URL_SOURCES
    with pytest.raises(EgressPolicyInvalid) as caught:
        _build(_with_m2_zones(copy.deepcopy(docs), web={"url_source": acquire_source}))
    assert caught.value.reason_code == "zone_web_url_source_unsupported"
    with pytest.raises(EgressPolicyInvalid) as caught:
        _build(_with_m2_zones(copy.deepcopy(docs), acquire={"url_source": web_source}))
    assert caught.value.reason_code == "zone_acquire_url_source_unsupported"


def test_a_mutation_that_lands_one_m2_zone_without_the_other_is_refused(
    docs: dict[str, Any],
) -> None:
    # The exact-set rule: the zone-name set must equal the file's key set, so the two zones
    # cannot land one at a time (a partial landing is a loader refusal, not a half-honoured
    # policy; the plan's § 4 note).
    only_web = copy.deepcopy(docs)
    only_web["zones"]["zones"].pop("acquire")
    only_web["zones"]["zones"]["web"] = _web_or_acquire_zone(ZONES_URL_SOURCES[0])
    with pytest.raises(EgressPolicyInvalid):
        _build(only_web)
    only_acquire = copy.deepcopy(docs)
    only_acquire["zones"]["zones"].pop("web")
    only_acquire["zones"]["zones"]["acquire"] = _web_or_acquire_zone(ZONES_URL_SOURCES[1])
    with pytest.raises(EgressPolicyInvalid):
        _build(only_acquire)


def test_the_rate_budgets_document_carries_the_arxiv_machine_budget() -> None:
    folder = resources.files("martes.egress").joinpath("policy")
    document = json.loads(folder.joinpath("rate_budgets.json").read_text(encoding="utf-8"))
    assert set(document) == {"schema", "version", "budgets"}
    assert document["schema"] == "martes.egress.rate-budgets/1"
    assert document["version"] == 1
    assert set(document["budgets"]) == {"arxiv"}
    budget = document["budgets"]["arxiv"]
    assert set(budget) == {"hosts", "min_interval_seconds", "max_concurrency", "scope"}
    # The service-keyed group (robots ruling § 3): both hosts draw one budget, so a per-host
    # split reading (two hosts, two allotments) is not representable in this shape.
    assert budget["hosts"] == ["export.arxiv.org", "arxiv.org"]
    assert budget["min_interval_seconds"] == 3.0
    assert budget["max_concurrency"] == 1
    assert budget["scope"] == "machine"


def test_the_user_agent_is_the_package_constant_and_carries_no_contact() -> None:
    # The robots ruling § 1.1 limb: the UA is package-coded, carries no "@", and never the
    # contact address (a credential-canary class in the test infrastructure: F-24 by
    # construction otherwise).
    from martes.egress.useragent import MARTES_USER_AGENT

    assert re.fullmatch(r"martes/[0-9][0-9A-Za-z.+-]* \(research client\)", MARTES_USER_AGENT)
    assert "@" not in MARTES_USER_AGENT
    contact = os.environ.get("MARTES_CONTACT_ADDRESS")
    assert contact is None or contact not in MARTES_USER_AGENT


@pytest.mark.parametrize("name", [*ECHO_HOSTS, "www.httpbin.org", "eu.postman-echo.com"])
def test_a_product_data_entry_for_the_echo_host_is_refused(docs: dict[str, Any], name: str) -> None:
    docs["zones"]["zones"]["service"]["hosts"]["materials-project"].append(name)
    with pytest.raises(EgressPolicyInvalid) as caught:
        _build(docs)
    assert caught.value.reason_code == "zone_service_host_refused"


def test_no_product_file_names_the_echo_host() -> None:
    hits: list[str] = []
    for path in SRC.rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        text = path.read_bytes().decode("utf-8", errors="replace").lower()
        hits.extend(str(path) for host in ECHO_HOSTS if host in text)
    assert hits == []


def test_duplicate_keys_and_non_finite_numbers_fail_closed() -> None:
    from martes.egress.rules import _parse

    with pytest.raises(EgressPolicyInvalid):
        _parse('{"a": 1, "a": 2}')
    with pytest.raises(EgressPolicyInvalid):
        _parse('{"a": NaN}')
    with pytest.raises(EgressPolicyInvalid):
        _parse("{not json")


def test_the_policy_hash_is_stable_and_moves_with_any_value(docs: dict[str, Any]) -> None:
    base = load_package_policy()
    assert base.digest() == _build(copy.deepcopy(docs)).digest()
    docs["zones"]["zones"]["service"]["timeout_seconds"] = 31
    assert _build(docs).digest() != base.digest()
    overlay = dataclasses.replace(
        base,
        service=ServiceZonePolicy(
            services={
                "echo": (
                    HostRule(
                        host="echo.example.net",
                        methods=frozenset({"GET", "POST"}),
                        paths=frozenset({"/anything"}),
                        pinned_address=ipaddress.ip_address("192.0.2.1"),
                    ),
                )
            },
            limits=base.service.limits,
        ),
    )
    assert overlay.digest() != base.digest()


def test_host_rules_refuse_ip_literals_and_unnormalised_names() -> None:
    for bad in (
        "10.0.0.1",
        "::1",
        "example",
        "Example.org",
        "example.org.",
        "a..b",
        "ex ample.org",
    ):
        with pytest.raises(ValueError):
            HostRule(host=bad)
    with pytest.raises(ValueError):
        HostRule(host="example.org", paths=frozenset({"/a?b=1"}))
    with pytest.raises(ValueError):
        HostRule(host="example.org", methods=frozenset({"get"}))

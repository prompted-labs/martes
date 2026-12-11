"""The refused address set: every table range, every embedded form, and the limits of is_global.

The table is the authority (research pack S-01 item 1). Every listed range is checked at its
first address, a middle address and its last address, and must be refused **by the table**
(reason ``address_in_refused_range``), whatever the running interpreter's ``is_global`` says.
"""

from __future__ import annotations

import ipaddress
import json
from importlib import resources
from typing import Any

import pytest

from martes.egress import EgressPolicy, RefusedAddressSet
from martes.egress.addresses import (
    REASON_EMBEDDED,
    REASON_NOT_GLOBAL,
    REASON_TABLE,
    embedded_ipv4,
    parse_address,
)

# The design's minimum table (T-4 "Refused address set").
DESIGN_IPV4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
)  # fmt: skip
DESIGN_IPV6 = (
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "2001:db8::/32",
    "100::/64",
)
DESIGN_FORMS = ("::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")
# The seven rows the 2026-11-27 IANA comparison added (S-01 item 1b, A1 to A7).
IANA_ADDED = (
    "100:0:0:1::/64", "5f00::/16", "3fff::/20", "2001:2::/48", "192.88.99.2/32",
    "192.88.99.0/24", "2001:10::/28",
)  # fmt: skip


def _table() -> dict[str, Any]:
    text = (
        resources.files("martes.egress")
        .joinpath("policy", "refused_addresses.json")
        .read_text(encoding="utf-8")
    )
    parsed: dict[str, Any] = json.loads(text)
    return parsed


def _samples(cidr: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    net = ipaddress.ip_network(cidr)
    first, last = int(net.network_address), int(net.broadcast_address)
    middle = first + (last - first) // 2
    cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
    return [cls(first), cls(middle), cls(last)]


ALL_RANGES = tuple(_table()["ipv4"]) + tuple(_table()["ipv6"])


def test_table_header_carries_the_iana_check_date_and_the_registry_sources() -> None:
    table = _table()
    assert table["iana_checked_on"] == "2026-11-27"
    urls = " ".join(s["url"] for s in table["sources"])
    assert "iana-ipv4-special-registry" in urls
    assert "iana-ipv6-special-registry" in urls
    # The multicast rows cite the multicast registries, not the special-purpose ones.
    assert "multicast-addresses" in urls
    assert "ipv6-multicast-addresses" in urls
    assert all(s["date"] == "2026-11-27" for s in table["sources"])


def test_table_holds_the_design_minimum_and_the_seven_iana_additions() -> None:
    table = _table()
    listed = set(table["ipv4"]) | set(table["ipv6"])
    assert set(DESIGN_IPV4) <= set(table["ipv4"])
    assert set(DESIGN_IPV6) <= set(table["ipv6"])
    assert set(IANA_ADDED) <= listed
    assert tuple(table["embedded_ipv4_forms"]) == DESIGN_FORMS


@pytest.mark.parametrize("cidr", ALL_RANGES)
def test_every_table_range_is_refused_by_the_table(policy: EgressPolicy, cidr: str) -> None:
    for address in _samples(cidr):
        assert policy.refused.refusal_reason(address) == REASON_TABLE, (cidr, str(address))


@pytest.mark.parametrize(
    "text",
    [
        # Reported global by is_global on at least one Python release, and refused by the table.
        "224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1", "100:0:0:1::1", "5f00::1",
        "192.88.99.1", "192.88.99.2", "::8.8.8.8", "fec0::1",
    ],
)  # fmt: skip
def test_is_global_alone_is_not_sufficient(policy: EgressPolicy, text: str) -> None:
    address = parse_address(text)
    assert policy.refused.refusal_reason(address) == REASON_TABLE


@pytest.mark.parametrize("text", ["2001:20::1", "2001:4:112::1", "192.31.196.1"])
def test_registry_globally_reachable_rows_are_left_to_is_global(
    policy: EgressPolicy, text: str
) -> None:
    # S-01 item 1b "D": globally reachable by registry definition, not added to the table.
    address = parse_address(text)
    reason = policy.refused.refusal_reason(address)
    assert reason in (None, REASON_NOT_GLOBAL)
    assert reason != REASON_TABLE


@pytest.mark.parametrize("text", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450::1"])
def test_global_unicast_addresses_are_admitted(policy: EgressPolicy, text: str) -> None:
    assert policy.refused.refusal_reason(parse_address(text)) is None


def test_non_global_outside_the_table_is_refused_by_is_global() -> None:
    narrow = RefusedAddressSet(
        ipv4=(ipaddress.IPv4Network("203.0.113.0/24"),),
        ipv6=(ipaddress.IPv6Network("2001:db8::/32"),),
        embedded_ipv4_forms=(),
    )
    assert narrow.refusal_reason(parse_address("10.1.2.3")) == REASON_NOT_GLOBAL
    assert narrow.refusal_reason(parse_address("fe80::1")) == REASON_NOT_GLOBAL


# Every embedded form, carrying a refused IPv4 address (127.0.0.1, 10.0.0.1, 169.254.169.254).
EMBEDDED_REFUSED = [
    ("::ffff:127.0.0.1", "127.0.0.1"),
    ("::ffff:a9fe:a9fe", "169.254.169.254"),
    ("64:ff9b::7f00:1", "127.0.0.1"),
    ("64:ff9b::a00:1", "10.0.0.1"),
    ("64:ff9b:1:7f00:0:100::", "127.0.0.1"),
    ("64:ff9b:1:a9fe:00a9:fe00::", "169.254.169.254"),
    ("2002:7f00:1::", "127.0.0.1"),
    ("2002:a00:1::1", "10.0.0.1"),
    ("2001:0:7f00:1::1", "127.0.0.1"),  # Teredo server address
    ("2001:0:808:808::80ff:fffe", "127.0.0.1"),  # Teredo client (obfuscated) address
]


@pytest.mark.parametrize(("v6", "v4"), EMBEDDED_REFUSED)
def test_embedded_forms_are_unwrapped(policy: EgressPolicy, v6: str, v4: str) -> None:
    address = ipaddress.IPv6Address(v6)
    assert ipaddress.IPv4Address(v4) in embedded_ipv4(address, policy.refused.embedded_ipv4_forms)
    assert policy.refused.is_refused(address)


def test_the_translation_prefix_relies_on_unwrapping(policy: EgressPolicy) -> None:
    # 64:ff9b::/96 is globally reachable by registry definition (GR True); only unwrapping the
    # embedded address refuses a translated private destination.
    translated = ipaddress.IPv6Address("64:ff9b::a00:1")
    assert policy.refused.refusal_reason(translated) == REASON_EMBEDDED
    assert policy.refused.refusal_reason(ipaddress.IPv6Address("64:ff9b::808:808")) is None


def test_every_embedded_form_is_unwrapped_by_code() -> None:
    for cidr in DESIGN_FORMS:
        net = ipaddress.IPv6Network(cidr)
        # The form's own refused embedding is found for every one of the five forms.
        assert any(ipaddress.IPv6Address(v6) in net for v6, _ in EMBEDDED_REFUSED), cidr


def test_an_unknown_embedded_form_is_refused_at_construction() -> None:
    with pytest.raises(ValueError):
        RefusedAddressSet(
            ipv4=(ipaddress.IPv4Network("10.0.0.0/8"),),
            ipv6=(ipaddress.IPv6Network("fc00::/7"),),
            embedded_ipv4_forms=(ipaddress.IPv6Network("3ffe::/16"),),
        )


def test_one_refused_dns_answer_refuses_the_name(policy: EgressPolicy) -> None:
    answers = [parse_address("8.8.8.8"), parse_address("127.0.0.1")]
    assert policy.refused.first_refusal(answers) == REASON_TABLE
    assert policy.refused.first_refusal([parse_address("8.8.8.8")]) is None


def test_zone_ids_are_refused_as_ip_literals() -> None:
    with pytest.raises(ValueError):
        parse_address("fe80::1%eth0")


def test_scoped_addresses_are_matched_without_their_zone(policy: EgressPolicy) -> None:
    scoped = ipaddress.IPv6Address("fe80::1%eth0")
    assert policy.refused.refusal_reason(scoped) == REASON_TABLE

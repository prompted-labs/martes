"""``extend_policy``: site-added refused ranges, additions only (S-14m item 1)."""

from __future__ import annotations

import ipaddress

import pytest

from martes.egress import EgressPolicy, EgressPolicyInvalid, extend_policy


def test_added_ranges_are_refused_and_package_ranges_stay(policy: EgressPolicy) -> None:
    extended = extend_policy(policy, refused_networks=("203.0.114.0/24", "2001:db9::/32"))
    assert extended.refused.is_refused(ipaddress.ip_address("203.0.114.200"))
    assert extended.refused.is_refused(ipaddress.ip_address("2001:db9::1"))
    assert not policy.refused.is_refused(ipaddress.ip_address("203.0.114.200"))
    assert extended.refused.ipv4[: len(policy.refused.ipv4)] == policy.refused.ipv4
    assert extended.refused.ipv6[: len(policy.refused.ipv6)] == policy.refused.ipv6
    assert extended.service == policy.service and extended.daemon == policy.daemon


def test_no_addition_and_a_repeated_package_range_change_nothing(policy: EgressPolicy) -> None:
    assert extend_policy(policy).digest() == policy.digest()
    again = extend_policy(policy, refused_networks=(str(policy.refused.ipv4[0]),))
    assert again.digest() == policy.digest()


def test_an_extension_changes_the_policy_digest(policy: EgressPolicy) -> None:
    assert extend_policy(policy, refused_networks=("203.0.114.0/24",)).digest() != policy.digest()


@pytest.mark.parametrize("bad", ["203.0.114.1/24", "not-a-range", "", "300.0.0.0/8"])
def test_a_malformed_range_fails_closed(policy: EgressPolicy, bad: str) -> None:
    with pytest.raises(EgressPolicyInvalid) as caught:
        extend_policy(policy, refused_networks=(bad,))
    assert caught.value.reason_code == "site_refused_range_invalid"

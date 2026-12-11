"""The CLI's egress composition: package policy plus validated site additions (S-14m item 1).

Every check here is offline. A transport is built with a test overlay whose one host rule pins a
global address; building it is where C-04 refuses a pinned address in the refused set, so no
request is sent and no name is resolved.
"""

from __future__ import annotations

import dataclasses
import ipaddress
from collections.abc import Iterator
from pathlib import Path

import pytest
from cli_support import config_support

from martes.audit import AuditKey, AuditWriter
from martes.cli.compose import REFUSED_MEMBER, effective_egress_policy, missing_refused_ranges
from martes.config import ConfigLocked, LoadedConfig, load_config
from martes.config.protected import package_policy_root
from martes.egress import (
    EgressPolicy,
    EgressPolicyInvalid,
    EgressTransport,
    HostRule,
    ServiceZone,
    ServiceZonePolicy,
    load_package_policy,
)
from martes.state import Database, prepare_data_directory

SITE_RANGE = "203.0.114.0/24"  # global: the package set does not refuse it
SITE_V6_RANGE = "2001:db9::/32"
INSIDE = "203.0.114.7"


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    config_support.clear_registry()
    yield
    config_support.clear_registry()


@pytest.fixture
def audit(tmp_path: Path) -> Iterator[AuditWriter]:
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        yield AuditWriter(database, AuditKey(config_support.SYNTHETIC_AUDIT_KEY))
    finally:
        database.close()


def _config(tmp: Path, site: str | None = None, scientist: str | None = None) -> LoadedConfig:
    # The shipped package policy, which both C-01 (hash) and C-04 (transports) read.
    root = Path(str(package_policy_root()))
    return load_config(
        config_support.sources(tmp / "cfg", site=site, scientist=scientist, policy_root=root)
    )


def _overlay(policy: EgressPolicy, address: str) -> EgressPolicy:
    rule = HostRule(
        host="probe.example.net",
        methods=frozenset({"GET"}),
        paths=frozenset({"/"}),
        pinned_address=ipaddress.ip_address(address),
    )
    service = ServiceZonePolicy(services={"probe": (rule,)}, limits=policy.service.limits)
    return dataclasses.replace(policy, service=service)


def test_a_site_added_range_is_refused_by_a_transport_built_through_the_composition(
    tmp_path: Path, audit: AuditWriter
) -> None:
    config = _config(tmp_path, site=f'[egress]\nrefused_addresses = ["{SITE_RANGE}"]\n')
    assert config.snapshot.additions(REFUSED_MEMBER) == (SITE_RANGE,)
    policy = effective_egress_policy(config)
    assert policy.refused.is_refused(ipaddress.ip_address(INSIDE))
    with pytest.raises(EgressPolicyInvalid) as caught:
        EgressTransport(policy=_overlay(policy, INSIDE), zone=ServiceZone("probe"), audit=audit)
    assert caught.value.reason_code == "pinned_address_refused"


def test_without_the_site_addition_the_same_transport_is_admitted(
    tmp_path: Path, audit: AuditWriter
) -> None:
    policy = effective_egress_policy(_config(tmp_path))
    assert not policy.refused.is_refused(ipaddress.ip_address(INSIDE))
    EgressTransport(policy=_overlay(policy, INSIDE), zone=ServiceZone("probe"), audit=audit)


def test_the_composition_keeps_every_package_range(tmp_path: Path) -> None:
    package = load_package_policy().refused
    for site in (
        "[egress]\nrefused_addresses = []\n",
        f'[egress]\nrefused_addresses = ["{package.ipv4[0]}", "{SITE_V6_RANGE}"]\n',
    ):
        config = _config(tmp_path / str(len(site)), site=site)
        policy = effective_egress_policy(config)
        assert set(package.ipv4) <= set(policy.refused.ipv4)
        assert set(package.ipv6) <= set(policy.refused.ipv6)
        assert policy.refused.embedded_ipv4_forms == package.embedded_ipv4_forms
        assert missing_refused_ranges(policy, config) == 0


def test_a_scientist_layer_cannot_change_the_refused_set(tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        _config(tmp_path, scientist="[egress]\nrefused_addresses = []\n")
    assert caught.value.key == REFUSED_MEMBER


def test_a_policy_missing_a_site_range_is_detected(tmp_path: Path) -> None:
    config = _config(tmp_path, site=f'[egress]\nrefused_addresses = ["{SITE_RANGE}"]\n')
    assert missing_refused_ranges(load_package_policy(), config) == 1

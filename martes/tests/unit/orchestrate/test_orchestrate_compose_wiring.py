"""The production wiring of a triage run, offline (plan S-47).

Nothing here opens a daemon, a source client or a connection: the daemon client is lazy, the source
clients are opened by the first fetch, and a fetch that cannot start names its error first. What is
real: the data directory, the engine lock, the store and the audit key.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from martes.audit import provision_key
from martes.cli.compose import effective_egress_policy
from martes.cli.doctor import _OPTIMADE_BASES
from martes.config import ConfigInvalid
from martes.egress import DependencyAuthFailed
from martes.orchestrate import open_triage_services
from martes.orchestrate.compose import (
    OPTIMADE_BASES,
    ProductionFetcher,
    optimade_providers,
)
from martes.state import EngineBusy, acquire_engine_lock, prepare_data_directory


def test_the_provider_bases_are_the_ones_doctor_probes() -> None:
    assert dict(OPTIMADE_BASES) == dict(_OPTIMADE_BASES)


def test_every_provider_the_package_policy_lists_has_a_base(world: Any) -> None:
    providers = optimade_providers(effective_egress_policy(world.config))

    assert providers and set(providers) == set(OPTIMADE_BASES)


def fetch(fetcher: ProductionFetcher, world: Any) -> Any:
    return asyncio.run(fetcher.fetch(world.daemon.spec, run_id="orch1", database=world.database))


def test_a_missing_materials_project_key_is_named_before_any_client_exists(world: Any) -> None:
    fetcher = ProductionFetcher(world.config, effective_egress_policy(world.config), world.audit)

    with pytest.raises(DependencyAuthFailed) as caught:
        fetch(fetcher, world)

    assert caught.value.reason_code == "credential_absent"


def test_a_listed_provider_with_no_base_is_a_configuration_error_not_a_skip(world: Any) -> None:
    config = SimpleNamespace(credentials=SimpleNamespace(get=lambda _name: "synthetic-key"))
    policy = SimpleNamespace(
        service=SimpleNamespace(services={"optimade-zzz", "materials_project"})
    )
    fetcher = ProductionFetcher(config, policy, world.audit)  # type: ignore[arg-type]

    with pytest.raises(ConfigInvalid) as caught:
        fetch(fetcher, world)

    assert caught.value.reason_code == "provider_base_unknown"


def test_the_services_hold_the_engine_lock_and_release_it(world: Any, tmp_path: Path) -> None:
    async def use() -> None:
        async with open_triage_services(world.config, queue_wait_seconds=0) as services:
            assert services.database is not world.database
            assert services.key.key_id == world.key.key_id
            assert callable(services.open_daemon)
            with pytest.raises(EngineBusy):
                acquire_engine_lock(prepare_data_directory(tmp_path / "data"), wait_seconds=0)

    asyncio.run(use())

    with acquire_engine_lock(prepare_data_directory(tmp_path / "data"), wait_seconds=0):
        pass


def test_a_busy_engine_is_exit_5_when_the_wait_is_zero(world: Any, tmp_path: Path) -> None:
    async def use() -> None:
        async with open_triage_services(world.config, queue_wait_seconds=0):
            pass

    with acquire_engine_lock(prepare_data_directory(tmp_path / "data"), wait_seconds=0):
        with pytest.raises(EngineBusy):
            asyncio.run(use())


def test_the_audit_key_is_the_configured_key_file_outside_the_data_directory(
    world: Any, tmp_path: Path
) -> None:
    key = provision_key(tmp_path / "keys" / "audit.key", data_dir=world.config.data_dir)

    async def use() -> str | None:
        async with open_triage_services(world.config, queue_wait_seconds=0) as services:
            return services.key.key_id

    assert asyncio.run(use()) == key.key_id

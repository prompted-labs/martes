"""The A9 daemon bind check (plan S-47; DoD 9; MF-11; PT-11).

Bare host: the observed listeners for the configured port are classified with the one rule table
the host-side script uses (``deploy/host/tests/fixtures/address_cases.tsv``); a non-loopback or
absent listener is a configuration error and **no remote-role call is made**, the daemon client is
not even opened. Container profile: the engine cannot observe and records
``not_observed_by_engine``.
No address, port or process name goes on a log line or into the error.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.llm.listen import ListenReport
from martes.obs.counters import m1_counter
from martes.orchestrate import check_daemon_bind, classify_listener
from martes.orchestrate.bind import bind_error, listener_name
from martes.state import RunRow
from martes.state import read_run as _read_run

TABLE = Path(__file__).parents[3] / "deploy" / "host" / "tests" / "fixtures" / "address_cases.tsv"
TABLE_PORT = 11434  # the table's names are lsof names for the default port; used as text only
WILDCARD = "0.0.0.0"  # noqa: S104 - a listener name under test, never bound


def read_run(database: Any, run_id: str) -> RunRow:
    row = _read_run(database, run_id)
    assert row is not None
    return row


def table() -> list[tuple[str, str]]:
    cases = []
    for line in TABLE.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            name, _, kind = line.partition("\t")
            cases.append((name, kind.strip()))
    return cases


def report(port: int, *addresses: str) -> ListenReport:
    return ListenReport(port=port, addresses=addresses, non_loopback=())


@pytest.mark.parametrize(("name", "expected"), table())
def test_every_name_in_the_shared_rule_table_is_classified_as_the_table_says(
    name: str, expected: str
) -> None:
    assert classify_listener(name, TABLE_PORT) == expected


def test_the_shared_table_is_not_empty() -> None:
    assert len(table()) >= 20


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        (WILDCARD, "non_loopback"),
        ("*", "non_loopback"),
        ("::", "non_loopback"),
        ("127.0.0.2", "non_loopback"),
        ("0:0:0:0:0:0:0:1", "non_loopback"),
        ("::ffff:127.0.0.1", "non_loopback"),
        ("192.0.2.10", "non_loopback"),
    ],
)
def test_an_observed_address_is_named_as_the_table_names_it(address: str, expected: str) -> None:
    assert classify_listener(listener_name(address, 4242), 4242) == expected


def check(profile: str, observed: ListenReport | None) -> tuple[str, list[int]]:
    seen: list[int] = []

    async def observe(port: int) -> ListenReport | None:
        seen.append(port)
        return observed

    return asyncio.run(check_daemon_bind(profile, 4242, observe)), seen


def test_loopback_listeners_only_is_loopback_only() -> None:
    assert check("bare_host", report(4242, "127.0.0.1", "::1"))[0] == "loopback_only"


@pytest.mark.parametrize("extra", [WILDCARD, "::", "*", "127.0.0.2", "192.0.2.10"])
def test_any_non_loopback_listener_among_the_observed_ones_refuses(extra: str) -> None:
    result, _ = check("bare_host", report(4242, "127.0.0.1", extra))
    assert result == "non_loopback_refused"


def test_no_listener_and_no_observation_are_both_no_listener() -> None:
    assert check("bare_host", report(4242))[0] == "no_listener"
    assert check("bare_host", None)[0] == "no_listener"


def test_the_observer_is_asked_for_the_configured_port_only() -> None:
    assert check("bare_host", report(4242, "127.0.0.1"))[1] == [4242]


def test_the_container_profile_observes_nothing_and_says_so() -> None:
    result, seen = check("container", None)
    assert result == "not_observed_by_engine"
    assert seen == []
    assert bind_error(result) is None  # type: ignore[arg-type]


def test_a_refusing_result_is_a_configuration_error_with_a_fixed_reason() -> None:
    refused = bind_error("non_loopback_refused")
    absent = bind_error("no_listener")
    assert isinstance(refused, ConfigInvalid) and isinstance(absent, ConfigInvalid)
    assert (refused.reason_code, absent.reason_code) == (
        "daemon_listen_not_loopback",
        "daemon_listen_unverified",
    )
    assert bind_error("loopback_only") is None


@pytest.mark.parametrize(
    ("observed", "reason", "recorded"),
    [
        (
            ListenReport(port=0, addresses=(WILDCARD,), non_loopback=(WILDCARD,)),
            "daemon_listen_not_loopback",
            "non_loopback_refused",
        ),
        (None, "daemon_listen_unverified", "no_listener"),
    ],
)
def test_a_refused_bind_makes_zero_remote_calls_and_never_opens_the_daemon(
    world: Any,
    caplog: pytest.LogCaptureFixture,
    observed: ListenReport | None,
    reason: str,
    recorded: str,
) -> None:
    caplog.set_level(logging.DEBUG, logger="martes")
    world.listeners = observed
    refused = m1_counter("daemon_bind_check_count")
    before = refused.value(profile="bare_host", result=recorded)

    with pytest.raises(ConfigInvalid) as caught:
        world.run()

    assert caught.value.reason_code == reason
    assert world.opened == 0
    assert world.daemon.events == [] and world.mp.calls == 0
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code, row.daemon_bind_check) == ("failed", 6, recorded)
    assert world.profile_listens == [world.config.endpoint.port]
    assert refused.value(profile="bare_host", result=recorded) == before + 1
    # no address, port or process name on any line
    lines = [r for r in caplog.records if r.getMessage() == "daemon_bind_check"]
    assert [dict(getattr(r, "martes_fields", {})) for r in lines] == [
        {"reason_code": "configuration_error", "error_type": "ConfigInvalid"}
    ]
    text = " ".join(f"{r.getMessage()} {getattr(r, 'martes_fields', {})}" for r in caplog.records)
    assert WILDCARD not in text and str(world.config.endpoint.port) not in text


def test_the_container_profile_runs_and_records_not_observed_by_engine(world: Any) -> None:
    world.listeners = None  # an observer that would refuse is never asked
    config = world.configured(profile="container")

    outcome = world.run(config=config)

    assert outcome.exit_code == 0
    assert world.profile_listens == []
    assert read_run(world.database, "orch1").daemon_bind_check == "not_observed_by_engine"


def test_a_loopback_bind_is_recorded_and_the_run_goes_on(world: Any) -> None:
    world.run()

    assert read_run(world.database, "orch1").daemon_bind_check == "loopback_only"
    assert world.opened == 1

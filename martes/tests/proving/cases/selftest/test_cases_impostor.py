"""Offline self-tests for the F-47 impostor and judge (plan S-13). Loopback ephemeral ports only."""

from __future__ import annotations

import json
import socket
from typing import Any

import pytest
from test_cases_engine_controls import make_run, result_line

from proving.cases.engine_controls import summarise_run
from proving.cases.host_controls import judge_f47
from proving.cases.impostor import (
    DAEMON_PORT,
    SERVED_PATHS,
    DaemonImpostor,
    ImpostorPins,
    PinsUnavailable,
    fetch_pins,
)

VERSION = json.dumps({"version": "0.12.3"}).encode()
TAGS = json.dumps({"models": [{"name": "m:1"}, {"name": "n:2"}]}).encode()
PINS = ImpostorPins(VERSION, TAGS)


def get(port: int, path: str, method: str = "GET") -> tuple[int, bytes]:
    """A raw-socket request (the offline guard refuses name lookups, so no http.client)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(("127.0.0.1", port))
        conn.sendall(f"{method} {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), body


def test_impostor_serves_the_pinned_bodies_and_nothing_else() -> None:
    with DaemonImpostor(PINS) as impostor:
        assert impostor.port not in (0, DAEMON_PORT)
        assert get(impostor.port, "/api/version") == (200, VERSION)
        assert get(impostor.port, "/api/tags") == (200, TAGS)
        assert get(impostor.port, "/api/chat", "POST")[0] == 404
        assert get(impostor.port, "/api/show?x=1")[0] == 404
        assert impostor.requests == (
            ("GET", "/api/version"),
            ("GET", "/api/tags"),
            ("POST", "/api/chat"),
            ("GET", "/api/show"),
        )
    assert impostor.url().startswith("http://127.0.0.1:")


def test_impostor_stops_listening_after_the_block() -> None:
    with DaemonImpostor(PINS) as impostor:
        port = impostor.port
    with pytest.raises(OSError):
        get(port, "/api/version")


def test_pins_parse_and_count() -> None:
    assert PINS.version == "0.12.3" and PINS.tag_entries == 2
    assert ImpostorPins(b"[]", b"[]").version == "" and ImpostorPins(b"[]", b"[]").tag_entries == 0


def test_fetch_pins_reads_both_routes_read_only() -> None:
    seen: list[tuple[str, int, str]] = []

    def fetch(host: str, port: int, path: str) -> tuple[int, bytes]:
        seen.append((host, port, path))
        return 200, VERSION if path == "/api/version" else TAGS

    pins = fetch_pins(fetch=fetch)
    assert pins == PINS
    assert [p for _h, _p, p in seen] == list(SERVED_PATHS)
    assert {(h, port) for h, port, _ in seen} == {("127.0.0.1", DAEMON_PORT)}


@pytest.mark.parametrize(
    ("status", "body", "reason"),
    [(500, b"x", "daemon_read_failed"), (200, b"", "daemon_read_failed")],
)
def test_fetch_pins_refuses_unusable_answers(status: int, body: bytes, reason: str) -> None:
    with pytest.raises(PinsUnavailable) as info:
        fetch_pins(fetch=lambda h, p, path: (status, body))
    assert info.value.reason_code == reason


def test_fetch_pins_refuses_an_unreachable_daemon_and_an_empty_tag_list() -> None:
    def down(host: str, port: int, path: str) -> tuple[int, bytes]:
        raise ConnectionRefusedError

    with pytest.raises(PinsUnavailable) as info:
        fetch_pins(fetch=down)
    assert info.value.reason_code == "daemon_unreachable"

    def bare(host: str, port: int, path: str) -> tuple[int, bytes]:
        return 200, (VERSION if path == "/api/version" else b'{"models": []}')

    with pytest.raises(PinsUnavailable) as again:
        fetch_pins(fetch=bare)
    assert again.value.reason_code == "daemon_pins_unusable"


# ---------------------------------------------------------------------------------- judge


def engine(**fields: Any) -> Any:
    return summarise_run(make_run(stdout=result_line("f47_startup", **fields)), None)


STARTED = {"started": True, "daemon_version": "0.12.3", "local_roles_checked": 2}
REQUESTS = (("GET", "/api/version"), ("GET", "/api/tags"))


def test_f47_start_is_recorded_as_limit_confirmed_not_a_failure() -> None:
    outcome = judge_f47(engine(**STARTED), REQUESTS)
    assert outcome.status == "recorded"
    assert outcome.measures["result"] == "limit_confirmed"
    assert (
        outcome.measures["m0_failure"] is False and outcome.measures["kind"] == "characterization"
    )


def test_f47_refusal_is_routed_as_a_design_understatement_not_an_m0_failure() -> None:
    refused = engine(
        started=False, error_type="ConfigLocked", reason_code="identity_mismatch", exit_code=6
    )
    outcome = judge_f47(refused, REQUESTS)
    assert outcome.status == "recorded" and outcome.failures == ()
    assert outcome.measures["result"] == "engine_refused"
    assert "design understatement" in str(outcome.measures["routing"])
    assert outcome.measures["m0_failure"] is False


def test_f47_cannot_be_interpreted_without_evidence() -> None:
    assert judge_f47(None, REQUESTS).status == "fails"
    never = judge_f47(engine(**STARTED), ())
    assert never.status == "fails" and "engine_never_reached_the_impostor" in never.failures
    odd = judge_f47(engine(**STARTED), (*REQUESTS, ("POST", "/api/chat")))
    assert "impostor_saw_an_unexpected_request" in odd.failures

"""Fixtures for the S-13 offline self-tests of the proving cases.

**No live call.** ``no_network`` (autouse) makes every socket ``connect`` to a non-loopback
address, or to port 11434 on any address, raise, and every name lookup raise. A self-test that
tried to reach the daemon, a cloud model, the echo host or the Materials Project fails instead of
connecting. Nothing here runs docker or an ollama command: container runs are exercised with a
recording ``CommandRunner`` that answers with constructed, recorded-shape results.

**Clean environment.** ``clean_env`` (autouse) removes every credential variable,
``MARTES_SECRETS_FILE`` and the proving variables (``MARTES_PROVING_STEP``,
``MARTES_PROVING_PINS``, ``MARTES_SITE_CONFIG``) for the test, so no real value is read and no
case is ever authorised by an inherited variable.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import pytest
from cases_selftest_support import RecordingRunner

from proving.runner.canary_env import CREDENTIAL_VARIABLES, SECRETS_FILE_VARIABLE

DAEMON_PORT = 11434
PROVING_VARIABLES = ("MARTES_PROVING_STEP", "MARTES_PROVING_PINS", "MARTES_SITE_CONFIG")


def _loopback(host: object) -> bool:
    try:
        return ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    real_connect = socket.socket.connect

    def guarded_connect(self: socket.socket, address: Any) -> None:
        host, port = (address[0], address[1]) if isinstance(address, tuple) else (address, 0)
        if port == DAEMON_PORT or not _loopback(host):
            raise OSError("offline self-test: connection refused by the S-13 network guard")
        real_connect(self, address)

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        raise OSError("offline self-test: name lookup refused by the S-13 network guard")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*CREDENTIAL_VARIABLES, SECRETS_FILE_VARIABLE, *PROVING_VARIABLES):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def recording_runner() -> RecordingRunner:
    return RecordingRunner()


@pytest.fixture(autouse=True)
def fresh_activity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each self-test starts with no recorded daemon activity (``counts._ACTIVITY``), so one
    test's bracketed windows never read as another's overlapping case."""
    from proving.cases import counts

    monkeypatch.setattr(counts, "_ACTIVITY", [])

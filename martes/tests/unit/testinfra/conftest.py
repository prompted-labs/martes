"""Fixtures for the S-12b offline tests (runner, overlay, capture, sinks, observer).

**No live call.** ``no_network`` (autouse) makes every socket ``connect`` to a non-loopback
address, or to port 11434 on any address, raise, and every name lookup raise: a test that tried
to reach the echo host, the Materials Project, a cloud model or the user's daemon fails instead
of connecting. Wire hops in these tests are answered in process (``httpx2.MockTransport`` as the
transport's inner wire layer) or by the replay transport.

**Clean environment.** ``clean_env`` (autouse) removes every credential variable and
``MARTES_SECRETS_FILE`` from the process environment for the test, so no real value is ever
read; tests that need canaries set them explicitly.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from testinfra_helpers import REAL_DAEMON_PORT, RUN_ID

from martes.audit import AuditKey, AuditWriter
from martes.obs import run_scope
from martes.state import Database, DataDirectory, prepare_data_directory
from proving.runner.canary_env import (
    CREDENTIAL_VARIABLES,
    SECRETS_FILE_VARIABLE,
    CanaryEnvironment,
)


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
        if port == REAL_DAEMON_PORT or not _loopback(host):
            raise OSError("offline test: connection refused by the S-12b network guard")
        real_connect(self, address)

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        raise OSError("offline test: name lookup refused by the S-12b network guard")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*CREDENTIAL_VARIABLES, SECRETS_FILE_VARIABLE):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def canary() -> CanaryEnvironment:
    return CanaryEnvironment.generate()


@pytest.fixture
def canary_env(monkeypatch: pytest.MonkeyPatch, canary: CanaryEnvironment) -> CanaryEnvironment:
    """The canaries, also set in the process environment (as in the test-runner container)."""
    for name, value in canary.items():
        monkeypatch.setenv(name, value)
    return canary


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(directory: DataDirectory) -> Iterator[Database]:
    db = Database.open(directory)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def audit(database: Database, canary: CanaryEnvironment) -> AuditWriter:
    return AuditWriter(database, canary.audit_key())


@pytest.fixture
def fixed_key() -> AuditKey:
    return AuditKey("CANARY-auditkeyfortestinfra0123456789abcdef")


@pytest.fixture
def run() -> Iterator[str]:
    with run_scope(RUN_ID) as bound:
        yield bound

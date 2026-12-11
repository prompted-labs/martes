"""Fixtures for the S-12a offline tests: a fake daemon, an audit database, a run scope.

Every test here is offline. The daemon is ``admin_fake_daemon.FakeDaemon`` behind an
``httpx2.MockTransport`` (or, in the loopback test, behind a server on an ephemeral
``127.0.0.1`` port). The endpoint string below is never connected to: with a mock inner
transport no socket is opened. The audit key is a fixed test value, not a secret.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from admin_fake_daemon import FAKE_ENDPOINT, REAL_DAEMON_PORT, RUN_A, FakeDaemon

from admin import PROVING_STEP, PROVING_STEP_ENV, AdminClient
from martes.audit import AuditKey
from martes.obs import run_scope
from martes.state import Database, DataDirectory, prepare_data_directory

KEY_TEXT = "audit-key-for-admin-unit-tests-0123456789"

assert not FAKE_ENDPOINT.endswith(f":{REAL_DAEMON_PORT}")


@pytest.fixture
def daemon() -> FakeDaemon:
    return FakeDaemon.with_user_models()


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
def key() -> AuditKey:
    return AuditKey(KEY_TEXT)


@pytest.fixture
def manifest_dir(tmp_path: Path) -> Path:
    return tmp_path / "staging" / "tag-manifests"


@pytest.fixture
def run_a() -> Iterator[str]:
    with run_scope(RUN_A) as run:
        yield run


@pytest.fixture
def mutating_session(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Satisfy the session gate for this test: the marker on its item, the S-18 step env."""
    request.node.add_marker("daemon_mutating")
    monkeypatch.setenv(PROVING_STEP_ENV, PROVING_STEP)


@pytest.fixture
def make_client(
    request: pytest.FixtureRequest,
    daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    manifest_dir: Path,
    mutating_session: None,
) -> Iterator[Callable[..., AdminClient]]:
    """Build an ``AdminClient`` on the fake daemon (inside whatever run scope is active)."""
    made: list[AdminClient] = []

    def build(**overrides: object) -> AdminClient:
        arguments: dict[str, object] = {
            "request": request,
            "endpoint": FAKE_ENDPOINT,
            "database": database,
            "key": key,
            "manifest_dir": manifest_dir,
            "inner": daemon.transport(),
        }
        arguments.update(overrides)
        client = AdminClient(**arguments)  # type: ignore[arg-type]
        made.append(client)
        return client

    yield build
    for client in made:
        client.close()

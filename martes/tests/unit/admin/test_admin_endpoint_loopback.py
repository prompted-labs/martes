"""S28-10: the admin client reaches only the loopback daemon (two independent checks, no flag).

The client (``require_loopback_endpoint``, a ``urllib.parse`` check) and the transport
(``parse_endpoint``, an ``httpx2`` check) each accept only ``127.0.0.1``, ``::1`` and
``localhost``. Each is tested on its own, then the client is shown to refuse at construction
before anything exists: no request, no manifest file.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from pathlib import Path

import pytest
from admin_fake_daemon import FakeDaemon

from admin import AdminClient, AdminRefused, AdminTransport
from admin.client import require_loopback_endpoint
from admin.transport import parse_endpoint
from martes.audit import AuditKey
from martes.state import Database

ACCEPTED = ["http://127.0.0.1:59999", "http://[::1]:59999", "http://localhost:59999"]
REFUSED = [
    "http://10.0.0.5:11434",
    "http://192.168.1.20:11434",
    "http://172.17.0.1:11434",
    "http://host.docker.internal:11434",
    "http://ollama.example.org:11434",
    "http://0.0.0.0:11434",
    "http://127.0.0.2:11434",
    "http://127.1:11434",
    "http://2130706433:11434",
    "http://0x7f.0.0.1:11434",
    "http://localhost.:11434",
    "http://[::ffff:127.0.0.1]:11434",
    "http://[fe80::1]:11434",
    "http://localhost.example.org:11434",
    "http://127.0.0.1.nip.io:11434",
]


@pytest.mark.parametrize("endpoint", ACCEPTED)
def test_both_checks_accept_exactly_the_loopback_names(endpoint: str) -> None:
    assert require_loopback_endpoint(endpoint) == endpoint
    assert parse_endpoint(endpoint).host in {"127.0.0.1", "::1", "localhost"}


@pytest.mark.parametrize("endpoint", REFUSED)
def test_the_clients_own_check_refuses_every_other_host(endpoint: str) -> None:
    with pytest.raises(AdminRefused) as caught:
        require_loopback_endpoint(endpoint)
    assert caught.value.reason_code == "endpoint_not_loopback"


@pytest.mark.parametrize("endpoint", REFUSED)
def test_the_transport_refuses_every_other_host_on_its_own(
    endpoint: str, database: Database, key: AuditKey
) -> None:
    with pytest.raises(AdminRefused) as caught:
        AdminTransport(endpoint=endpoint, run_id="adminruna", database=database, key=key)
    assert caught.value.reason_code == "transport_endpoint_not_loopback"


@pytest.mark.parametrize("endpoint", [None, 5, "", "https://127.0.0.1:1", "http://127.0.0.1"])
def test_the_clients_check_refuses_anything_that_is_not_a_plain_loopback_url(
    endpoint: object,
) -> None:
    with pytest.raises(AdminRefused):
        require_loopback_endpoint(endpoint)


@pytest.mark.parametrize("endpoint", REFUSED)
def test_a_non_loopback_endpoint_is_refused_at_construction(
    make_client: Callable[..., AdminClient],
    daemon: FakeDaemon,
    manifest_dir: Path,
    run_a: str,
    endpoint: str,
) -> None:
    with pytest.raises(AdminRefused) as caught:
        make_client(endpoint=endpoint)
    assert caught.value.reason_code == "endpoint_not_loopback"
    assert daemon.requests == []
    assert not manifest_dir.exists() or not any(manifest_dir.iterdir())


def test_no_parameter_widens_the_loopback_set() -> None:
    for function in (require_loopback_endpoint, parse_endpoint):
        assert list(inspect.signature(function).parameters) == ["endpoint"]
    names = set(inspect.signature(AdminTransport.__init__).parameters)
    # ``key`` is the audit key the chain is read under: it widens no endpoint
    assert names == {"self", "endpoint", "run_id", "database", "key", "inner"}

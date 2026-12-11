"""The admin client over real HTTP to a loopback fake (ephemeral ``127.0.0.1`` port; offline).

The fake daemon is served by an HTTP server inside this test process, on a port the OS picks,
which the fixture refuses to be the real daemon's. The client uses its **default** network
transport (``httpx2.HTTPTransport`` with no environment proxies), so these tests cover the path
S-18 will use, with nothing outside this process contacted.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

import pytest
from admin_fake_daemon import REAL_DAEMON_PORT, FakeDaemon, LoopbackDaemon

from admin import COPY_SOURCE_CLOUD, COPY_SOURCE_EMBEDDING, AdminClient, diff_snapshots


@pytest.fixture
def server(daemon: FakeDaemon) -> Iterator[LoopbackDaemon]:
    with LoopbackDaemon(daemon) as served:
        assert served.port != REAL_DAEMON_PORT
        yield served


def test_copy_and_guarded_cleanup_over_loopback_leave_no_trace(
    make_client: Callable[..., AdminClient], server: LoopbackDaemon, run_a: str
) -> None:
    client = make_client(endpoint=server.endpoint, inner=None)
    before = client.snapshot()
    try:
        client.create_copy(COPY_SOURCE_CLOUD)
        client.create_copy(COPY_SOURCE_EMBEDDING)
        assert client.probe_show_absent() == 404
        refused = client.delete("embeddinggemma-2:270m")
        assert refused.reason_code == "name_not_test_tag"
    finally:
        report = client.cleanup_session()
    assert len(report.deleted) == 2 and not report.refused
    assert diff_snapshots(before, client.snapshot()).empty
    sent = server.daemon.paths()
    assert sent.count(("DELETE", "/api/delete")) == 2
    assert {path for _, path in sent} <= {"/api/tags", "/api/copy", "/api/delete", "/api/show"}
    assert all("authorization" not in headers for headers in server.headers_seen)


def test_a_refused_route_never_reaches_the_loopback_server(
    make_client: Callable[..., AdminClient], server: LoopbackDaemon, run_a: str
) -> None:
    client = make_client(endpoint=server.endpoint, inner=None)
    client.list_tags()
    sent = len(server.daemon.requests)
    assert client.delete("llama-user").reason_code == "name_not_test_tag"
    assert server.daemon.paths()[sent:] == [("GET", "/api/tags")]  # the guard's fresh listing
    assert "llama-user:latest" in server.daemon.models

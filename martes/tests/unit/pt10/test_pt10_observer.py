"""Offline tests: the read-only daemon observer (S-52a).

A loopback listener in the test process answers the four allowed routes. It is never the
daemon's default port: the listener binds an ephemeral port.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from proving.observer import ALLOWED_ROUTES, ReadOnlyObserver
from proving.runner import RunnerRefused

DIGEST = "ab" * 32
LICENCE = "A synthetic licence text that must never be kept."
GIB = 1024**3


class _Handler(BaseHTTPRequestHandler):
    seen: list[tuple[str, str, bytes]] = []
    # Extra top-level keys merged into the /api/show reply; tests overwrite and reset it.
    show_extra: dict[str, Any] = {}

    def _answer(self, document: dict[str, Any]) -> None:
        data = json.dumps(document).encode("utf-8")
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _record(self) -> bytes:
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length) if length else b""
        self.seen.append((self.command, self.path, body))
        return body

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        if self.path == "/api/tags":
            self._answer(
                {
                    "models": [
                        {"name": "synthetic-classifier:4b", "digest": DIGEST, "size": 5 * GIB},
                        {
                            "name": "synthetic-cloud:latest",
                            "digest": DIGEST,
                            "size": 1,
                            "remote_host": "https://elsewhere.invalid",
                            "remote_model": "x",
                        },
                    ]
                }
            )
        elif self.path == "/api/version":
            self._answer({"version": "0.99.0"})
        elif self.path == "/api/ps":
            self._answer(
                {"models": [{"name": "synthetic-classifier:4b", "size": 5 * GIB, "size_vram": 1}]}
            )
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        body = self._record()
        if self.path == "/api/show":
            self._answer(
                {
                    "license": LICENCE,
                    "details": {
                        "family": "synth",
                        "parameter_size": "4B",
                        "quantization_level": "Q4",
                    },
                    "capabilities": ["completion"],
                    "modelfile": "FROM synthetic # not kept",
                    "echo": body.decode("utf-8"),
                    **_Handler.show_extra,
                }
            )
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.fixture
def listener() -> Iterator[str]:
    _Handler.seen = []
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def with_show_extra(listener: str) -> Iterator[Any]:
    """Serve a /api/show reply carrying ``extra`` top-level keys; returns the listener URL."""
    original = _Handler.show_extra

    def _set(extra: dict[str, Any]) -> str:
        _Handler.show_extra = extra
        return listener

    try:
        yield _set
    finally:
        _Handler.show_extra = original


def _observer(url: str) -> ReadOnlyObserver:
    return ReadOnlyObserver(url, show_tags=["synthetic-classifier:4b", "synthetic-embedder:1"])


def test_the_allowlist_is_exactly_four_routes() -> None:
    assert ALLOWED_ROUTES == {
        ("GET", "/api/tags"),
        ("GET", "/api/version"),
        ("GET", "/api/ps"),
        ("POST", "/api/show"),
    }


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        # The shape the daemon actually reports for qwen3:4b: a JSON boolean.
        ([True], ("true",)),
        ([False], ("false",)),
        ([True, False], ("true", "false")),
        # String setting names keep flowing through untouched.
        (["false", "true", "on"], ("false", "true", "on")),
        # Anything that is not a setting name is still dropped.
        ([1, None, {}, 3.5, "on"], ("on",)),
    ],
)
def test_a_thinking_values_boolean_is_normalised_to_a_setting_name(
    with_show_extra: Any, values: list[Any], expected: tuple[str, ...]
) -> None:
    url = with_show_extra({"thinking": {"values": values, "default": True}})
    facts = _observer(url).show("synthetic-classifier:4b")
    assert facts.thinking_values == expected


@pytest.mark.parametrize(
    "values",
    ["false", {"0": False}, None],
)
def test_a_thinking_values_field_that_is_not_a_list_yields_nothing(
    with_show_extra: Any, values: Any
) -> None:
    url = with_show_extra({"thinking": {"values": values}})
    facts = _observer(url).show("synthetic-classifier:4b")
    assert facts.thinking_values == ()


def test_the_four_reads_return_reduced_facts(listener: str) -> None:
    observer = _observer(listener)
    tags = {t.name: t for t in observer.tags()}
    assert tags["synthetic-classifier:4b"].digest == DIGEST
    assert tags["synthetic-classifier:4b"].remote_fields_present == ()
    assert tags["synthetic-cloud:latest"].remote_fields_present == ("remote_host", "remote_model")
    assert observer.version() == "0.99.0"
    (resident,) = observer.ps()
    assert resident.name == "synthetic-classifier:4b" and resident.size == 5 * GIB
    facts = observer.show("synthetic-classifier:4b")
    assert facts.details["parameter_size"] == "4B" and facts.capabilities == ("completion",)
    assert facts.licence_sha256 is not None and LICENCE not in repr(facts)
    assert [(m, p) for m, p, _ in _Handler.seen] == [
        ("GET", "/api/tags"),
        ("GET", "/api/version"),
        ("GET", "/api/ps"),
        ("POST", "/api/show"),
    ]
    assert json.loads(_Handler.seen[-1][2]) == {"model": "synthetic-classifier:4b"}


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/chat"),
        ("POST", "/api/generate"),
        ("POST", "/api/pull"),
        ("POST", "/api/create"),
        ("POST", "/api/copy"),
        ("DELETE", "/api/delete"),
        ("POST", "/api/embed"),
        ("GET", "/api/tags/extra"),
        ("GET", "/api/show"),
        ("POST", "/api/ps"),
    ],
)
def test_a_route_outside_the_allowlist_is_refused_before_connecting(
    listener: str, method: str, path: str
) -> None:
    observer = _observer(listener)
    with pytest.raises(RunnerRefused) as caught:
        observer._request(method, path)
    assert caught.value.reason_code == "observer_route_refused"
    assert _Handler.seen == [] and observer.requests_made == 0


def test_a_refused_route_never_opens_a_connection() -> None:
    # Nothing listens here: if the observer connected, it would say unreachable instead.
    observer = ReadOnlyObserver("http://127.0.0.1:9", show_tags=["synthetic-classifier:4b"])
    with pytest.raises(RunnerRefused) as caught:
        observer._request("POST", "/api/chat", b"{}")
    assert caught.value.reason_code == "observer_route_refused"
    with pytest.raises(RunnerRefused) as unreachable:
        observer.version()
    assert unreachable.value.reason_code == "observer_unreachable"


def test_show_names_only_registered_tags(listener: str) -> None:
    observer = _observer(listener)
    with pytest.raises(RunnerRefused) as caught:
        observer.show("some-other-model:1")
    assert caught.value.reason_code == "observer_show_tag_refused"
    assert _Handler.seen == []


def test_a_show_route_cannot_be_driven_bodyless_through_raw(listener: str) -> None:
    with pytest.raises(RunnerRefused):
        _observer(listener).raw("POST", "/api/show")
    assert _Handler.seen == []


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:1234",
        "http://127.0.0.1",
        "http://127.0.0.1:1234/api",
        "http://user:pw@127.0.0.1:1234",
        "http://127.0.0.1:1234?x=1",
    ],
)
def test_the_endpoint_is_a_bare_http_host_and_port(url: str) -> None:
    with pytest.raises(RunnerRefused) as caught:
        ReadOnlyObserver(url, show_tags=["synthetic-classifier:4b"])
    assert caught.value.reason_code == "observer_endpoint_invalid"

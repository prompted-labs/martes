"""The admin transport, point two (plan S-12a: "the transport refuses every other route, and any
delete body that fails the regex"; SEC-R4-01's four-route allowlist).

These tests drive ``AdminTransport`` with a raw ``httpx2.Client``, **without** the client or
the guard in front of it, so each check is shown to hold on its own. After every refusal the
fake daemon has received nothing.
"""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial

import httpx2
import pytest
from admin_fake_daemon import DIGEST_EMBED, FAKE_ENDPOINT, RUN_A, FakeDaemon, tamper

from admin import AdminRefused, AdminTransport, creation_writer, record_creation
from martes.audit import AuditKey, AuditWriter
from martes.state import Database, DataDirectory

COPY = "martes-test-adminruna-00aa11bb22cc33dd"


@pytest.fixture
def writer(database: Database, key: AuditKey) -> AuditWriter:
    return creation_writer(database, key)


@pytest.fixture
def raw(
    daemon: FakeDaemon, database: Database, key: AuditKey, writer: AuditWriter
) -> Iterator[httpx2.Client]:
    transport = AdminTransport(
        endpoint=FAKE_ENDPOINT, run_id=RUN_A, database=database, key=key, inner=daemon.transport()
    )
    with httpx2.Client(transport=transport, base_url=FAKE_ENDPOINT, trust_env=False) as client:
        yield client


def refused(call: object) -> str:
    assert callable(call)
    with pytest.raises(AdminRefused) as caught:
        call()
    return caught.value.reason_code


def recorded_copy(raw: httpx2.Client, writer: AuditWriter, daemon: FakeDaemon) -> None:
    """A copy made and recorded the way the client does it, for the delete cases."""
    raw.get("/api/tags")
    body = {"source": "embeddinggemma-2:270m", "destination": COPY}
    assert raw.post("/api/copy", json=body).status_code == 200
    record_creation(writer, run_id=RUN_A, tag_name=COPY, digest=DIGEST_EMBED)
    assert daemon.models[COPY + ":latest"]["digest"] == DIGEST_EMBED


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/pull"),
        ("POST", "/api/push"),
        ("POST", "/api/create"),
        ("POST", "/api/generate"),
        ("POST", "/api/chat"),
        ("POST", "/api/embed"),
        ("POST", "/api/embeddings"),
        ("GET", "/api/ps"),
        ("GET", "/api/version"),
        ("POST", "/v1/chat/completions"),
        ("POST", "/api/blobs/sha256:00"),
        ("DELETE", "/api/tags"),
        ("GET", "/api/delete"),
        ("POST", "/api/delete"),
        ("PUT", "/api/copy"),
        ("GET", "/api/tags/"),
        ("GET", "/api/tags?x=1"),
        ("GET", "/API/tags"),
        ("GET", "/api//tags"),
        ("GET", "/api/%74ags"),
        ("GET", "/"),
    ],
)
def test_every_other_route_is_refused_before_the_network(
    raw: httpx2.Client, daemon: FakeDaemon, method: str, path: str
) -> None:
    assert refused(lambda: raw.request(method, path)) == "route_not_allowed"
    assert daemon.requests == []


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:59998/api/tags",
        "http://127.0.0.2:59999/api/tags",
        "https://127.0.0.1:59999/api/tags",
        "http://localhost:59999/api/tags",
        "http://user:pw@127.0.0.1:59999/api/tags",
    ],
)
def test_only_the_pinned_endpoint_is_reachable(
    raw: httpx2.Client, daemon: FakeDaemon, url: str
) -> None:
    assert refused(lambda: raw.get(url)) == "endpoint_not_pinned"
    assert daemon.requests == []


@pytest.mark.parametrize("header", ["Authorization", "Proxy-Authorization", "Cookie"])
def test_credential_headers_are_refused(
    raw: httpx2.Client, daemon: FakeDaemon, header: str
) -> None:
    assert refused(lambda: raw.get("/api/tags", headers={header: "x"})) == "header_not_allowed"
    assert daemon.requests == []


@pytest.mark.parametrize(
    "endpoint",
    ["https://127.0.0.1:1", "http://127.0.0.1", "http://127.0.0.1:1/api", "http://h:1/?q=1", "x"],
)
def test_the_endpoint_must_be_plain_http_host_and_port(
    database: Database, key: AuditKey, endpoint: str
) -> None:
    with pytest.raises(AdminRefused) as caught:
        AdminTransport(endpoint=endpoint, run_id=RUN_A, database=database, key=key)
    assert caught.value.reason_code == "endpoint_invalid"


def test_the_listing_route_takes_no_body(raw: httpx2.Client, daemon: FakeDaemon) -> None:
    assert refused(lambda: raw.request("GET", "/api/tags", content=b"{}")) == "request_body_invalid"
    assert daemon.requests == []


# -- copy -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ({"source": "llama-user", "destination": COPY}, "copy_source_not_allowed"),
        ({"source": "glm-5.3-flash", "destination": COPY}, "copy_source_not_allowed"),
        ({"source": "embeddinggemma-2:270m", "destination": "llama-user"},
         "copy_destination_invalid"),
        ({"source": "embeddinggemma-2:270m", "destination": "embeddinggemma-2:270m"},
         "copy_destination_invalid"),
        ({"source": "embeddinggemma-2:270m", "destination": "martes-test-adminrunb-aa"},
         "copy_destination_invalid"),
        ({"source": "embeddinggemma-2:270m", "destination": COPY + ":latest"},
         "copy_destination_invalid"),
        ({"source": "embeddinggemma-2:270m", "destination": COPY, "insecure": "true"},
         "request_body_invalid"),
        ({"source": "embeddinggemma-2:270m"}, "request_body_invalid"),
    ],
)  # fmt: skip
def test_a_copy_outside_the_rules_is_refused(
    raw: httpx2.Client, daemon: FakeDaemon, body: dict[str, str], reason: str
) -> None:
    raw.get("/api/tags")
    before = dict(daemon.models)
    assert refused(lambda: raw.post("/api/copy", json=body)) == reason
    assert daemon.paths() == [("GET", "/api/tags")]
    assert daemon.models == before


def test_a_copy_needs_a_fresh_listing_and_an_absent_destination(
    raw: httpx2.Client, daemon: FakeDaemon
) -> None:
    body = {"source": "embeddinggemma-2:270m", "destination": COPY}
    assert refused(lambda: raw.post("/api/copy", json=body)) == "listing_not_fresh"
    daemon.add(COPY.upper(), "9" * 64)  # a differently-cased tag would be overwritten
    raw.get("/api/tags")
    assert refused(lambda: raw.post("/api/copy", json=body)) == "tag_list_ambiguous"
    del daemon.models[COPY.upper() + ":latest"]
    daemon.add(COPY, "9" * 64)
    raw.get("/api/tags")
    assert refused(lambda: raw.post("/api/copy", json=body)) == "tag_name_exists"
    assert daemon.models[COPY + ":latest"]["digest"] == "9" * 64  # not overwritten
    assert ("POST", "/api/copy") not in daemon.paths()


def test_a_copy_source_must_be_listed(raw: httpx2.Client, daemon: FakeDaemon) -> None:
    del daemon.models["glm-5.3-flash:cloud"]
    raw.get("/api/tags")
    body = {"source": "glm-5.3-flash:cloud", "destination": COPY}
    assert refused(lambda: raw.post("/api/copy", json=body)) == "copy_source_absent"


def test_duplicate_keys_are_refused(raw: httpx2.Client, daemon: FakeDaemon) -> None:
    raw.get("/api/tags")
    content = (
        b'{"source":"embeddinggemma-2:270m","destination":"' + COPY.encode() + b'",'
        b'"destination":"llama-user"}'
    )
    assert refused(lambda: raw.post("/api/copy", content=content)) == "request_body_invalid"


# -- delete ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b'{"model":"llama-user"}', "delete_name_invalid"),
        (b'{"model":"embeddinggemma-2:270m"}', "delete_name_invalid"),
        (b'{"model":"martes-test-adminruna-00aa11bb22cc33dd:latest"}', "delete_name_invalid"),
        (b'{"model":"martes-test-adminruna-00aa11bb22cc33dd\\n"}', "delete_name_invalid"),
        (b'{"name":"martes-test-adminruna-00aa11bb22cc33dd"}', "request_body_invalid"),
        (b'{"model":"martes-test-adminruna-00aa11bb22cc33dd","name":"llama-user"}',
         "request_body_invalid"),
        (b'{"model":"martes-test-adminruna-00aa11bb22cc33dd","model":"llama-user"}',
         "request_body_invalid"),
        (b'{"model":["llama-user"]}', "request_body_invalid"),
        (b"", "request_body_invalid"),
    ],
)  # fmt: skip
def test_a_delete_body_that_fails_the_regex_or_the_shape_is_refused(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter, content: bytes, reason: str
) -> None:
    recorded_copy(raw, writer, daemon)
    sent = len(daemon.requests)
    raw.get("/api/tags")
    assert refused(lambda: raw.request("DELETE", "/api/delete", content=content)) == reason
    assert len(daemon.requests) == sent + 1  # only the listing reached the daemon
    assert "llama-user:latest" in daemon.models and COPY + ":latest" in daemon.models


def test_a_recorded_unchanged_copy_is_deleted_after_a_fresh_listing(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    recorded_copy(raw, writer, daemon)
    delete = partial(raw.request, "DELETE", "/api/delete", json={"model": COPY})
    assert refused(delete) == "listing_not_fresh"
    raw.get("/api/tags")
    assert delete().status_code == 200
    assert COPY + ":latest" not in daemon.models
    assert {"glm-5.3-flash:cloud", "embeddinggemma-2:270m", "llama-user:latest"} == set(
        daemon.models
    )


def test_the_transport_refuses_a_delete_with_no_chained_row(
    raw: httpx2.Client, daemon: FakeDaemon
) -> None:
    daemon.add(COPY, DIGEST_EMBED)  # present on the daemon, never recorded
    raw.get("/api/tags")
    delete = partial(raw.request, "DELETE", "/api/delete", json={"model": COPY})
    assert refused(delete) == "creation_record_missing"
    assert COPY + ":latest" in daemon.models


def test_the_transport_refuses_a_changed_digest(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    recorded_copy(raw, writer, daemon)
    daemon.models[COPY + ":latest"]["digest"] = "9" * 64  # re-pointed after creation
    raw.get("/api/tags")
    delete = partial(raw.request, "DELETE", "/api/delete", json={"model": COPY})
    assert refused(delete) == "digest_mismatch"
    assert COPY + ":latest" in daemon.models


def test_the_transport_refuses_a_row_from_another_run(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    other = "martes-test-adminrunb-00aa11bb22cc33dd"
    daemon.add(other, DIGEST_EMBED)
    # A forged row: written under run A for a name that carries run B.
    writer.append("test_tag_created", run_id=RUN_A, tag_name=other, digest=DIGEST_EMBED)
    raw.get("/api/tags")
    delete = partial(raw.request, "DELETE", "/api/delete", json={"model": other})
    assert refused(delete) == "run_id_mismatch"
    assert other + ":latest" in daemon.models


def test_the_transport_refuses_when_the_chain_does_not_verify(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter, directory: DataDirectory
) -> None:
    recorded_copy(raw, writer, daemon)
    tamper(directory, "UPDATE audit_chain SET ts = '2000-01-01T00:00:00.000Z' WHERE seq = 1")
    raw.get("/api/tags")
    delete = partial(raw.request, "DELETE", "/api/delete", json={"model": COPY})
    assert refused(delete) == "chain_unverifiable"
    assert COPY + ":latest" in daemon.models


def test_the_transport_refuses_when_the_listing_was_unreadable(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    recorded_copy(raw, writer, daemon)
    daemon.tags_body = b"<html>"
    raw.get("/api/tags")
    delete = partial(raw.request, "DELETE", "/api/delete", json={"model": COPY})
    assert refused(delete) == "listing_not_fresh"
    assert COPY + ":latest" in daemon.models


# -- show -----------------------------------------------------------------------------------


def test_show_is_only_for_an_absent_temporary_name(raw: httpx2.Client, daemon: FakeDaemon) -> None:
    raw.get("/api/tags")
    assert refused(lambda: raw.post("/api/show", json={"model": "llama-user"})) == (
        "show_name_invalid"
    )
    daemon.add(COPY, DIGEST_EMBED)
    raw.get("/api/tags")
    assert refused(lambda: raw.post("/api/show", json={"model": COPY})) == "show_name_listed"
    raw.get("/api/tags")
    absent = "martes-test-adminruna-ffff"
    assert raw.post("/api/show", json={"model": absent}).status_code == 404

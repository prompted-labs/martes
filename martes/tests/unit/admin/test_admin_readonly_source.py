"""fixL8b: the read-only F-34 re-point source (the change record; a recorded decision), offline.

``nomic-embed-text:latest`` may be the **source of** ``AdminClient.repoint`` and nothing else.
It is never a ``create_copy`` source, a delete target or a re-point target, and it is used only
after the pre-use checks: plain name, empty remote fields, and a digest that is neither the
embedding tag's nor the temporary tag's. The client and the transport each enforce all of this.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path

import httpx2
import pytest
from admin_fake_daemon import (
    DIGEST_CLOUD,
    DIGEST_EMBED,
    FAKE_ENDPOINT,
    RUN_A,
    FakeDaemon,
)
from test_admin_client import write_manifest

from admin import (
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    COPY_SOURCES,
    REPOINT_SOURCE_READ_ONLY,
    REPOINT_SOURCES,
    AdminClient,
    AdminRefused,
    AdminTransport,
    creation_writer,
    record_creation,
)
from martes.audit import AuditKey, AuditWriter
from martes.obs import run_scope
from martes.state import Database

MakeClient = Callable[..., AdminClient]
NOMIC = REPOINT_SOURCE_READ_ONLY
DIGEST_NOMIC = "4" * 64
NAME = f"martes-test-{RUN_A}-00aa11bb22cc33dd"


@pytest.fixture
def daemon() -> FakeDaemon:
    d = FakeDaemon.with_user_models()
    d.add(NOMIC, DIGEST_NOMIC)
    return d


def refusal(call: Callable[[], object]) -> str:
    with pytest.raises(AdminRefused) as caught:
        call()
    return caught.value.reason_code


def nomic_requests(daemon: FakeDaemon) -> list[tuple[str, str]]:
    return [(m, p) for m, p, b in daemon.requests if NOMIC.encode() in b]


def test_the_read_only_source_is_a_repoint_source_only() -> None:
    assert NOMIC == "nomic-embed-text:latest"
    assert NOMIC not in COPY_SOURCES and REPOINT_SOURCES == COPY_SOURCES | {NOMIC}


def test_a_repoint_onto_the_read_only_source_leaves_it_untouched(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    before = client.snapshot()
    nomic_before = dict(daemon.models[NOMIC])
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    moved = client.repoint(created.tag_name, NOMIC)
    assert (moved.old_digest, moved.new_digest) == (DIGEST_EMBED, DIGEST_NOMIC)
    assert daemon.models[created.tag_name + ":latest"]["digest"] == DIGEST_NOMIC
    report = client.cleanup_session()
    assert report.deleted == (created.tag_name,)
    assert daemon.models[NOMIC] == nomic_before
    assert nomic_requests(daemon) == [("POST", "/api/copy")]  # the source of one copy, only
    assert client.snapshot() == before


# -- forbidden uses -------------------------------------------------------------------------


def test_it_is_never_a_create_copy_source(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    assert refusal(lambda: client.create_copy(NOMIC)) == "copy_source_not_allowed"
    assert daemon.requests == [] and client.manifest.names == ()


def test_it_is_never_a_delete_target(
    make_client: MakeClient, daemon: FakeDaemon, manifest_dir: Path
) -> None:
    write_manifest(manifest_dir, "adminedited", [NOMIC, "nomic-embed-text"])
    with run_scope(RUN_A):
        client = make_client()
        assert client.delete(NOMIC).reason_code == "name_not_test_tag"
        report = client.cleanup_leftovers()
    assert {d.reason_code for d in report.decisions} == {"name_not_test_tag"}
    assert NOMIC in daemon.models and not any(m == "DELETE" for m, _ in daemon.paths())


def test_it_is_never_a_repoint_target(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    for target in (NOMIC, "nomic-embed-text"):
        call = partial(client.repoint, target, COPY_SOURCE_EMBEDDING)
        assert refusal(call) == "repoint_not_this_run"
    assert daemon.requests == [] and daemon.models[NOMIC]["digest"] == DIGEST_NOMIC


# -- pre-use checks, at the client (before anything is deleted) -----------------------------


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"remote_host": "https://ollama.com"}, "repoint_source_remote_fields"),
        ({"remote_model": "nomic"}, "repoint_source_remote_fields"),
        ({"digest": DIGEST_EMBED}, "repoint_source_digest_is_the_embedding_pin"),
        ({"digest": "sha256:" + DIGEST_NOMIC}, "repoint_source_digest_unverifiable"),
        ({"digest": None}, "repoint_source_digest_unverifiable"),
    ],
)
def test_a_source_failing_a_pre_use_check_is_refused_before_the_delete(
    make_client: MakeClient,
    daemon: FakeDaemon,
    run_a: str,
    change: dict[str, object],
    reason: str,
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    daemon.models[NOMIC].update(change)
    assert refusal(lambda: client.repoint(created.tag_name, NOMIC)) == reason
    assert created.tag_name + ":latest" in daemon.models
    assert not any(m == "DELETE" for m, _ in daemon.paths())


def test_a_source_with_the_temporary_tags_digest_is_refused(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    client.repoint(
        created.tag_name, COPY_SOURCE_CLOUD
    )  # the temporary tag now has the cloud digest
    daemon.models[NOMIC]["digest"] = DIGEST_CLOUD
    call = partial(client.repoint, created.tag_name, NOMIC)
    assert refusal(call) == "repoint_source_digest_is_the_temporary_tags"
    assert daemon.models[created.tag_name + ":latest"]["digest"] == DIGEST_CLOUD


@pytest.mark.parametrize(("absent", "reason"), [
    (NOMIC, "copy_source_absent"),
    (COPY_SOURCE_EMBEDDING, "repoint_source_pin_unverifiable"),
])  # fmt: skip
def test_an_absent_source_or_embedding_tag_refuses(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, absent: str, reason: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    del daemon.models[absent]
    assert refusal(lambda: client.repoint(created.tag_name, NOMIC)) == reason
    assert created.tag_name + ":latest" in daemon.models


@pytest.fixture
def source_turns_remote(daemon: FakeDaemon, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """After the guarded delete, the source gains a remote field (re-checked on the fresh read)."""
    respond = daemon.respond

    def racing(method: str, path: str, body: bytes) -> tuple[int, bytes]:
        result = respond(method, path, body)
        if method == "DELETE" and result[0] == 200:
            daemon.models[NOMIC]["remote_host"] = "https://ollama.com"
        return result

    monkeypatch.setattr(daemon, "respond", racing)
    yield


def test_the_pre_use_checks_run_again_on_the_read_before_the_copy(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, source_turns_remote: None
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    call = partial(client.repoint, created.tag_name, NOMIC)
    assert refusal(call) == "repoint_source_remote_fields"
    assert nomic_requests(daemon) == []  # the copy was never sent


# -- the transport on its own ---------------------------------------------------------------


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
    with httpx2.Client(transport=transport, base_url=FAKE_ENDPOINT) as client:
        yield client


def raw_copy(raw: httpx2.Client, destination: str = NAME) -> httpx2.Response:
    raw.get("/api/tags")
    return raw.post("/api/copy", json={"source": NOMIC, "destination": destination})


def test_the_transport_refuses_the_source_for_a_fresh_name(
    raw: httpx2.Client, daemon: FakeDaemon
) -> None:
    assert refusal(lambda: raw_copy(raw)) == "read_only_source_not_for_create"
    assert nomic_requests(daemon) == []


def test_the_transport_admits_it_only_to_re_create_a_recorded_tag(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    record_creation(writer, run_id=RUN_A, tag_name=NAME, digest=DIGEST_EMBED)
    assert raw_copy(raw).status_code == 200
    assert daemon.models[NAME + ":latest"]["digest"] == DIGEST_NOMIC


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"remote_host": "https://ollama.com"}, "transport_repoint_source_remote_fields"),
        ({"remote_model": "x"}, "transport_repoint_source_remote_fields"),
        ({"digest": DIGEST_EMBED}, "transport_repoint_source_digest_is_the_embedding_pin"),
        ({"digest": "sha256:" + DIGEST_NOMIC}, "transport_repoint_source_digest_unverifiable"),
    ],
)
def test_the_transport_runs_the_pre_use_checks_itself(
    raw: httpx2.Client,
    daemon: FakeDaemon,
    writer: AuditWriter,
    change: dict[str, object],
    reason: str,
) -> None:
    record_creation(writer, run_id=RUN_A, tag_name=NAME, digest=DIGEST_EMBED)
    daemon.models[NOMIC].update(change)
    assert refusal(lambda: raw_copy(raw)) == reason
    assert NAME + ":latest" not in daemon.models


def test_the_transport_refuses_the_temporary_tags_digest_and_a_missing_pin(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    record_creation(writer, run_id=RUN_A, tag_name=NAME, digest=DIGEST_NOMIC)
    assert refusal(lambda: raw_copy(raw)) == "transport_repoint_source_digest_is_the_temporary_tags"
    del daemon.models[COPY_SOURCE_EMBEDDING]
    assert refusal(lambda: raw_copy(raw)) == "transport_repoint_source_pin_unverifiable"
    assert NAME + ":latest" not in daemon.models


def test_the_transport_refuses_a_history_of_another_run(
    raw: httpx2.Client, daemon: FakeDaemon, writer: AuditWriter
) -> None:
    writer.append("test_tag_created", run_id="adminforger", tag_name=NAME, digest=DIGEST_EMBED)
    assert refusal(lambda: raw_copy(raw)) == "run_id_mismatch"

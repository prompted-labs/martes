"""The guarded re-point (S-12a delta for F-34 / A-25), offline on the fake daemon.

``AdminClient.repoint`` is a guarded delete of a tag this run created, an ordinary copy from a
fixed source back to the then-absent name, and a chained ``test_tag_repointed`` row. These tests
show: the tag ends on the source's content under the same name; every other case fails closed
with nothing changed on the daemon; the delete guard and the transport both follow the latest
recorded digest and refuse any history that does not chain; and no path overwrites a tag.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import partial

import httpx2
import pytest
from admin_fake_daemon import (
    DIGEST_CLOUD,
    DIGEST_EMBED,
    FAKE_ENDPOINT,
    RUN_A,
    FakeDaemon,
)

from admin import (
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    TEST_TAG_REPOINTED_KIND,
    AdminClient,
    AdminRefused,
    AdminTransport,
    creation_writer,
    diff_snapshots,
    read_creation_records,
    record_creation,
    record_repoint,
)
from martes.audit import AuditKey, AuditWriter
from martes.obs import run_scope
from martes.state import Database

MakeClient = Callable[..., AdminClient]
USER_TAGS = {"glm-5.3-flash:cloud", "embeddinggemma-2:270m", "llama-user:latest"}
NAME = f"martes-test-{RUN_A}-00aa11bb22cc33dd"
OTHER = "e" * 64


def sent(daemon: FakeDaemon, method: str) -> int:
    return sum(1 for m, _ in daemon.paths() if m == method)


def refusal(call: Callable[[], object]) -> str:
    with pytest.raises(AdminRefused) as caught:
        call()
    return caught.value.reason_code


@pytest.fixture
def writer(database: Database, key: AuditKey) -> AuditWriter:
    return creation_writer(database, key)


# -- the history rows (point one's reader) --------------------------------------------------


def test_a_repoint_row_moves_the_trusted_digest_and_keeps_the_history(
    database: Database, key: AuditKey, writer: AuditWriter
) -> None:
    record_creation(writer, run_id=RUN_A, tag_name=NAME, digest=DIGEST_EMBED)
    record_repoint(writer, run_id=RUN_A, tag_name=NAME, old_digest=DIGEST_EMBED, new_digest=OTHER)
    record_repoint(writer, run_id=RUN_A, tag_name=NAME, old_digest=OTHER, new_digest=DIGEST_CLOUD)
    found = read_creation_records(database, key).lookup(NAME)
    assert (found.digest, found.created_digest, found.repoints) == (DIGEST_CLOUD, DIGEST_EMBED, 2)
    assert found.run_id == RUN_A


@pytest.mark.parametrize(
    ("rows", "reason"),
    [
        ([("repointed", RUN_A, DIGEST_EMBED, OTHER)], "repoint_history_invalid"),
        ([("created", RUN_A, DIGEST_EMBED), ("repointed", RUN_A, OTHER, DIGEST_CLOUD)],
         "repoint_history_invalid"),
        ([("created", RUN_A, DIGEST_EMBED), ("repointed", "adminforger", DIGEST_EMBED, OTHER)],
         "repoint_history_invalid"),
        ([("created", RUN_A, DIGEST_EMBED), ("repointed", RUN_A, DIGEST_EMBED, OTHER),
          ("created", RUN_A, OTHER)], "creation_record_ambiguous"),
    ],
)  # fmt: skip
def test_a_history_that_does_not_chain_is_unusable_at_both_points(
    database: Database,
    key: AuditKey,
    writer: AuditWriter,
    daemon: FakeDaemon,
    rows: list[tuple[str, ...]],
    reason: str,
) -> None:
    for kind, run, *digests in rows:
        if kind == "created":
            writer.append("test_tag_created", run_id=run, tag_name=NAME, digest=digests[0])
        else:
            writer.append(
                TEST_TAG_REPOINTED_KIND,
                run_id=run,
                tag_name=NAME,
                old_digest=digests[0],
                new_digest=digests[1],
            )
    assert refusal(lambda: read_creation_records(database, key).lookup(NAME)) == reason
    # Point two, on its own: the transport refuses the same history, whatever the digest shown.
    for digest in (DIGEST_EMBED, OTHER, DIGEST_CLOUD):
        daemon.models.pop(NAME + ":latest", None)
        daemon.add(NAME, digest)
        transport = AdminTransport(
            endpoint=FAKE_ENDPOINT,
            run_id=RUN_A,
            database=database,
            key=key,
            inner=daemon.transport(),
        )
        with httpx2.Client(transport=transport, base_url=FAKE_ENDPOINT) as raw:
            raw.get("/api/tags")
            delete = partial(raw.request, "DELETE", "/api/delete", json={"model": NAME})
            assert refusal(delete) == reason
    assert sent(daemon, "DELETE") == 0


@pytest.mark.parametrize(
    ("tag_name", "old", "new", "reason"),
    [
        ("martes-test-adminrunb-ff", DIGEST_EMBED, OTHER, "creation_name_invalid"),
        ("llama-user", DIGEST_EMBED, OTHER, "creation_name_invalid"),
        (NAME, "sha256:" + DIGEST_EMBED, OTHER, "digest_unverifiable"),
        (NAME, DIGEST_EMBED, "E" * 64, "digest_unverifiable"),
    ],
)
def test_record_repoint_refuses_another_runs_name_and_bad_digests(
    writer: AuditWriter, tag_name: str, old: str, new: str, reason: str
) -> None:
    call = partial(
        record_repoint, writer, run_id=RUN_A, tag_name=tag_name, old_digest=old, new_digest=new
    )
    assert refusal(call) == reason


def test_the_transport_follows_the_latest_recorded_digest(
    database: Database, key: AuditKey, writer: AuditWriter, daemon: FakeDaemon
) -> None:
    record_creation(writer, run_id=RUN_A, tag_name=NAME, digest=DIGEST_EMBED)
    record_repoint(
        writer, run_id=RUN_A, tag_name=NAME, old_digest=DIGEST_EMBED, new_digest=DIGEST_CLOUD
    )
    transport = AdminTransport(
        endpoint=FAKE_ENDPOINT, run_id=RUN_A, database=database, key=key, inner=daemon.transport()
    )
    with httpx2.Client(transport=transport, base_url=FAKE_ENDPOINT) as raw:
        delete = partial(raw.request, "DELETE", "/api/delete", json={"model": NAME})
        daemon.add(NAME, DIGEST_EMBED)  # still showing the creation digest: not what was recorded
        raw.get("/api/tags")
        assert refusal(delete) == "digest_mismatch"
        daemon.add(NAME, DIGEST_CLOUD)
        raw.get("/api/tags")
        assert delete().status_code == 200
        # A recorded history never opens an overwrite: copy onto the existing name is refused.
        daemon.add(NAME, DIGEST_CLOUD)
        raw.get("/api/tags")
        body = {"source": COPY_SOURCE_EMBEDDING, "destination": NAME}
        assert refusal(lambda: raw.post("/api/copy", json=body)) == "tag_name_exists"
    assert daemon.models[NAME + ":latest"]["digest"] == DIGEST_CLOUD


# -- the client operation -------------------------------------------------------------------


def test_a_repoint_ends_on_the_sources_content_under_the_same_name(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    before = client.snapshot()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    moved = client.repoint(created.tag_name, COPY_SOURCE_CLOUD)
    entry = daemon.models[created.tag_name + ":latest"]
    assert (moved.old_digest, moved.new_digest) == (DIGEST_EMBED, DIGEST_CLOUD)
    assert entry["digest"] == DIGEST_CLOUD and entry["remote_host"]  # A-25 observable
    assert moved.record.repoints == 1 and client.manifest.names == (created.tag_name,)
    back = client.repoint(created.tag_name, COPY_SOURCE_EMBEDDING)
    assert back.record.repoints == 2 and back.new_digest == DIGEST_EMBED
    report = client.cleanup_session()
    assert report.deleted == (created.tag_name,) and not report.refused
    assert diff_snapshots(before, client.snapshot()).empty and set(daemon.models) == USER_TAGS
    assert sent(daemon, "POST") == 3  # three copies, each to an absent name


@pytest.mark.parametrize(
    "name",
    [
        *sorted(USER_TAGS),
        "llama-user",
        NAME + ":latest",
        NAME.upper(),
        "martes-test-adminrunb-00aa11bb22cc33dd",
        NAME + "\n",
    ],
)
def test_only_this_runs_temporary_names_can_be_repointed(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, name: str
) -> None:
    client = make_client()
    assert refusal(lambda: client.repoint(name, COPY_SOURCE_CLOUD)) == "repoint_not_this_run"
    assert daemon.requests == [] and set(daemon.models) == USER_TAGS


def test_a_repoint_from_another_source_or_of_an_unrecorded_name_changes_nothing(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    count = len(daemon.requests)
    for source in ("llama-user", "glm-5.3-flash", created.tag_name):
        call = partial(client.repoint, created.tag_name, source)
        assert refusal(call) == "copy_source_not_allowed"
    daemon.add(NAME, DIGEST_EMBED)  # this run's pattern, on the daemon, never recorded
    assert refusal(lambda: client.repoint(NAME, COPY_SOURCE_CLOUD)) == "creation_record_missing"
    assert len(daemon.requests) == count
    assert daemon.models[created.tag_name + ":latest"]["digest"] == DIGEST_EMBED


def test_a_tag_of_an_earlier_run_is_never_repointed(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    with run_scope("adminearlier"):
        earlier = make_client().create_copy(COPY_SOURCE_EMBEDDING)
    with run_scope("adminlater"):
        client = make_client()
        call = partial(client.repoint, earlier.tag_name, COPY_SOURCE_CLOUD)
        assert refusal(call) == "repoint_not_this_run"
    assert daemon.models[earlier.tag_name + ":latest"]["digest"] == DIGEST_EMBED
    assert sent(daemon, "DELETE") == 0


def test_a_tag_changed_behind_the_clients_back_is_not_repointed(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    daemon.models[created.tag_name + ":latest"]["digest"] = OTHER
    call = partial(client.repoint, created.tag_name, COPY_SOURCE_CLOUD)
    assert refusal(call) == "repoint_delete_refused_digest_mismatch"
    assert daemon.models[created.tag_name + ":latest"]["digest"] == OTHER
    assert sent(daemon, "DELETE") == 0 and sent(daemon, "POST") == 1


def test_an_absent_source_is_found_before_anything_is_deleted(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    del daemon.models[COPY_SOURCE_CLOUD]
    call = partial(client.repoint, created.tag_name, COPY_SOURCE_CLOUD)
    assert refusal(call) == "copy_source_absent"
    assert created.tag_name + ":latest" in daemon.models and sent(daemon, "DELETE") == 0


@pytest.fixture
def squatter(daemon: FakeDaemon, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """After each delete, a differently-cased tag of the same name appears (another program)."""
    squatted: list[str] = []
    respond = daemon.respond

    def racing(method: str, path: str, body: bytes) -> tuple[int, bytes]:
        result = respond(method, path, body)
        if method == "DELETE" and result[0] == 200 and squatted:
            daemon.add(squatted[0].upper(), OTHER)
        return result

    monkeypatch.setattr(daemon, "respond", racing)
    yield squatted


def test_a_name_taken_between_the_delete_and_the_copy_is_never_overwritten(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, squatter: list[str]
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    squatter.append(created.tag_name)
    call = partial(client.repoint, created.tag_name, COPY_SOURCE_CLOUD)
    assert refusal(call) == "tag_name_exists"
    assert daemon.models[created.tag_name.upper() + ":latest"]["digest"] == OTHER
    assert sent(daemon, "POST") == 1  # only the original copy: the re-creation was not sent


def test_a_forged_history_for_this_runs_name_is_not_repointed(
    make_client: MakeClient, daemon: FakeDaemon, database: Database, key: AuditKey
) -> None:
    with run_scope(RUN_A):
        client = make_client()
        daemon.add(NAME, DIGEST_EMBED)
        forger = creation_writer(database, key)
        forger.append("test_tag_created", run_id="adminforger", tag_name=NAME, digest=DIGEST_EMBED)
        call = partial(client.repoint, NAME, COPY_SOURCE_CLOUD)
        assert refusal(call) == "repoint_not_this_run"
    assert daemon.models[NAME + ":latest"]["digest"] == DIGEST_EMBED and daemon.requests == []

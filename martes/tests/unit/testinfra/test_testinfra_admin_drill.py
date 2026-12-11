"""S-52b offline tests: the admin client for the S-70 drill (a recorded decision; the change
record; MF-9).

Every test is offline: the daemon is the in-process ``FakeDaemon`` behind an
``httpx2.MockTransport`` (``tests/unit/admin/admin_fake_daemon.py``, read-only, which models the
daemon's silent overwrite on ``/api/copy``). Nothing connects to the real daemon or its port.

What is shown:

* the drill is two copies and one final guarded delete (no delete in the middle), from exactly
  ``autotrust-jev:35b`` and ``gpt-oss-safeguard:20b``, both listed plain (zero cloud calls);
* a delete after a re-point is accepted on the new digest and refused on the old one (C-1 (c)),
  at the guard and at the transport;
* every refusal case refuses: a non-matching name, another run's name, a real model name, a digest
  mismatch, and every non-allowlisted route;
* guarded deletes are chained ``test_tag_deleted`` rows (FU-M0-51);
* a failure at or after a copy reports the leftover test name;
* the admin test logger is outside the ``martes.`` namespace (FU-M0-64).
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "admin"))
from admin_fake_daemon import FAKE_ENDPOINT, FakeDaemon  # noqa: E402

from admin import (  # noqa: E402
    ADMIN_LOGGER_NAME,
    DRILL_CREATE_SOURCE,
    DRILL_OVERWRITE_SOURCE,
    DRILL_SOURCES,
    PROVING_STEP,
    PROVING_STEP_ENV,
    TEST_TAG_CREATED_KIND,
    TEST_TAG_DELETED_KIND,
    TEST_TAG_REPOINTED_KIND,
    AdminClient,
    AdminRefused,
    AdminTransport,
    admin_log,
    creation_writer,
    diff_snapshots,
    read_creation_records,
    record_creation,
    record_deletion,
)
from martes.audit import AuditKey, read_rows  # noqa: E402
from martes.state import Database  # noqa: E402

QWEN = DRILL_CREATE_SOURCE
GPT = DRILL_OVERWRITE_SOURCE
DIGEST_QWEN = "a1" * 32
DIGEST_GPT = "b2" * 32
ADMIN_DIR = Path(__file__).resolve().parents[2] / "admin"

MakeClient = Callable[..., AdminClient]


def refusal(call: Callable[[], object]) -> AdminRefused:
    with pytest.raises(AdminRefused) as caught:
        call()
    return caught.value


def kinds(database: Database, key: AuditKey) -> list[str]:
    return [row.kind for row in read_rows(database, key)]


@pytest.fixture
def daemon() -> FakeDaemon:
    d = FakeDaemon.with_user_models()
    d.add(QWEN, DIGEST_QWEN)
    d.add(GPT, DIGEST_GPT)
    return d


@pytest.fixture
def manifest_dir(tmp_path: Path) -> Path:
    return tmp_path / "staging" / "tag-manifests"


@pytest.fixture
def make_client(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    daemon: FakeDaemon,
    database: Database,
    fixed_key: AuditKey,
    manifest_dir: Path,
    run: str,
) -> Iterator[MakeClient]:
    request.node.add_marker("daemon_mutating")
    monkeypatch.setenv(PROVING_STEP_ENV, PROVING_STEP)
    made: list[AdminClient] = []

    def build(**overrides: Any) -> AdminClient:
        arguments: dict[str, Any] = {
            "request": request,
            "endpoint": FAKE_ENDPOINT,
            "database": database,
            "key": fixed_key,
            "manifest_dir": manifest_dir,
            "inner": daemon.transport(),
        }
        arguments.update(overrides)
        client = AdminClient(**arguments)
        made.append(client)
        return client

    yield build
    for client in made:
        client.close()


def methods(daemon: FakeDaemon) -> list[tuple[str, str]]:
    return [(m, p) for m, p in daemon.paths() if (m, p) != ("GET", "/api/tags")]


def raw_client(daemon: FakeDaemon, run: str, database: Database, key: AuditKey) -> httpx2.Client:
    transport = AdminTransport(
        endpoint=FAKE_ENDPOINT, run_id=run, database=database, key=key, inner=daemon.transport()
    )
    return httpx2.Client(transport=transport, base_url=FAKE_ENDPOINT, trust_env=False)


def fresh(client: httpx2.Client) -> None:
    assert client.get("/api/tags").status_code == 200


# -- the drill: two copies and one final guarded delete ---------------------------------------


def test_the_drill_is_two_copies_and_one_final_delete(
    make_client: MakeClient, daemon: FakeDaemon, database: Database, fixed_key: AuditKey
) -> None:
    client = make_client()
    before = client.snapshot()
    created = client.create_drill_copy()
    assert created.source == QWEN and created.digest == DIGEST_QWEN
    name = created.tag_name
    moved = client.overwrite_repoint(name)
    assert (moved.source, moved.old_digest, moved.new_digest) == (GPT, DIGEST_QWEN, DIGEST_GPT)
    assert daemon.models[f"{name}:latest"]["digest"] == DIGEST_GPT
    assert [m for m, _ in methods(daemon)] == ["POST", "POST"], "no delete in the middle"
    decision = client.delete(name)
    assert decision.allowed and decision.audit_recorded
    assert [m for m, _ in methods(daemon)] == ["POST", "POST", "DELETE"]
    assert diff_snapshots(before, client.snapshot()).empty, "other models unchanged"
    assert kinds(database, fixed_key) == [
        TEST_TAG_CREATED_KIND,
        TEST_TAG_REPOINTED_KIND,
        TEST_TAG_DELETED_KIND,
    ]
    sources = [
        json.loads(body)["source"]
        for method, path, body in daemon.requests
        if (method, path) == ("POST", "/api/copy")
    ]
    assert sources == [QWEN, GPT]


def test_the_drill_sources_are_exactly_the_two_named_tags() -> None:
    assert DRILL_SOURCES == frozenset({"autotrust-jev:35b", "gpt-oss-safeguard:20b"})


def test_neither_drill_source_is_an_ordinary_copy_or_repoint_source(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    for source in (QWEN, GPT):
        assert refusal(lambda s=source: client.create_copy(s)).reason_code == (  # type: ignore[misc]
            "copy_source_not_allowed"
        )
    created = client.create_drill_copy()
    assert refusal(lambda: client.repoint(created.tag_name, GPT)).reason_code == (
        "copy_source_not_allowed"
    )
    assert [p for _, p in methods(daemon)] == ["/api/copy"]


@pytest.mark.parametrize("name", [QWEN, GPT])
def test_a_remote_drill_source_is_refused_before_any_copy(
    name: str, make_client: MakeClient, daemon: FakeDaemon
) -> None:
    daemon.models[name]["remote_model"] = "qwen3:4b"
    daemon.models[name]["remote_host"] = "https://ollama.com:443"
    client = make_client()
    if name == QWEN:
        assert refusal(client.create_drill_copy).reason_code == "drill_source_remote_fields"
        assert methods(daemon) == []
        return
    created_name = _plant(client, daemon)
    daemon.requests.clear()
    assert refusal(lambda: client.overwrite_repoint(created_name)).reason_code == (
        "drill_source_remote_fields"
    )
    assert methods(daemon) == []


def _plant(client: AdminClient, daemon: FakeDaemon) -> str:
    """A drill tag made while the source was plain, then the source turned remote."""
    saved = dict(daemon.models[QWEN])
    daemon.models[QWEN] = {"digest": DIGEST_QWEN}
    created = client.create_drill_copy()
    daemon.models[QWEN] = saved
    return created.tag_name


def test_an_absent_source_is_refused(make_client: MakeClient, daemon: FakeDaemon) -> None:
    client = make_client()
    name = client.create_drill_copy().tag_name
    del daemon.models[GPT]
    daemon.requests.clear()
    assert refusal(lambda: client.overwrite_repoint(name)).reason_code == "copy_source_absent"
    assert [m for m, _ in methods(daemon)] == []
    del daemon.models[QWEN]
    assert refusal(client.create_drill_copy).reason_code == "copy_source_absent"


# -- C-1 (c): a delete after a re-point is accepted on the new digest, refused on the old -------


def test_a_delete_after_a_repoint_is_accepted_on_the_new_digest(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    name = client.create_drill_copy().tag_name
    client.overwrite_repoint(name)
    assert client.delete(name).allowed
    assert f"{name}:latest" not in daemon.models


def test_a_delete_after_a_repoint_is_refused_on_the_old_digest(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    name = client.create_drill_copy().tag_name
    client.overwrite_repoint(name)
    daemon.models[f"{name}:latest"]["digest"] = DIGEST_QWEN  # the daemon shows the old digest
    daemon.requests.clear()
    decision = client.delete(name)
    assert not decision.allowed and decision.reason_code == "digest_mismatch"
    assert "DELETE" not in {m for m, _ in methods(daemon)}
    assert f"{name}:latest" in daemon.models


def test_the_transport_follows_the_latest_digest_after_a_repoint(
    make_client: MakeClient,
    daemon: FakeDaemon,
    database: Database,
    fixed_key: AuditKey,
    run: str,
) -> None:
    client = make_client()
    name = client.create_drill_copy().tag_name
    client.overwrite_repoint(name)
    http = raw_client(daemon, run, database, fixed_key)
    daemon.models[f"{name}:latest"]["digest"] = DIGEST_QWEN
    fresh(http)
    assert refusal(
        lambda: http.request("DELETE", "/api/delete", json={"model": name})
    ).reason_code == ("digest_mismatch")
    daemon.models[f"{name}:latest"]["digest"] = DIGEST_GPT
    fresh(http)
    assert http.request("DELETE", "/api/delete", json={"model": name}).status_code == 200


# -- the overwrite refuses everything but a tag the guard would let you delete -----------------


def test_overwrite_refuses_a_non_matching_name_another_runs_name_and_a_real_model(
    make_client: MakeClient, daemon: FakeDaemon, run: str
) -> None:
    client = make_client()
    other_run = f"martes-test-{run}x-00aa11bb22cc33dd"
    daemon.add(other_run, "c3" * 32)
    for name, reason in (
        (QWEN, "repoint_not_this_run"),
        ("llama-user", "repoint_not_this_run"),
        (GPT, "repoint_not_this_run"),
        ("martes-test-", "repoint_not_this_run"),
        (f"martes-test-{run}-ZZ", "repoint_not_this_run"),
        (other_run, "repoint_not_this_run"),
    ):
        daemon.requests.clear()
        assert refusal(lambda n=name: client.overwrite_repoint(n)).reason_code == reason  # type: ignore[misc]
        assert methods(daemon) == [], name
    assert daemon.models[f"{other_run}:latest"]["digest"] == "c3" * 32
    assert daemon.models[QWEN]["digest"] == DIGEST_QWEN


def test_overwrite_refuses_a_tag_with_no_history_or_not_in_the_manifest(
    make_client: MakeClient, daemon: FakeDaemon, run: str
) -> None:
    client = make_client()
    stray = f"martes-test-{run}-00aa11bb22cc33dd"
    daemon.add(stray, "d4" * 32)
    client.manifest.add(stray)
    assert refusal(lambda: client.overwrite_repoint(stray)).reason_code == (
        "repoint_overwrite_refused_creation_record_missing"
    )
    name = client.create_drill_copy().tag_name
    client.manifest.discard(name)
    assert refusal(lambda: client.overwrite_repoint(name)).reason_code == (
        "repoint_overwrite_refused_not_in_manifest"
    )
    assert "POST" not in {m for m, _ in methods(daemon)[1:]}, "no overwrite copy was sent"


def test_overwrite_refuses_when_the_digest_no_longer_matches_the_history(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    name = client.create_drill_copy().tag_name
    daemon.models[f"{name}:latest"]["digest"] = "e5" * 32  # changed behind the client's back
    daemon.requests.clear()
    assert refusal(lambda: client.overwrite_repoint(name)).reason_code == (
        "repoint_overwrite_refused_digest_mismatch"
    )
    assert methods(daemon) == []


def test_overwrite_refuses_a_source_that_would_change_nothing(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    name = client.create_drill_copy().tag_name
    daemon.models[GPT]["digest"] = DIGEST_QWEN
    daemon.requests.clear()
    assert refusal(lambda: client.overwrite_repoint(name)).reason_code == (
        "overwrite_source_digest_is_the_temporary_tags"
    )
    assert methods(daemon) == []


# -- the transport's independent checks on a copy onto an existing name -------------------------


@pytest.mark.parametrize(
    ("source", "destination", "reason"),
    [
        (GPT, "llama-user", "copy_destination_invalid"),
        (GPT, QWEN, "copy_destination_invalid"),
        (GPT, "martes-test-otherrun-00aa11bb22cc33dd", "copy_destination_invalid"),
        (QWEN, "llama-user", "copy_destination_invalid"),
        ("llama-user", "martes-test-RUN-00aa11bb22cc33dd", "copy_source_not_allowed"),
        ("glm-5.3-flash:cloud", "martes-test-RUN-00aa11bb22cc33dd", "tag_name_exists"),
    ],
)
def test_the_transport_refuses_an_unsafe_copy(
    source: str,
    destination: str,
    reason: str,
    daemon: FakeDaemon,
    database: Database,
    fixed_key: AuditKey,
    run: str,
) -> None:
    destination = destination.replace("RUN", run)
    daemon.add(f"martes-test-{run}-00aa11bb22cc33dd", "f6" * 32)
    http = raw_client(daemon, run, database, fixed_key)
    fresh(http)
    daemon.requests.clear()
    error = refusal(
        lambda: http.post("/api/copy", json={"source": source, "destination": destination})
    )
    assert error.reason_code == reason
    assert daemon.requests == [], "a refused copy never reaches the daemon"


def test_the_transport_refuses_an_overwrite_with_no_chained_history(
    daemon: FakeDaemon, database: Database, fixed_key: AuditKey, run: str
) -> None:
    name = f"martes-test-{run}-00aa11bb22cc33dd"
    daemon.add(name, "f6" * 32)
    http = raw_client(daemon, run, database, fixed_key)
    fresh(http)
    daemon.requests.clear()
    error = refusal(lambda: http.post("/api/copy", json={"source": GPT, "destination": name}))
    # No audit table yet reads as unreadable; with one, the name has no row. Both refuse.
    assert error.reason_code in {"chain_unreadable", "creation_record_missing"}
    assert daemon.requests == []


def test_the_transport_refuses_an_overwrite_of_a_tag_whose_digest_changed(
    daemon: FakeDaemon, database: Database, fixed_key: AuditKey, run: str
) -> None:
    name = f"martes-test-{run}-00aa11bb22cc33dd"
    daemon.add(name, DIGEST_QWEN)
    record_creation(
        creation_writer(database, fixed_key), run_id=run, tag_name=name, digest=DIGEST_QWEN
    )
    http = raw_client(daemon, run, database, fixed_key)
    fresh(http)
    assert http.post("/api/copy", json={"source": GPT, "destination": name}).status_code == 200
    fresh(http)  # now the daemon shows the gpt digest while the chain still says qwen
    daemon.requests.clear()
    error = refusal(lambda: http.post("/api/copy", json={"source": GPT, "destination": name}))
    assert error.reason_code == "digest_mismatch" and daemon.requests == []


def test_the_transport_refuses_an_overwrite_whose_source_is_remote_or_has_no_digest(
    daemon: FakeDaemon, database: Database, fixed_key: AuditKey, run: str
) -> None:
    name = f"martes-test-{run}-00aa11bb22cc33dd"
    daemon.add(name, DIGEST_QWEN)
    record_creation(
        creation_writer(database, fixed_key), run_id=run, tag_name=name, digest=DIGEST_QWEN
    )
    http = raw_client(daemon, run, database, fixed_key)
    daemon.models[GPT]["remote_host"] = "https://ollama.com:443"
    fresh(http)
    assert (
        refusal(
            lambda: http.post("/api/copy", json={"source": GPT, "destination": name})
        ).reason_code
        == "transport_drill_source_remote_fields"
    )
    del daemon.models[GPT]["remote_host"]
    daemon.models[GPT]["digest"] = "short"
    fresh(http)
    assert (
        refusal(
            lambda: http.post("/api/copy", json={"source": GPT, "destination": name})
        ).reason_code
        == "transport_drill_source_digest_unverifiable"
    )
    daemon.models[GPT]["digest"] = DIGEST_QWEN
    fresh(http)
    assert (
        refusal(
            lambda: http.post("/api/copy", json={"source": GPT, "destination": name})
        ).reason_code
        == "transport_overwrite_source_digest_is_the_temporary_tags"
    )


def test_the_creation_source_is_never_copied_onto_an_existing_name(
    daemon: FakeDaemon, database: Database, fixed_key: AuditKey, run: str
) -> None:
    name = f"martes-test-{run}-00aa11bb22cc33dd"
    daemon.add(name, DIGEST_GPT)
    record_creation(
        creation_writer(database, fixed_key), run_id=run, tag_name=name, digest=DIGEST_GPT
    )
    http = raw_client(daemon, run, database, fixed_key)
    fresh(http)
    error = refusal(lambda: http.post("/api/copy", json={"source": QWEN, "destination": name}))
    assert error.reason_code == "tag_name_exists"


# -- every non-allowlisted route refuses --------------------------------------------------------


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
        ("POST", "/api/stop"),
        ("POST", "/api/ps"),
        ("GET", "/api/ps"),
        ("GET", "/api/version"),
        ("DELETE", "/api/copy"),
        ("GET", "/api/delete"),
        ("PUT", "/api/copy"),
        ("POST", "/api/tags"),
        ("GET", "/api/tags/"),
        ("POST", "/API/copy"),
        ("POST", "/api/copy/"),
        ("POST", "/v1/chat/completions"),
        ("DELETE", "/api/delete/"),
        ("POST", "/api/copy%2f"),
    ],
)
def test_every_non_allowlisted_route_refuses_and_never_reaches_the_daemon(
    method: str, path: str, daemon: FakeDaemon, database: Database, fixed_key: AuditKey, run: str
) -> None:
    http = raw_client(daemon, run, database, fixed_key)
    fresh(http)
    daemon.requests.clear()
    request = http.build_request(method, httpx2.URL(FAKE_ENDPOINT + path), json={"model": "x"})
    error = refusal(lambda: http.send(request))
    assert error.reason_code == "route_not_allowed"
    assert daemon.requests == []


# -- the delete guard still refuses what it must (every named case) ----------------------------


def test_a_delete_refuses_non_matching_other_run_real_model_and_digest_mismatch(
    make_client: MakeClient, daemon: FakeDaemon, run: str
) -> None:
    client = make_client()
    created = client.create_drill_copy()
    other = f"martes-test-{run}x-00aa11bb22cc33dd"
    daemon.add(other, "c3" * 32)
    client.manifest.add(other)
    daemon.requests.clear()
    expected = {
        "llama-user": "name_not_test_tag",
        QWEN: "name_not_test_tag",
        "glm-5.3-flash:cloud": "name_not_test_tag",
        "martes-test-": "name_not_test_tag",
        f"martes-test-{run}-NOTHEX": "name_not_test_tag",
        other: "creation_record_missing",
    }
    for name, reason in expected.items():
        decision = client.delete(name)
        assert (decision.allowed, decision.reason_code) == (False, reason), name
    daemon.models[f"{created.tag_name}:latest"]["digest"] = "9" * 64
    decision = client.delete(created.tag_name)
    assert (decision.allowed, decision.reason_code) == (False, "digest_mismatch")
    assert "DELETE" not in {m for m, _ in methods(daemon)}
    assert set(daemon.models) >= {QWEN, GPT, "llama-user:latest", f"{other}:latest"}


# -- FU-M0-51: guarded deletes are chained rows ------------------------------------------------


def test_a_guarded_delete_is_a_chained_row_and_the_history_stays_accepted(
    make_client: MakeClient, database: Database, fixed_key: AuditKey
) -> None:
    client = make_client()
    created = client.create_copy("embeddinggemma-2:270m")
    assert client.delete(created.tag_name).allowed
    rows = [r for r in read_rows(database, fixed_key) if r.kind == TEST_TAG_DELETED_KIND]
    (row,) = rows
    assert row.fields == {"tag_name": created.tag_name, "digest": created.digest}
    assert row.run_id == client.run_id
    stored = read_creation_records(database, fixed_key).lookup(created.tag_name)
    assert stored.deletions == 1 and stored.digest == created.digest


def test_a_refused_delete_writes_no_row(
    make_client: MakeClient, daemon: FakeDaemon, database: Database, fixed_key: AuditKey
) -> None:
    client = make_client()
    assert not client.delete("llama-user").allowed
    assert TEST_TAG_DELETED_KIND not in kinds(database, fixed_key)


def test_a_delete_whose_row_cannot_be_written_is_reported_not_hidden(
    make_client: MakeClient, monkeypatch: pytest.MonkeyPatch, daemon: FakeDaemon
) -> None:
    client = make_client()
    created = client.create_drill_copy()

    def broken(*_a: object, **_k: object) -> None:
        raise AdminRefused("deletion_record_refused")

    monkeypatch.setattr("admin.client.record_deletion", broken)
    decision = client.delete(created.tag_name)
    assert decision.allowed and not decision.audit_recorded
    assert f"{created.tag_name}:latest" not in daemon.models
    report = client.cleanup_session()
    assert report.unrecorded == ()  # the name is already gone from the manifest


def test_the_deletion_row_must_continue_the_history(
    database: Database, fixed_key: AuditKey, run: str
) -> None:
    writer = creation_writer(database, fixed_key)
    name = f"martes-test-{run}-00aa11bb22cc33dd"
    record_creation(writer, run_id=run, tag_name=name, digest=DIGEST_QWEN)
    record_deletion(writer, run_id=run, tag_name=name, digest=DIGEST_GPT)  # not the current digest
    assert refusal(lambda: read_creation_records(database, fixed_key).lookup(name)).reason_code == (
        "repoint_history_invalid"
    )


# -- a failure at or after a copy reports the leftover test name ---------------------------------


def test_a_refused_copy_reports_the_leftover_name(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    daemon.copy_failure = (500, b'{"error":"boom"}')
    error = refusal(client.create_drill_copy)
    assert error.reason_code == "copy_failed" and error.http_status == 500
    assert error.leftover_tag is not None and error.leftover_tag in client.manifest.names
    assert error.leftover_tag not in str(error)


def test_a_copy_that_is_not_listed_afterwards_reports_the_leftover_name(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    def swallow(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/copy":
            return httpx2.Response(200, content=b'{"status":"success"}')
        return daemon.handle(request)

    client = make_client(inner=httpx2.MockTransport(swallow))
    error = refusal(client.create_drill_copy)
    assert error.reason_code == "copy_not_listed" and error.leftover_tag is not None


def test_an_overwrite_the_daemon_did_not_apply_is_refused_with_the_leftover_name(
    make_client: MakeClient, daemon: FakeDaemon, database: Database, fixed_key: AuditKey
) -> None:
    def ignore_overwrite(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/copy" and b"gpt-oss" in request.read():
            return httpx2.Response(200, content=b'{"status":"success"}')
        return daemon.handle(request)

    client = make_client(inner=httpx2.MockTransport(ignore_overwrite))
    name = client.create_drill_copy().tag_name
    error = refusal(lambda: client.overwrite_repoint(name))
    assert error.reason_code == "overwrite_not_applied" and error.leftover_tag == name
    assert TEST_TAG_REPOINTED_KIND not in kinds(database, fixed_key)
    assert client.delete(name).allowed, "the unchanged tag is still cleaned up by the guard"


def test_a_failure_before_any_copy_carries_no_leftover(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    client = make_client()
    del daemon.models[QWEN]
    assert refusal(client.create_drill_copy).leftover_tag is None


# -- FU-M0-64: the admin test logger is outside the martes. namespace ---------------------------


def test_the_admin_logger_is_not_a_martes_logger(caplog: pytest.LogCaptureFixture) -> None:
    log = admin_log()
    assert log.component == ADMIN_LOGGER_NAME == "testinfra.admin"
    assert not log.component.startswith("martes")
    with caplog.at_level(logging.WARNING):
        log.warning("admin_probe_event", reason_code="x")
    (record,) = [r for r in caplog.records if r.getMessage() == "admin_probe_event"]
    assert record.name == "testinfra.admin"


def test_a_refused_delete_logs_outside_the_martes_namespace(
    make_client: MakeClient, caplog: pytest.LogCaptureFixture
) -> None:
    client = make_client()
    with caplog.at_level(logging.WARNING):
        assert not client.delete("llama-user").allowed
    names = {r.name for r in caplog.records if r.getMessage() == "admin_delete_refused"}
    assert names == {"testinfra.admin"}
    assert not [r for r in caplog.records if r.name.startswith("martes.test")]


def test_no_admin_module_takes_a_logger_under_the_martes_namespace() -> None:
    for path in sorted(ADMIN_DIR.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "martes.test_admin" not in text, path.name
        assert "get_logger(" not in text.replace("``get_logger``", ""), path.name

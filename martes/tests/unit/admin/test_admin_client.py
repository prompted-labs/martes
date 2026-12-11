"""The admin client end to end on the fake daemon (design T-4 steps 1 to 7; A13; F-45 offline).

Every case runs on ``FakeDaemon`` through an ``httpx2.MockTransport``: nothing here reaches the
real daemon. The fake copies silently over an existing name, as the real daemon does, so the
tests show the client is what keeps existing tags intact.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from admin_fake_daemon import (
    DIGEST_EMBED,
    DIGEST_USER,
    FAKE_ENDPOINT,
    RUN_B,
    FakeDaemon,
    tamper,
)

from admin import (
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    PROVING_STEP_ENV,
    AdminClient,
    AdminRefused,
    GuardDecision,
    diff_snapshots,
)
from admin.manifest import MANIFEST_FORMAT
from martes.audit import AuditKey
from martes.obs import run_scope
from martes.state import Database, DataDirectory

MakeClient = Callable[..., AdminClient]
USER_TAGS = {"glm-5.3-flash:cloud", "embeddinggemma-2:270m", "llama-user:latest"}


def deletes(daemon: FakeDaemon) -> list[tuple[str, str]]:
    return [p for p in daemon.paths() if p[0] == "DELETE"]


def write_manifest(directory: Path, run_id: str, names: list[str]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    payload = {"format": MANIFEST_FORMAT, "run_id": run_id, "names": names}
    (directory / f"{run_id}.json").write_text(json.dumps(payload))


# -- the session gate ---------------------------------------------------------------------


@pytest.fixture
def gate_args(database: Database, key: AuditKey, manifest_dir: Path) -> dict[str, object]:
    return {
        "endpoint": FAKE_ENDPOINT,
        "database": database,
        "key": key,
        "manifest_dir": manifest_dir,
        "inner": FakeDaemon().transport(),
    }


def test_the_client_refuses_outside_a_daemon_mutating_case(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    gate_args: dict[str, object],
    run_a: str,
) -> None:
    monkeypatch.setenv(PROVING_STEP_ENV, "S-18")
    with pytest.raises(AdminRefused) as caught:
        AdminClient(request=request, **gate_args)  # type: ignore[arg-type]
    assert caught.value.reason_code == "session_not_daemon_mutating"


@pytest.mark.parametrize("step", [None, "S-17", "s-18", "S-18 ", "S-180", "S-70 ", "s-70"])
def test_the_client_refuses_outside_the_s18_session(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    gate_args: dict[str, object],
    run_a: str,
    step: str | None,
) -> None:
    request.node.add_marker("daemon_mutating")
    if step is None:
        monkeypatch.delenv(PROVING_STEP_ENV, raising=False)
    else:
        monkeypatch.setenv(PROVING_STEP_ENV, step)
    with pytest.raises(AdminRefused) as caught:
        AdminClient(request=request, **gate_args)  # type: ignore[arg-type]
    assert caught.value.reason_code == "session_not_own_step"  # exact-case S-18 or S-70 only


def test_the_client_admits_the_drill_own_s70_session(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    gate_args: dict[str, object],
    run_a: str,
) -> None:
    """A recorded decision: ``S-70`` — exact case — is the other session the client may run in."""
    request.node.add_marker("daemon_mutating")
    monkeypatch.setenv(PROVING_STEP_ENV, "S-70")
    AdminClient(request=request, **gate_args)  # the gate passes; construction stays guarded


def test_the_client_needs_a_real_pytest_request_and_a_run_scope(
    request: pytest.FixtureRequest, mutating_session: None, gate_args: dict[str, object]
) -> None:
    with pytest.raises(AdminRefused) as caught:
        AdminClient(request=object(), **gate_args)  # type: ignore[arg-type]
    assert caught.value.reason_code == "session_not_pytest"
    with pytest.raises(AdminRefused) as caught:
        AdminClient(request=request, **gate_args)  # type: ignore[arg-type]
    assert caught.value.reason_code == "run_scope_missing"


def test_the_client_exposes_no_other_daemon_operation() -> None:
    public = {n for n in dir(AdminClient) if not n.startswith("_")}
    assert public == {
        "cleanup_leftovers",
        "cleanup_session",
        "close",
        "create_copy",
        "create_drill_copy",
        "delete",
        "list_tags",
        "manifest",
        "overwrite_repoint",
        "probe_show_absent",
        "repoint",
        "run_id",
        "snapshot",
    }
    forbidden = ("pull", "push", "run_model", "generate", "chat", "embed", "stop", "create_model")
    assert not any(word in name for name in public for word in forbidden)


# -- copy -----------------------------------------------------------------------------------


@pytest.mark.parametrize("source", [COPY_SOURCE_CLOUD, COPY_SOURCE_EMBEDDING])
def test_a_copy_is_named_listed_recorded_and_leaves_the_source_alone(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, source: str
) -> None:
    client = make_client()
    before = dict(daemon.models)
    created = client.create_copy(source)
    assert created.tag_name.startswith(f"martes-test-{run_a}-")
    assert client.manifest.names == (created.tag_name,)
    assert created.record.run_id == run_a and created.record.digest == created.digest
    assert daemon.models[created.tag_name + ":latest"]["digest"] == before[source]["digest"]
    assert {k: v for k, v in daemon.models.items() if k in before} == before
    copies = [json.loads(b) for m, p, b in daemon.requests if p == "/api/copy"]
    assert copies == [{"source": source, "destination": created.tag_name}]


@pytest.mark.parametrize("source", ["llama-user", "llama-user:latest", "glm-5.3-flash", ""])
def test_a_copy_from_any_other_source_is_refused_before_anything_is_sent(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, source: str
) -> None:
    client = make_client()
    with pytest.raises(AdminRefused) as caught:
        client.create_copy(source)
    assert caught.value.reason_code == "copy_source_not_allowed"
    assert daemon.requests == [] and client.manifest.names == ()


@pytest.mark.parametrize("case", ["exact", "case_folded"])
def test_a_name_that_already_exists_is_never_overwritten(
    make_client: MakeClient,
    daemon: FakeDaemon,
    run_a: str,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    taken = f"martes-test-{run_a}-00aa11bb22cc33dd"
    daemon.add(taken if case == "exact" else taken.upper(), DIGEST_USER)
    monkeypatch.setattr("admin.client.new_tag_name", lambda run: taken)
    client = make_client()
    with pytest.raises(AdminRefused) as caught:
        client.create_copy(COPY_SOURCE_EMBEDDING)
    assert caught.value.reason_code == "tag_name_exists"
    assert ("POST", "/api/copy") not in daemon.paths()
    kept = [m["digest"] for k, m in daemon.models.items() if "martes" in k.lower()]
    assert kept == [DIGEST_USER]


def test_a_copy_whose_digest_cannot_be_read_is_left_unrecorded_and_undeletable(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    daemon.models[COPY_SOURCE_EMBEDDING]["digest"] = "sha256:" + DIGEST_EMBED
    client = make_client()
    with pytest.raises(AdminRefused) as caught:
        client.create_copy(COPY_SOURCE_EMBEDDING)
    assert caught.value.reason_code == "digest_unverifiable"
    (name,) = client.manifest.names
    report = client.cleanup_session()
    assert [d.reason_code for d in report.decisions] == ["creation_record_missing"]
    assert name + ":latest" in daemon.models and deletes(daemon) == []


# -- guarded delete -------------------------------------------------------------------------


def test_the_session_cleans_up_through_the_guard_and_the_diff_is_empty(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    before = client.snapshot()
    try:
        first = client.create_copy(COPY_SOURCE_CLOUD)
        second = client.create_copy(COPY_SOURCE_EMBEDDING)
    finally:
        report = client.cleanup_session()
    assert set(report.deleted) == {first.tag_name, second.tag_name} and not report.refused
    assert client.manifest.names == ()
    assert diff_snapshots(before, client.snapshot()).empty
    assert set(daemon.models) == USER_TAGS


@pytest.mark.parametrize("name", sorted(USER_TAGS) + ["llama-user", "glm-5.3-flash"])
def test_a_user_tag_is_never_deleted_even_when_named_directly(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, name: str
) -> None:
    client = make_client()
    decision = client.delete(name)
    assert decision == GuardDecision(name, False, "name_not_test_tag")
    assert deletes(daemon) == [] and set(daemon.models) == USER_TAGS


def test_a_changed_digest_is_reported_and_kept(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    daemon.models[created.tag_name + ":latest"]["digest"] = "9" * 64
    assert client.delete(created.tag_name).reason_code == "digest_mismatch"
    assert created.tag_name + ":latest" in daemon.models and deletes(daemon) == []
    assert client.manifest.names == (created.tag_name,)  # still reported next time


def test_a_name_absent_from_every_manifest_is_refused(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    client.manifest.discard(created.tag_name)
    assert client.delete(created.tag_name).reason_code == "not_in_manifest"
    assert deletes(daemon) == []


def test_an_unreadable_model_list_refuses_the_delete(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    for status, body in ((500, None), (200, b"not json"), (200, b'{"models":[{"name":1}]}')):
        daemon.tags_status, daemon.tags_body = status, body
        if body is None:
            daemon.tags_body = b"{}"
        assert client.delete(created.tag_name).reason_code == "tag_list_unreadable"
    assert deletes(daemon) == []


def test_an_unverifiable_chain_refuses_the_delete(
    make_client: MakeClient, daemon: FakeDaemon, directory: DataDirectory, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    tamper(directory, "UPDATE audit_chain SET run_id = 'forged' WHERE seq = 1")
    assert client.delete(created.tag_name).reason_code == "chain_unverifiable"
    assert deletes(daemon) == []


def test_the_transport_still_refuses_if_the_guard_were_wrong(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two independent points: with point one forced open, point two still holds."""
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    daemon.models[created.tag_name + ":latest"]["digest"] = "9" * 64
    monkeypatch.setattr(
        "admin.client.check_delete",
        lambda tag_name, **_: GuardDecision(tag_name, True, "guard_passed"),
    )
    assert client.delete("llama-user").reason_code == "delete_name_invalid"
    assert client.delete(created.tag_name).reason_code == "digest_mismatch"
    assert deletes(daemon) == [] and "llama-user:latest" in daemon.models


def test_show_probes_only_an_absent_temporary_name(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    assert client.probe_show_absent() == 404
    (shown,) = [json.loads(b)["model"] for m, p, b in daemon.requests if p == "/api/show"]
    assert shown.startswith(f"martes-test-{run_a}-") and shown + ":latest" not in daemon.models


# -- leftovers across sessions (F-45, offline) ----------------------------------------------


def test_a_killed_session_is_cleaned_up_by_the_next_one(
    make_client: MakeClient, daemon: FakeDaemon
) -> None:
    before = set(daemon.models)
    with run_scope("adminkilled"):
        killed = make_client()
        left = killed.create_copy(COPY_SOURCE_CLOUD).tag_name
        killed.close()  # killed mid-test: no cleanup ran
    assert left + ":latest" in daemon.models
    with run_scope(RUN_B):
        report = make_client().cleanup_leftovers()
    assert report.deleted == (left,) and not report.refused
    assert set(daemon.models) == before


def test_an_edited_manifest_never_deletes_a_user_tag(
    make_client: MakeClient, daemon: FakeDaemon, manifest_dir: Path
) -> None:
    write_manifest(
        manifest_dir,
        "adminedited",
        ["embeddinggemma-2:270m", "llama-user", "glm-5.3-flash:cloud", "../escape"],
    )
    with run_scope(RUN_B):
        report = make_client().cleanup_leftovers()
    assert {d.reason_code for d in report.decisions} == {"name_not_test_tag"}
    assert len(report.decisions) == 4 and report.deleted == ()
    assert deletes(daemon) == [] and set(daemon.models) == USER_TAGS


def test_a_manifest_name_with_no_chained_row_is_reported_not_deleted(
    make_client: MakeClient, daemon: FakeDaemon, manifest_dir: Path
) -> None:
    stray = "martes-test-adminold-00aa11bb22cc33dd"
    daemon.add(stray, DIGEST_EMBED)  # exists, but no creation row was ever written for it
    write_manifest(manifest_dir, "adminold", [stray])
    with run_scope(RUN_B):
        report = make_client().cleanup_leftovers()
    assert [(d.tag_name, d.reason_code) for d in report.refused] == [
        (stray, "creation_record_missing")
    ]
    assert stray + ":latest" in daemon.models and deletes(daemon) == []


def test_a_row_naming_another_runs_tag_is_refused(
    make_client: MakeClient, daemon: FakeDaemon, manifest_dir: Path, database: Database
) -> None:
    with run_scope("adminforger"):
        client = make_client()
        other = "martes-test-adminvictim-00aa11bb22cc33dd"
        daemon.add(other, DIGEST_EMBED)
        client._writer.append(  # a forged row: run "adminforger" claims run "adminvictim"'s name
            "test_tag_created", tag_name=other, digest=DIGEST_EMBED
        )
        write_manifest(manifest_dir, "adminvictim", [other])
        assert client.delete(other).reason_code == "run_id_mismatch"
    assert other + ":latest" in daemon.models and deletes(daemon) == []


def test_an_unreadable_manifest_is_reported_and_contributes_no_name(
    make_client: MakeClient, daemon: FakeDaemon, manifest_dir: Path
) -> None:
    manifest_dir.mkdir(parents=True)
    (manifest_dir / "adminbroken.json").write_text("{not json")
    with run_scope(RUN_B):
        report = make_client().cleanup_leftovers()
    assert report.decisions == () and report.unreadable_manifests == (
        manifest_dir / "adminbroken.json",
    )
    assert deletes(daemon) == []

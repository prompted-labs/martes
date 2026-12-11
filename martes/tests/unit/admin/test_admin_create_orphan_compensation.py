"""F-2 / FU-M1-115: the compensating orphan delete, and the judge that must read the leftover.

The defect (security ``S-70_harness_posture.md`` F-2; D17 §5; G1-a9 §A.4): ``AdminClient._create``
copies first and records second. When ``record_creation`` refuses after a 200 copy, the tag exists
with no creation row, and no shipped path could delete it. The compensation routes the removal
through the **orphan authorizer** (SEC-R4-02b), never ``check_delete`` -- a zero-row name can
never pass the recorded-delete guard.

Two states, both required (D18 §1.3; G2 delta-17 §2.3):

* **A-i -- recordable.** A one-shot writer refusal on the creation append; the chain is otherwise
  writable, so the chained ``test_tag_orphan_deleted`` row is written (``audit_recorded: true``).
* **A-ii -- unrecordable (the real pin-29 mode).** A K1-signed row in the chain, the client opened
  with K2, no stub. The DELETE succeeds and removes the tag; the orphan row cannot be written, so
  the report says ``audit_recorded: false``, the counter fires and the caller gets the tag name
  and digest (D18 §1.6; G2 delta-17 §2.4).

Also here: Test B (the compensation itself fails, and the judge must fail on an inherited
leftover, named by tag) and Test D (a refused copy deletes nothing). The nine existing guard tests
are untouched and green.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from admin_fake_daemon import DIGEST_EMBED, FakeDaemon, tamper

import admin.client as admin_client
from admin import AdminRefused, creation_writer, parse_tags, record_creation, record_deletion
from admin.client import AdminClient, OrphanDeletion
from admin.guard import check_orphan_delete, refusal
from admin.record import (
    TEST_TAG_ORPHAN_DELETED_KIND,
    read_chain_tag_names,
)
from martes.audit import AuditChainBroken, AuditKey, read_rows
from martes.obs import counter
from martes.state import Database, DataDirectory
from proving.cases.m1.drill import judge_s70_drill
from proving.cases.tags import SessionFacts

MakeClient = Callable[..., AdminClient]

DRILL_DIGEST = "4" * 64
OTHER_DIGEST = "a" * 64
DRILL_SOURCE = "autotrust-jev:35b"  # ``admin.names.DRILL_CREATE_SOURCE``, named by value
EARLIER_TAG = "martes-test-pinfake28-0011223344556677"
EARLIER_KEY = "audit-key-that-signed-the-earlier-run-0123456789"
ORPHAN = "martes-test-runa-0123abcd"
ANCHOR_DIGEST = "d" * 64


def deletes(daemon: FakeDaemon) -> list[tuple[str, str]]:
    return [p for p in daemon.paths() if p[0] == "DELETE"]


def temporary_names(daemon: FakeDaemon) -> list[str]:
    return [name for name in daemon.models if "martes-test-" in name]


def slug(text: str) -> str:
    """The failure-slug convention of ``cases/m1/closing.py:240`` (used for the tag name)."""
    keep = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(c if c.lower() in keep else "-" for c in text.lower())[:40] or "run"


@pytest.fixture
def drill_daemon(daemon: FakeDaemon) -> FakeDaemon:
    """The user models plus the drill's create source, plain-listed with a known digest."""
    daemon.add(DRILL_SOURCE, DRILL_DIGEST)
    return daemon


def fail_the_creation_append_once(client: AdminClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub the writer so the FIRST append (the creation row) refuses, as F-2 blesses."""
    original_append = client._writer.append
    appends = {"count": 0}

    def fail_once(kind: str, /, **fields: Any) -> object:
        appends["count"] += 1
        if appends["count"] == 1:
            raise AuditChainBroken(1, "row_hash")
        return original_append(kind, **fields)

    monkeypatch.setattr(client._writer, "append", fail_once)


# -- A-i: the recordable state -----------------------------------------------------------------


def test_a_recordable_chain_chains_the_orphan_delete(
    make_client: MakeClient,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    run_a: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A one-shot creation refusal: the compensation deletes the tag and chains its own row."""
    client = make_client()
    fail_the_creation_append_once(client, monkeypatch)
    orphan_deletes = counter("admin_orphan_tags_deleted_count").total()
    seen: list[object] = []
    real_authorizer = admin_client.check_orphan_delete

    def recording_authorizer(tag_name: object, **kwargs: object) -> object:
        decision = real_authorizer(tag_name, **kwargs)  # type: ignore[arg-type]
        seen.append(decision)
        return decision

    monkeypatch.setattr(admin_client, "check_orphan_delete", recording_authorizer)
    with pytest.raises(AdminRefused) as caught:
        client.create_drill_copy()

    refusal_error = caught.value
    # (1) the creation refusal, still named as such
    assert refusal_error.reason_code == "creation_record_refused"
    # (2) copy then delete, in that order, exactly one of each
    paths = drill_daemon.paths()
    assert paths.count(("POST", "/api/copy")) == 1
    assert paths.count(("DELETE", "/api/delete")) == 1
    assert paths.index(("POST", "/api/copy")) < paths.index(("DELETE", "/api/delete"))
    # (3') the delete went through the orphan authorizer, whose decision is allowed
    assert seen and seen[-1].allowed is True  # type: ignore[attr-defined]
    (deletion,) = client._compensations
    assert isinstance(deletion, OrphanDeletion) and deletion.deleted
    # (4) the listing no longer holds the name
    assert temporary_names(drill_daemon) == []
    # (5) the chained orphan row exists, with the right name and digest
    rows = read_rows(database, key, kind=TEST_TAG_ORPHAN_DELETED_KIND)
    assert len(rows) == 1
    assert rows[0].fields["tag_name"] == deletion.tag_name
    assert rows[0].fields["digest"] == DRILL_DIGEST
    assert deletion.audit_recorded is True and deletion.record_reason_code is None
    assert counter("admin_orphan_tags_deleted_count").total() == orphan_deletes + 1  # its counter
    # (6) no leftover is reported: the tag is gone
    assert refusal_error.leftover_tag is None


# -- A-ii: the unrecordable state (the real pin-29 shape) --------------------------------------


def test_an_unrecordable_chain_reports_the_orphan_delete_unrecorded(
    make_client: MakeClient,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    run_a: str,
) -> None:
    """K2 over a K1-signed tail, no stub: the tag is deleted, the row cannot be written."""
    older = AuditKey(EARLIER_KEY)
    old_writer = creation_writer(database, older)
    record_creation(old_writer, run_id="pinfake28", tag_name=EARLIER_TAG, digest=OTHER_DIGEST)
    before = counter("admin_delete_unrecorded_count").value(
        reason_code="orphan_deletion_record_refused"
    )
    client = make_client(key=key)  # K2, which did not sign the tail
    with pytest.raises(AdminRefused) as caught:
        client.create_drill_copy()

    refusal_error = caught.value
    # (1) the creation refusal; (2) copy then delete
    assert refusal_error.reason_code == "creation_record_refused"
    paths = drill_daemon.paths()
    assert paths.count(("POST", "/api/copy")) == 1 and len(deletes(drill_daemon)) == 1
    assert paths.index(("POST", "/api/copy")) < paths.index(("DELETE", "/api/delete"))
    # (3') the orphan authorizer allowed it (the delete went out and the tag is gone)
    (deletion,) = client._compensations
    assert deletion.deleted and deletion.decision.allowed
    # (4) the tag is gone
    assert temporary_names(drill_daemon) == []
    # (5') unrecorded: false, the counter fires, and the report names the tag and digest
    assert deletion.audit_recorded is False
    assert deletion.record_reason_code == "orphan_deletion_record_refused"
    assert deletion.tag_name.startswith(f"martes-test-{run_a}-")
    assert deletion.digest == DRILL_DIGEST
    assert (
        counter("admin_delete_unrecorded_count").value(reason_code="orphan_deletion_record_refused")
        == before + 1
    )
    with pytest.raises(AuditChainBroken) as broken:  # no orphan row can verify under K2
        read_rows(database, key)
    assert broken.value.reason_code == "audit_key_mismatch"
    # (6) nothing is left behind
    assert refusal_error.leftover_tag is None


# -- Test B: the compensation itself fails, and the judge names an inherited leftover ----------


def test_a_refused_compensation_reports_the_leftover(
    make_client: MakeClient,
    drill_daemon: FakeDaemon,
    run_a: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the authorizer refusing, the tag stays and the refusal carries it as the leftover."""
    client = make_client()
    fail_the_creation_append_once(client, monkeypatch)
    monkeypatch.setattr(
        admin_client,
        "check_orphan_delete",
        lambda tag_name, **_: refusal(tag_name, "orphan_chain_rows_present"),
    )
    with pytest.raises(AdminRefused) as caught:
        client.create_drill_copy()
    refusal_error = caught.value
    assert refusal_error.reason_code == "creation_record_refused"
    leftover = refusal_error.leftover_tag
    assert isinstance(leftover, str) and leftover + ":latest" in drill_daemon.models
    assert deletes(drill_daemon) == []  # a refused authorizer never sends the DELETE
    assert client._compensations == []


def test_an_unreadable_manifest_is_named_as_the_compensation_refusal_cause(
    make_client: MakeClient,
    drill_daemon: FakeDaemon,
    manifest_dir: Path,
    run_a: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FU-M1-120 F2/F3: the refused compensation points at the manifest directory.

    A create-failure followed by an unreadable manifest: the orphan authorizer refuses whole
    (``manifest_unreadable``), the tag stays listed and the leftover is still named -- and the
    reason on the caller's error says which of the two is at fault. The creation record is fine;
    sending an operator to look at it would be the misleading diagnostic this closes.
    """
    client = make_client()
    fail_the_creation_append_once(client, monkeypatch)
    (manifest_dir / "brokenrun.json").write_text("{not json")
    with pytest.raises(AdminRefused) as caught:
        client.create_drill_copy()
    refusal_error = caught.value
    assert refusal_error.reason_code == "creation_record_refused_manifest_unreadable"
    leftover = refusal_error.leftover_tag
    assert isinstance(leftover, str) and leftover + ":latest" in drill_daemon.models
    assert deletes(drill_daemon) == []  # the refusal is before the DELETE
    assert client._compensations == []


def test_the_judge_fails_on_an_inherited_leftover_naming_the_tag(run_a: str) -> None:
    """The facts field the judge ignored: a non-empty ``leftover_refused`` must fail the round.

    ``drill_cleanup_refused`` is this session's own cleanup fact and stays byte-identical; this
    new failure names the inherited earlier-run tag (G1-a9 §C; D18 §1.6). ``cleanup_ok`` is not
    asserted: G1-a9 §C.6 leaves it unchanged (a container fact, vacuously true with no timeouts).
    """
    inherited = f"martes-test-{run_a}-feedfacefeedface"
    facts = SessionFacts(
        leftover_deleted=(),
        leftover_refused=((inherited, "creation_record_missing"),),
        cleanup_deleted=(),
        cleanup_refused=(),
        diff_empty=False,
        diff_added=1,
        diff_removed=0,
    )
    outcome = judge_s70_drill(
        "S-70.drill",
        run_id=run_a,
        created=None,
        repoint=None,
        in_call=None,
        facts=facts,
        refusal="creation_record_refused",
    )
    assert outcome.status == "fails"
    assert f"drill_leftover_refused_{slug(inherited)}" in outcome.failures
    assert inherited in outcome.measures["leftover_names"]
    assert outcome.measures["leftover_refused"] == [[inherited, "creation_record_missing"]]
    assert "drill_cleanup_refused" not in outcome.failures  # a different fact, unchanged


# -- Test D: a refused copy deletes nothing ---------------------------------------------------


def test_a_refused_copy_deletes_nothing(
    make_client: MakeClient, drill_daemon: FakeDaemon, run_a: str
) -> None:
    """Compensate only after a 200 copy whose listing entry exists (Test D; D17 §5)."""
    drill_daemon.copy_failure = (400, json.dumps({"error": "model not found"}).encode())
    client = make_client()
    with pytest.raises(AdminRefused) as caught:
        client.create_drill_copy()
    assert caught.value.reason_code == "copy_failed"
    assert drill_daemon.paths() == [("GET", "/api/tags"), ("POST", "/api/copy")]
    assert deletes(drill_daemon) == []
    assert client._compensations == []


# -- the name-scoped reader's own properties (N1/N2/N3) ----------------------------------------


def test_the_name_scoped_read_is_unfiltered_and_fail_closed(
    database: Database, directory: DataDirectory, key: AuditKey, run_a: str
) -> None:
    """It sees a deleted row for the name (unfiltered), reads without verifying, and refuses
    an unparseable row rather than reporting "zero rows" (G1-a9 §A.1(3))."""
    name = f"martes-test-{run_a}-0011223344556677"
    writer = creation_writer(database, key)
    record_creation(writer, run_id=run_a, tag_name=name, digest=DIGEST_EMBED)
    record_deletion(writer, run_id=run_a, tag_name=name, digest=DIGEST_EMBED)
    assert name in read_chain_tag_names(database)  # a prior deletion row is visible
    tamper(directory, "UPDATE audit_chain SET fields_json = 'not json' WHERE seq = 1")
    with pytest.raises(AdminRefused) as caught:
        read_chain_tag_names(database)
    assert caught.value.reason_code == "chain_unverifiable"


# -- the zero-row condition itself (G1-a9 §A.1(3)) --------------------------------------------


def test_the_orphan_authorizer_requires_zero_chain_rows() -> None:
    """One row of any kind for the name refuses the delete, even with every other condition."""
    listing = parse_tags(
        json.dumps(
            {
                "models": [
                    {"name": ORPHAN + ":latest", "digest": ANCHOR_DIGEST},
                    {"name": DRILL_SOURCE, "digest": ANCHOR_DIGEST},
                ]
            }
        ).encode()
    )
    manifests = (("runa", (ORPHAN,)),)
    allowed = check_orphan_delete(
        ORPHAN, manifests=manifests, chain_tag_names=frozenset(), listing=listing
    )
    assert allowed.allowed and allowed.reason_code == "guard_passed"
    refused = check_orphan_delete(
        ORPHAN, manifests=manifests, chain_tag_names=frozenset({ORPHAN}), listing=listing
    )
    assert not refused.allowed and refused.reason_code == "orphan_chain_rows_present"

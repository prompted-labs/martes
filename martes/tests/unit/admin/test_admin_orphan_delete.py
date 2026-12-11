"""S-70-h4: the orphan-delete negative-control matrix (security (b) cases 1-8).

The orphan authorizer lets a zero-row name be deleted only when **all five** conditions hold:

1. the name fullmatches ``^martes-test-<run_id>-[0-9a-f]+$`` and embeds the manifest's run id;
2. exactly one harness manifest lists it (necessary, never sufficient);
3. **no row of any kind** names it -- the read is all-or-nothing, **unfiltered**, and fail-closed
   on indeterminacy, so a partial read is never "zero rows";
4. exactly one listing entry, no case-variant conflict, a 64-hex digest;
5. that digest equals the **live** digest of a ``COPY_SOURCES | DRILL_SOURCES`` member.

The rule is enforced at **two independent points** -- point one is the client's orphan routine
(``_delete_orphan``: refuse an unreadable manifest, else ask ``admin.guard.check_orphan_delete``)
and point two is ``admin.transport._check_orphan_delete``. They share no decision code, which is
what makes either one a check on the other. Every case below is asserted against **both** points,
each reading the same on-disk state through its own path (case 9's point one is driven through
``_delete_orphan`` itself, because its refusal precedes the guard).

Case -> condition violated -> the two points' reasons:

* **1** -- a user tag; condition 1 (namespace): guard ``name_not_test_tag``, transport
  ``delete_name_invalid``.
* **2** -- in the namespace, no manifest; condition 2: both ``not_in_manifest`` (a second
  manifest listing it: both ``orphan_in_multiple_manifests``).
* **3** -- chain unreadable/partial; condition 3: guard ``chain_unverifiable``* at the reader,
  transport ``chain_unverifiable``.
* **4** -- zero rows, digest hits no source; condition 5: both ``digest_mismatch``.
* **5** -- two listing entries (one case-variant); condition 4: both ``tag_list_ambiguous``.
* **6** -- a row of ANY kind names it; condition 3: both ``orphan_chain_rows_present``.
* **7** -- all five hold: both allowed, and the DELETE reaches the daemon.
* **8** -- an accepted recorded history (normal path): the orphan point refuses while
  ``check_delete`` still passes.
* **9** -- a tag in one readable manifest and one **unreadable** manifest; condition 2: both
  refuse ``manifest_unreadable``. ``scan_manifests`` reports an unparseable file under
  ``unreadable``, not ``by_file``; counting only the readable half would see one lister and
  *permit* the delete. An unreadable manifest is a possible lister, so the count cannot be
  established and the refusal is whole -- the posture condition 3 already takes for a chain it
  cannot read.

*Point one takes the chain read's output as data (``check_orphan_delete`` does not read the chain
itself), so on case 3 the **reader** refuses before the guard is reachable; that refusal is point
one's refusal. Point two reads the chain itself and refuses directly.

At the **transport boundary** (``handle_request``) the recorded-delete refusal is re-raised when
the orphan point also refuses (``transport.py`` ``_check_delete``), so the reason a caller sees is
the recorded one. That is why this matrix asserts the **decision** on each point directly and adds
boundary tests only for the property that a refused DELETE never reaches the daemon, and that an
allowed one does.

Test F (the last block) proves the name-scoped read in the K2-over-K1 state: it permits a zero-row
name and refuses a name with rows while the **whole** chain cannot verify.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

import httpx2
import pytest
from admin_fake_daemon import FAKE_ENDPOINT, FakeDaemon, tamper

from admin import (
    GUARD_PASSED,
    AdminClient,
    AdminRefused,
    AdminTransport,
    TagManifest,
    check_delete,
    creation_writer,
    parse_tags,
    read_creation_records,
    record_creation,
    record_deletion,
    scan_manifests,
)
from admin.guard import check_orphan_delete
from admin.record import read_chain_tag_names, record_orphan_deletion
from admin.transport import _parse_listing
from martes.audit import AuditChainBroken, AuditKey, AuditWriter, read_rows
from martes.state import Database, DataDirectory

RUN = "runa"
ORPHAN = "martes-test-runa-0123abcd"
EARLIER = "martes-test-pinfake28-0011223344556677"
RECORDED = "martes-test-runa-aaaabbbb"
OTHER = "martes-test-runa-ffff0000"
DRILL_SOURCE = "autotrust-jev:35b"  # admin.names.DRILL_CREATE_SOURCE, named by value
SOURCE_DIGEST = "4" * 64  # the live digest of the drill source (a DRILL_SOURCES member)
NO_SOURCE_DIGEST = "9" * 64  # matches no COPY_SOURCES | DRILL_SOURCES member
K1_TEXT = "audit-key-that-signed-the-earlier-run-0123456789"


@dataclass(frozen=True)
class Verdicts:
    """One case's expected reason at each enforcement point."""

    guard: str
    transport: str


# -- fixtures ---------------------------------------------------------------------------------


@pytest.fixture
def drill_daemon(daemon: FakeDaemon) -> FakeDaemon:
    """The user models plus the drill create source, plain-listed with ``SOURCE_DIGEST``."""
    daemon.add(DRILL_SOURCE, SOURCE_DIGEST)
    return daemon


def _never_called(request: httpx2.Request) -> httpx2.Response:
    pytest.fail("the orphan decision never sends a request to the inner transport")


@pytest.fixture
def transport(database: Database, key: AuditKey, manifest_dir: Path) -> Iterator[AdminTransport]:
    """An ``AdminTransport`` for direct point-two checks; its inner transport is never used."""
    creation_writer(database, key)  # provision the (empty) chain, as production always has one
    made = AdminTransport(
        endpoint=FAKE_ENDPOINT,
        run_id=RUN,
        database=database,
        key=key,
        inner=httpx2.MockTransport(_never_called),
    )
    made.enable_orphan_path(manifest_dir)
    try:
        yield made
    finally:
        made.close()


@pytest.fixture
def wired(
    drill_daemon: FakeDaemon, database: Database, key: AuditKey, manifest_dir: Path
) -> Iterator[AdminTransport]:
    """An ``AdminTransport`` over the fake daemon, for the boundary (``handle_request``) tests."""
    creation_writer(database, key)  # provision the (empty) chain, as production always has one
    made = AdminTransport(
        endpoint=FAKE_ENDPOINT,
        run_id=RUN,
        database=database,
        key=key,
        inner=drill_daemon.transport(),
    )
    made.enable_orphan_path(manifest_dir)
    try:
        yield made
    finally:
        made.close()


# -- helpers ----------------------------------------------------------------------------------


def write_manifest(manifest_dir: Path, run_id: str, names: Sequence[str]) -> None:
    manifest = TagManifest.create(manifest_dir, run_id)
    for name in names:
        manifest.add(name)


def manifest_pairs(manifest_dir: Path) -> tuple[tuple[str, tuple[str, ...]], ...]:
    return tuple((run, names) for _path, run, names in scan_manifests(manifest_dir).by_file)


def listing_body(daemon: FakeDaemon) -> bytes:
    return json.dumps(daemon.listing()).encode()


def guard_verdict(name: str, manifest_dir: Path, database: Database, daemon: FakeDaemon) -> str:
    """Point one: the pure guard decision over the same state point two reads."""
    decision = check_orphan_delete(
        name,
        manifests=manifest_pairs(manifest_dir),
        chain_tag_names=read_chain_tag_names(database),
        listing=parse_tags(listing_body(daemon)),
    )
    assert decision.allowed == (decision.reason_code == GUARD_PASSED)
    return decision.reason_code


def transport_verdict(transport: AdminTransport, name: str, daemon: FakeDaemon) -> str:
    """Point two: ``_check_orphan_delete``, called directly so its own reason is observable."""
    previous = _parse_listing(listing_body(daemon))
    assert previous is not None
    try:
        transport._check_orphan_delete(name, previous)
    except AdminRefused as error:
        return error.reason_code
    return GUARD_PASSED


def assert_both_points(
    case: Verdicts,
    name: str,
    *,
    transport: AdminTransport,
    manifest_dir: Path,
    database: Database,
    daemon: FakeDaemon,
) -> None:
    assert guard_verdict(name, manifest_dir, database, daemon) == case.guard
    assert transport_verdict(transport, name, daemon) == case.transport


def boundary_delete(transport: AdminTransport, name: str) -> str:
    """Drive the transport's public boundary: a fresh GET then the DELETE under test."""
    fresh = transport.handle_request(httpx2.Request("GET", FAKE_ENDPOINT + "/api/tags"))
    assert fresh.status_code == 200
    try:
        response = transport.handle_request(
            httpx2.Request(
                "DELETE",
                FAKE_ENDPOINT + "/api/delete",
                content=json.dumps({"model": name}).encode(),
            )
        )
    except AdminRefused as error:
        return error.reason_code
    assert response.status_code == 200
    return GUARD_PASSED


def write_chain_row(kind: str, writer: AuditWriter, tag_name: str, digest: str) -> None:
    if kind == "created":
        record_creation(writer, run_id=RUN, tag_name=tag_name, digest=digest)
    elif kind == "deleted":
        record_deletion(writer, run_id=RUN, tag_name=tag_name, digest=digest)
    elif kind == "orphan_deleted":
        record_orphan_deletion(writer, run_id=RUN, tag_name=tag_name, digest=digest)
    else:  # pragma: no cover - the parametrisation is closed
        raise AssertionError(f"unknown row kind {kind!r}")


# -- case 1: condition 1, the reserved namespace ----------------------------------------------


def test_case_1_a_user_tag_violates_condition_1_the_reserved_namespace(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    manifest_dir: Path,
) -> None:
    """A user tag listed in a manifest is never a test tag: ``name_not_test_tag``."""
    write_manifest(manifest_dir, RUN, ["llama-user"])
    assert_both_points(
        Verdicts(guard="name_not_test_tag", transport="delete_name_invalid"),
        "llama-user",
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


# -- case 2: condition 2, manifest membership -------------------------------------------------


def test_case_2_a_name_in_no_manifest_violates_condition_2_membership(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    manifest_dir: Path,
) -> None:
    """In the namespace, every other condition plausible, but no manifest lists it."""
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    assert_both_points(
        Verdicts(guard="not_in_manifest", transport="not_in_manifest"),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


def test_case_2_two_manifests_listing_the_name_violate_condition_2(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    manifest_dir: Path,
) -> None:
    """Exactly one manifest is required; a second listing refuses before the run-id check."""
    write_manifest(manifest_dir, RUN, [ORPHAN])
    write_manifest(manifest_dir, "runb", [ORPHAN])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    assert_both_points(
        Verdicts(guard="orphan_in_multiple_manifests", transport="orphan_in_multiple_manifests"),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


def test_case_9_an_unreadable_manifest_violates_condition_2_and_never_reads_as_one(
    make_client: Callable[..., AdminClient],
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    manifest_dir: Path,
    run_a: str,
) -> None:
    """A tag in one readable manifest and one unreadable one is a *possible* multi-lister.

    ``scan_manifests`` reports a file that did not parse under ``unreadable``, not ``by_file``.
    Condition 2 is "exactly one manifest names this tag", and that file could name it too, so
    the readable half alone cannot establish the count: both points refuse whole
    (``manifest_unreadable``), exactly as condition 3 refuses an unreadable chain. Counting only
    ``by_file`` would see one lister and *permit* the delete.
    """
    write_manifest(manifest_dir, RUN, [ORPHAN])
    (manifest_dir / "brokenrun.json").write_text("{not json")
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)

    # Point one: the client's orphan routine, whose scan feeds the guard.
    deletion = make_client()._delete_orphan(ORPHAN)
    assert not deletion.decision.allowed
    assert deletion.decision.reason_code == "manifest_unreadable"
    assert deletion.digest is None

    # Point two: the transport reads the same directory through its own code path.
    assert transport_verdict(transport, ORPHAN, drill_daemon) == "manifest_unreadable"

    assert [p for p in drill_daemon.paths() if p[0] == "DELETE"] == []  # never sent


# -- case 3: condition 3, an unreadable / partial chain ---------------------------------------


def test_case_3_an_unreadable_chain_violates_condition_3_and_never_reads_as_zero_rows(
    transport: AdminTransport,
    wired: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    directory: DataDirectory,
    key: AuditKey,
    manifest_dir: Path,
) -> None:
    """A partial read refuses whole -- a corrupt row for *another* name blocks this delete.

    This is the all-or-nothing property seen from the outside. Point one cannot be reached
    because ``check_orphan_delete`` consumes the reader's output as data; the reader's denial is
    its denial. Point two reads the chain itself and refuses directly. Neither may read "zero
    rows" off a chain it could not read.
    """
    write_manifest(manifest_dir, RUN, [ORPHAN])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    writer = creation_writer(database, key)
    record_creation(writer, run_id=RUN, tag_name=OTHER, digest=SOURCE_DIGEST)
    tamper(directory, "UPDATE audit_chain SET fields_json = 'not json' WHERE seq = 1")

    with pytest.raises(AdminRefused) as caught:
        read_chain_tag_names(database)
    assert caught.value.reason_code == "chain_unverifiable"  # point one: the read refuses

    assert transport_verdict(transport, ORPHAN, drill_daemon) == "chain_unverifiable"

    assert boundary_delete(wired, ORPHAN) == "chain_unverifiable"
    assert [p for p in drill_daemon.paths() if p[0] == "DELETE"] == []  # never sent


# -- case 4: condition 5, the live digest anchor ----------------------------------------------


def test_case_4_a_digest_matching_no_source_violates_condition_5_the_anchor(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    manifest_dir: Path,
) -> None:
    """The single case that tells the orphan authorizer from the shipped rule: no source, no
    delete."""
    write_manifest(manifest_dir, RUN, [ORPHAN])
    drill_daemon.add(ORPHAN, NO_SOURCE_DIGEST)
    assert_both_points(
        Verdicts(guard="digest_mismatch", transport="digest_mismatch"),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


# -- case 5: condition 4, exactly one listing entry -------------------------------------------


def test_case_5_a_case_variant_entry_violates_condition_4_one_listing_entry(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    manifest_dir: Path,
) -> None:
    """A differently-cased duplicate is a conflict, never the same tag (daemon folds case)."""
    write_manifest(manifest_dir, RUN, [ORPHAN])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    drill_daemon.add(ORPHAN.upper() + ":latest", SOURCE_DIGEST)
    assert_both_points(
        Verdicts(guard="tag_list_ambiguous", transport="tag_list_ambiguous"),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


# -- case 6: condition 3, a row of ANY kind ---------------------------------------------------


@pytest.mark.parametrize("kind", ["created", "deleted", "orphan_deleted"])
def test_case_6_a_chain_row_of_any_kind_violates_condition_3_zero_rows(
    kind: str,
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    manifest_dir: Path,
) -> None:
    """One row of ANY kind blocks the orphan path -- not only a ``test_tag_created`` row.

    The ``test_tag_deleted`` and ``test_tag_orphan_deleted`` sub-cases are the ones that stop a
    second delete of a name the path already removed; a read filtered on the history kinds would
    make them invisible.
    """
    write_manifest(manifest_dir, RUN, [ORPHAN])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    write_chain_row(kind, creation_writer(database, key), ORPHAN, SOURCE_DIGEST)
    assert_both_points(
        Verdicts(guard="orphan_chain_rows_present", transport="orphan_chain_rows_present"),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


def test_a_second_delete_of_a_name_already_removed_is_refused_at_the_boundary(
    wired: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    manifest_dir: Path,
) -> None:
    """A prior ``test_tag_orphan_deleted`` row means the name is gone: never deleted again."""
    write_manifest(manifest_dir, RUN, [ORPHAN])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    record_orphan_deletion(
        creation_writer(database, key), run_id=RUN, tag_name=ORPHAN, digest=SOURCE_DIGEST
    )
    assert boundary_delete(wired, ORPHAN) != GUARD_PASSED
    assert [p for p in drill_daemon.paths() if p[0] == "DELETE"] == []


# -- case 7: all five conditions hold ---------------------------------------------------------


def test_case_7_all_five_conditions_hold_allows_both_points_and_the_delete(
    transport: AdminTransport,
    wired: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    manifest_dir: Path,
) -> None:
    """Zero rows for this name (another name's valid row is irrelevant), one entry, anchored."""
    write_manifest(manifest_dir, RUN, [ORPHAN])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    # A verifiable row for a *different* name: "zero rows for this name", not "an empty chain".
    record_creation(
        creation_writer(database, key), run_id=RUN, tag_name=OTHER, digest=SOURCE_DIGEST
    )
    assert_both_points(
        Verdicts(guard=GUARD_PASSED, transport=GUARD_PASSED),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )
    assert boundary_delete(wired, ORPHAN) == GUARD_PASSED
    assert ("DELETE", "/api/delete") in drill_daemon.paths()  # the allowed DELETE did go out
    assert ORPHAN + ":latest" not in drill_daemon.models


# -- case 8: the normal recorded path is unchanged --------------------------------------------


def test_case_8_the_normal_recorded_path_is_unchanged_and_the_orphan_point_still_refuses(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    manifest_dir: Path,
) -> None:
    """A name with an accepted history is the recorded rule's; the orphan point refuses it."""
    write_manifest(manifest_dir, RUN, [RECORDED])
    drill_daemon.add(RECORDED, SOURCE_DIGEST)
    record_creation(
        creation_writer(database, key), run_id=RUN, tag_name=RECORDED, digest=SOURCE_DIGEST
    )
    decision = check_delete(
        RECORDED,
        records=read_creation_records(database, key),
        manifest_names=scan_manifests(manifest_dir).names,
        listing=parse_tags(listing_body(drill_daemon)),
    )
    assert decision.allowed and decision.reason_code == GUARD_PASSED  # unchanged
    assert_both_points(
        Verdicts(guard="orphan_chain_rows_present", transport="orphan_chain_rows_present"),
        RECORDED,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )


# -- Test F: the name-scoped read in the K2-over-K1 state -------------------------------------


def test_f_the_name_scoped_read_permits_zero_rows_and_refuses_rows_when_the_chain_cannot_verify(
    transport: AdminTransport,
    drill_daemon: FakeDaemon,
    database: Database,
    key: AuditKey,
    manifest_dir: Path,
) -> None:
    """Test F: the whole chain is unverifiable under K2, yet the orphan decision is possible.

    A K1-signed row for ``EARLIER`` makes ``read_rows`` refuse under K2 (the real-world shape). The
    name-scoped, unverified read still answers the only question this rule asks -- does *any* row
    name this tag? -- so the zero-row orphan is permitted and the row-bearing name is refused.
    """
    write_manifest(manifest_dir, RUN, [ORPHAN])
    write_manifest(manifest_dir, "pinfake28", [EARLIER])
    drill_daemon.add(ORPHAN, SOURCE_DIGEST)
    drill_daemon.add(EARLIER, SOURCE_DIGEST)
    record_creation(
        creation_writer(database, AuditKey(K1_TEXT)),
        run_id="pinfake28",
        tag_name=EARLIER,
        digest=SOURCE_DIGEST,
    )

    with pytest.raises(AuditChainBroken):  # the state the orphan rule exists to repair
        read_rows(database, key)
    names = read_chain_tag_names(database)  # ... but the name-scoped read still answers
    assert EARLIER in names and ORPHAN not in names

    assert_both_points(
        Verdicts(guard=GUARD_PASSED, transport=GUARD_PASSED),
        ORPHAN,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )
    assert_both_points(
        Verdicts(guard="orphan_chain_rows_present", transport="orphan_chain_rows_present"),
        EARLIER,
        transport=transport,
        manifest_dir=manifest_dir,
        database=database,
        daemon=drill_daemon,
    )

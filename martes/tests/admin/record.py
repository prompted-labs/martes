"""The temporary-tag history rows and their chain-verifying reader (plan v6 C2; v7; S-12a delta).

Four test-fixture row kinds, written only by the admin client:

* ``test_tag_created`` {ts, run_id, tag_name, digest} -- when a copy to a fresh name returns;
* ``test_tag_repointed`` {ts, run_id, tag_name, old_digest, new_digest} -- when a re-point of a
  tag this run created returns (``AdminClient.repoint``: guarded delete, then a copy from a fixed
  source to the same, now absent, name; or ``AdminClient.overwrite_repoint``, the S-70 drill's
  in-place copy onto the existing name);
* ``test_tag_deleted`` {ts, run_id, tag_name, digest} -- when a guarded delete of a tag this run
  created returns (FU-M0-51: a delete is a chained row, not only a run-record count). It carries
  the digest the guard verified and leaves the trusted digest unchanged; a re-point may follow it
  (the M0 delete-then-copy flow);
* ``test_tag_orphan_deleted`` {ts, run_id, tag_name, digest} -- when a delete under the orphan
  rule (SEC-R4-02b) returns. There is no creation row: the row records the removal of a name with
  zero chain rows, so the delete is *more* audited than a normal one. It is written only by the
  explicitly invoked orphan routine (``admin.client``), never by cleanup.

Read back through the keyed, chain-verifying primitive ``martes.audit.read_rows``, a tag's
history is the **only** source of the run id and the digest the delete guard trusts; the manifest
is a hint (``admin.manifest``). The digest trusted is the **latest** in the history.

**The orphan read is not that reader.** ``read_chain_tag_names`` answers one question -- does
*any* row of *any* kind name this tag? -- without verifying the chain: the orphan path must work
in the K2-over-K1 state where a whole-chain verify cannot pass. It is all-or-nothing and filters
on neither kind nor run id; see its docstring (G1-a9 §A.1(3), §A.2(i)).

**A history is accepted only if all of these hold** (otherwise the name is unusable and every
delete of it is refused):

* the whole chain verifies (else ``chain_unverifiable``; unreadable table: ``chain_unreadable``);
* the name's first row is its one ``test_tag_created`` row (a second creation row:
  ``creation_record_ambiguous``; a re-point with no creation before it:
  ``repoint_history_invalid``);
* every row fits its shape (``creation_record_invalid``);
* every ``test_tag_repointed`` row carries the creation row's run id and an ``old_digest`` equal
  to the digest recorded just before it (``repoint_history_invalid``).

**Registration from test code only.** The product writer's kind registry is closed and refuses
both kinds (S-06a). They are admitted on one writer at a time through
``AuditWriter.register_kind_extension``, called here, under ``martes/tests/``. No product module
calls the hook (S-11 CS-TESTKIND) and the engine image holds no test code (S-10).
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Final

from admin.errors import AdminRefused
from admin.names import check_run_id, tag_name_pattern
from martes.audit import (
    AuditChainBroken,
    AuditError,
    AuditKey,
    AuditRow,
    AuditWriter,
    KindSpec,
    StringField,
    read_rows,
)
from martes.state import Database

__all__ = [
    "TEST_TAG_CREATED",
    "TEST_TAG_CREATED_KIND",
    "TEST_TAG_DELETED",
    "TEST_TAG_DELETED_KIND",
    "TEST_TAG_ORPHAN_DELETED",
    "TEST_TAG_ORPHAN_DELETED_KIND",
    "TEST_TAG_REPOINTED",
    "TEST_TAG_REPOINTED_KIND",
    "CreationIndex",
    "CreationRecord",
    "creation_writer",
    "read_chain_tag_names",
    "read_creation_records",
    "record_creation",
    "record_deletion",
    "record_orphan_deletion",
    "record_repoint",
]

_NAME_FIELD: Final = StringField(r"martes-test-[0-9a-z]{1,64}-[0-9a-f]+", max_length=160)
_DIGEST_FIELD: Final = StringField(r"[0-9a-f]{64}", max_length=64)
TEST_TAG_CREATED_KIND: Final = "test_tag_created"
TEST_TAG_CREATED: Final = KindSpec.of(
    TEST_TAG_CREATED_KIND, tag_name=_NAME_FIELD, digest=_DIGEST_FIELD
)
TEST_TAG_REPOINTED_KIND: Final = "test_tag_repointed"
TEST_TAG_REPOINTED: Final = KindSpec.of(
    TEST_TAG_REPOINTED_KIND,
    tag_name=_NAME_FIELD,
    old_digest=_DIGEST_FIELD,
    new_digest=_DIGEST_FIELD,
)
TEST_TAG_DELETED_KIND: Final = "test_tag_deleted"
TEST_TAG_DELETED: Final = KindSpec.of(
    TEST_TAG_DELETED_KIND, tag_name=_NAME_FIELD, digest=_DIGEST_FIELD
)
TEST_TAG_ORPHAN_DELETED_KIND: Final = "test_tag_orphan_deleted"
TEST_TAG_ORPHAN_DELETED: Final = KindSpec.of(
    TEST_TAG_ORPHAN_DELETED_KIND, tag_name=_NAME_FIELD, digest=_DIGEST_FIELD
)
_HEX64: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HISTORY_KINDS: Final = frozenset(
    {TEST_TAG_CREATED_KIND, TEST_TAG_REPOINTED_KIND, TEST_TAG_DELETED_KIND}
)
_TAG_ROW_KIND_PREFIX: Final = "test_tag_"
_SELECT_ROW_TAG_FIELDS: Final = "SELECT kind, fields_json FROM audit_chain ORDER BY seq"


@dataclass(frozen=True)
class CreationRecord:
    """A tag's chain-verified history, reduced to what the guard needs.

    ``digest`` is the latest recorded digest (creation, or the last re-point); ``seq`` and
    ``row_hash`` are the latest row's. ``created_digest`` is the digest at creation and
    ``repoints`` the number of re-point rows after it.
    """

    tag_name: str
    run_id: str
    digest: str
    seq: int
    row_hash: str
    created_digest: str = ""
    repoints: int = 0
    deletions: int = 0


def creation_writer(database: Database, key: AuditKey) -> AuditWriter:
    """An audit writer on ``database`` that also accepts the history kinds (test code only)."""
    writer = AuditWriter(database, key)
    writer.register_kind_extension(TEST_TAG_CREATED)
    writer.register_kind_extension(TEST_TAG_REPOINTED)
    writer.register_kind_extension(TEST_TAG_DELETED)
    writer.register_kind_extension(TEST_TAG_ORPHAN_DELETED)
    return writer


def _check_name_and_digests(run: str, tag_name: object, *digests: object) -> None:
    if not isinstance(tag_name, str) or tag_name_pattern(run).fullmatch(tag_name) is None:
        raise AdminRefused("creation_name_invalid")
    if not all(isinstance(d, str) and _HEX64.fullmatch(d) for d in digests):
        raise AdminRefused("digest_unverifiable")


def record_creation(
    writer: AuditWriter, *, run_id: str, tag_name: str, digest: str
) -> CreationRecord:
    """Append the creation row for a tag this run just created; return it as stored.

    Refuses a name that is not this run's temporary name and a digest that is not 64 hex.
    """
    run = check_run_id(run_id)
    _check_name_and_digests(run, tag_name, digest)
    try:
        row = writer.append(TEST_TAG_CREATED_KIND, run_id=run, tag_name=tag_name, digest=digest)
    except AuditError:
        raise AdminRefused("creation_record_refused") from None
    return CreationRecord(
        tag_name=tag_name,
        run_id=row.run_id,
        digest=digest,
        seq=row.seq,
        row_hash=row.row_hash,
        created_digest=digest,
    )


def record_repoint(
    writer: AuditWriter, *, run_id: str, tag_name: str, old_digest: str, new_digest: str
) -> AuditRow:
    """Append the re-point row for a tag this run created and just re-pointed."""
    run = check_run_id(run_id)
    _check_name_and_digests(run, tag_name, old_digest, new_digest)
    try:
        return writer.append(
            TEST_TAG_REPOINTED_KIND,
            run_id=run,
            tag_name=tag_name,
            old_digest=old_digest,
            new_digest=new_digest,
        )
    except AuditError:
        raise AdminRefused("repoint_record_refused") from None


def record_deletion(writer: AuditWriter, *, run_id: str, tag_name: str, digest: str) -> AuditRow:
    """Append the deletion row for a tag this run just deleted through the guard (FU-M0-51).

    ``digest`` is the digest the guard verified and the daemon deleted. The row does not change
    the digest a history trusts; it is the chained record that the delete happened.
    """
    run = check_run_id(run_id)
    _check_name_and_digests(run, tag_name, digest)
    try:
        return writer.append(TEST_TAG_DELETED_KIND, run_id=run, tag_name=tag_name, digest=digest)
    except AuditError:
        raise AdminRefused("deletion_record_refused") from None


def record_orphan_deletion(
    writer: AuditWriter, *, run_id: str, tag_name: str, digest: str
) -> AuditRow:
    """Append the orphan-delete row: a name with no creation row was removed (SEC-R4-02b).

    ``digest`` is the digest the live listing carried and the orphan authorizer anchored to a
    copy or drill source. The row is attempted **first**; when the writer refuses (the K2-over-K1
    state refuses every append at the tail check) the caller reports ``audit_recorded: false``
    and fires ``admin_delete_unrecorded_count`` -- never a fabricated success.
    """
    run = check_run_id(run_id)
    _check_name_and_digests(run, tag_name, digest)
    try:
        return writer.append(
            TEST_TAG_ORPHAN_DELETED_KIND, run_id=run, tag_name=tag_name, digest=digest
        )
    except AuditError:
        raise AdminRefused("orphan_deletion_record_refused") from None


def read_chain_tag_names(database: Database) -> frozenset[str]:
    """Every tag name any row of the chain names -- or refuse the whole read (G1-a9 §A.1(3)).

    This is the orphan path's reader, and it deliberately differs from ``read_rows`` and
    ``read_creation_records``:

    * **it does not verify the chain.** The orphan path must work in the K2-over-K1 state, where
      a whole-chain verify cannot pass (``read_rows`` raises ``AuditChainBroken`` on the first
      row whose ``key_id`` differs). Requiring verification would refuse the very orphan the
      path exists to remove (G1-a9 §A.2(i)).
    * **it is unfiltered.** It filters on neither ``kind`` nor ``run_id``; a ``test_tag_deleted``
      or a prior ``test_tag_orphan_deleted`` row for the name is visible, so a name that was
      already deleted cannot be deleted again by a filtered-out history.
    * **it is all-or-nothing and fail-closed.** Every row is read or the read refuses; an
      unreadable table, an unparseable ``fields_json`` or a tag-kind row whose ``tag_name``
      cannot be determined raises instead of yielding a set that could be read as "zero rows".

    ``read_rows`` and ``read_creation_records`` are unchanged; this function is not a substitute
    for either.
    """
    names: set[str] = set()
    try:
        rows = database.query(_SELECT_ROW_TAG_FIELDS)
    except sqlite3.Error:
        raise AdminRefused("chain_unreadable") from None
    for kind, fields_json in rows:
        try:
            fields = json.loads(fields_json)
        except (TypeError, ValueError):
            raise AdminRefused("chain_unverifiable") from None
        if not isinstance(fields, dict):
            raise AdminRefused("chain_unverifiable")
        name = fields.get("tag_name")
        if isinstance(kind, str) and kind.startswith(_TAG_ROW_KIND_PREFIX):
            if not isinstance(name, str) or not name:
                raise AdminRefused("chain_unverifiable")
        if name is None:
            continue
        if not isinstance(name, str) or not name:
            raise AdminRefused("chain_unverifiable")
        names.add(name)
    return frozenset(names)


class CreationIndex:
    """Tag histories by exact tag name, from one chain-verified read."""

    def __init__(self, records: Mapping[str, CreationRecord | str]) -> None:
        """``records`` maps a tag name to its history, or to the reason code it is unusable."""
        self._records = MappingProxyType(dict(records))

    def lookup(self, tag_name: str) -> CreationRecord:
        """The accepted history of ``tag_name``; refuses a missing or unusable one."""
        if tag_name not in self._records:
            raise AdminRefused("creation_record_missing")
        record = self._records[tag_name]
        if isinstance(record, str):
            raise AdminRefused(record)
        return record

    def __contains__(self, tag_name: object) -> bool:
        return tag_name in self._records

    def __len__(self) -> int:
        return len(self._records)


def _apply(current: CreationRecord | str | None, row: AuditRow) -> CreationRecord | str:
    """Fold one history row (in chain order) into a name's state."""
    if isinstance(current, str):
        return current  # already unusable: nothing later can repair a history
    fields = row.fields
    if row.kind == TEST_TAG_CREATED_KIND:
        digest = fields.get("digest")
        if set(fields) != {"tag_name", "digest"} or not (
            isinstance(digest, str) and _HEX64.fullmatch(digest)
        ):
            return "creation_record_invalid"
        if current is not None:
            return "creation_record_ambiguous"  # a second creation row: no single history
        return CreationRecord(
            tag_name=str(fields["tag_name"]),
            run_id=row.run_id,
            digest=digest,
            seq=row.seq,
            row_hash=row.row_hash,
            created_digest=digest,
        )
    if row.kind == TEST_TAG_DELETED_KIND:
        deleted = fields.get("digest")
        if set(fields) != {"tag_name", "digest"} or not (
            isinstance(deleted, str) and _HEX64.fullmatch(deleted)
        ):
            return "creation_record_invalid"
        if current is None or row.run_id != current.run_id or deleted != current.digest:
            return "repoint_history_invalid"
        return replace(current, deletions=current.deletions + 1)
    old, new = fields.get("old_digest"), fields.get("new_digest")
    if set(fields) != {"tag_name", "old_digest", "new_digest"} or not (
        isinstance(old, str) and _HEX64.fullmatch(old) and isinstance(new, str)
        and _HEX64.fullmatch(new)
    ):  # fmt: skip
        return "creation_record_invalid"
    if current is None or row.run_id != current.run_id or old != current.digest:
        return "repoint_history_invalid"
    return replace(
        current, digest=new, seq=row.seq, row_hash=row.row_hash, repoints=current.repoints + 1
    )


def read_creation_records(database: Database, key: AuditKey) -> CreationIndex:
    """Read every tag history, after verifying the **whole** chain under ``key``.

    Raises ``AdminRefused("chain_unverifiable")`` if any row of any kind fails verification and
    ``AdminRefused("chain_unreadable")`` if the table cannot be read.
    """
    try:
        rows = read_rows(database, key)
    except AuditChainBroken:
        raise AdminRefused("chain_unverifiable") from None
    except sqlite3.Error:
        raise AdminRefused("chain_unreadable") from None
    records: dict[str, CreationRecord | str] = {}
    for row in rows:
        if row.kind not in _HISTORY_KINDS:
            continue
        name = row.fields.get("tag_name")
        if not isinstance(name, str):
            continue  # cannot be attributed to any name; no name can rely on it
        records[name] = _apply(records.get(name), row)
    return CreationIndex(records)

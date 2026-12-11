"""The chain: append-only, HMAC-linked; any edit is found; reads refuse a broken chain (S-41, F-21).

Covers the F-21 cases offline: an edited row; a missing key; a chain recomputed without the key;
an unkeyed link; a wrong-key link; and the treatment of test kinds (verified by the same keyed
rule, reported by kind).
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.audit import (
    GENESIS_HASH,
    AuditChainBroken,
    AuditKey,
    AuditKeyMissing,
    AuditWriter,
    KindSpec,
    StringField,
    read_rows,
    verify_chain,
    verify_chain_with_key_file,
)
from martes.audit.chain import _body, _unkeyed_link  # noqa: PLC2701 - what a forger would use
from martes.obs import counter
from martes.state import Database, DataDirectory, prepare_data_directory

KEY_TEXT = "audit-key-for-unit-tests-0123456789"
OTHER_KEY_TEXT = "a-different-audit-key-9876543210"
DENIAL: dict[str, Any] = {"zone": "service", "host_or_endpoint_id": "example.org",
                          "reason_code": "blocklisted_host"}  # fmt: skip
CHANGE: dict[str, Any] = {
    "role": "embedding",
    "model_tag": "embeddinggemma-2",
    "reason_code": "digest_changed",
    "possible_disclosure": False,
    "payload_class": "paper",
}


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(directory: DataDirectory) -> Iterator[Database]:
    db = Database.open(directory)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def key() -> AuditKey:
    return AuditKey(KEY_TEXT)


@pytest.fixture
def writer(database: Database, key: AuditKey) -> AuditWriter:
    return AuditWriter(database, key)


def fill(writer: AuditWriter, n: int = 4) -> None:
    for i in range(n):
        if i % 2:
            writer.append("model_identity_changed", run_id=f"run{i}", **CHANGE)
        else:
            writer.append("egress_denied", run_id=f"run{i}", **DENIAL)


def raw(directory: DataDirectory, *statements: tuple[str, tuple[Any, ...]]) -> None:
    """Edit the database file the way an attacker with file access would (drops the guards)."""
    conn = sqlite3.connect(directory.db_path)
    try:
        conn.execute("DROP TRIGGER IF EXISTS audit_chain_no_update")
        conn.execute("DROP TRIGGER IF EXISTS audit_chain_no_delete")
        for sql, params in statements:
            conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def test_an_empty_chain_verifies_and_a_filled_one_links_to_genesis(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    head = verify_chain(database, key)
    assert (head.count, head.head_hash) == (0, GENESIS_HASH)
    fill(writer)
    rows = read_rows(database, key)
    assert [r.seq for r in rows] == [1, 2, 3, 4]
    assert rows[0].prev_hash == GENESIS_HASH
    for before, after in zip(rows, rows[1:], strict=False):
        assert after.prev_hash == before.row_hash
    head = verify_chain(database, key)
    assert (head.count, head.head_hash) == (4, rows[-1].row_hash)
    assert head.key_id == key.key_id


def test_rows_are_returned_with_their_fields_key_id_and_a_read_only_mapping(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    appended = writer.append("model_identity_changed", run_id="run9", **CHANGE)
    (row,) = read_rows(database, key)
    assert row == appended
    assert dict(row.fields) == CHANGE
    assert row.key_id == writer.key_id
    assert row.ts.endswith("Z")
    with pytest.raises(TypeError):
        row.fields["role"] = "x"  # type: ignore[index]


def test_reads_filter_by_kind_and_run(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    fill(writer)
    assert [r.seq for r in read_rows(database, key, kind="egress_denied")] == [1, 3]
    assert [r.seq for r in read_rows(database, key, run_id="run1")] == [2]
    assert read_rows(database, key, kind="egress_denied", run_id="run1") == []


def test_a_second_writer_continues_the_same_chain(database: Database, key: AuditKey) -> None:
    fill(AuditWriter(database, key), 2)
    fill(AuditWriter(database, key), 2)
    assert [r.seq for r in read_rows(database, key)] == [1, 2, 3, 4]
    verify_chain(database, key)


def test_rows_survive_reopening_the_database(directory: DataDirectory, key: AuditKey) -> None:
    first = Database.open(directory)
    fill(AuditWriter(first, key), 3)
    first.close()
    second = Database.open(directory)
    try:
        assert verify_chain(second, key).count == 3
        AuditWriter(second, key).append("egress_denied", run_id="run7", **DENIAL)
        assert verify_chain(second, key).count == 4
    finally:
        second.close()


def test_the_triggers_refuse_update_and_delete_through_a_normal_connection(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    fill(writer)
    with pytest.raises(sqlite3.DatabaseError, match="audit_chain_append_only"), \
            database.transaction() as conn:  # fmt: skip
        conn.execute("UPDATE audit_chain SET run_id = 'x' WHERE seq = 1")
    with pytest.raises(sqlite3.DatabaseError, match="audit_chain_append_only"), \
            database.transaction() as conn:  # fmt: skip
        conn.execute("DELETE FROM audit_chain WHERE seq = 2")
    assert verify_chain(database, key).count == 4


@pytest.mark.parametrize(
    ("label", "statement", "check"),
    [
        ("edited field", ("UPDATE audit_chain SET fields_json = replace(fields_json, 'service',"
                          " 'daemon') WHERE seq = 1", ()), "row_hash"),
        ("edited ts", ("UPDATE audit_chain SET ts = '2000-01-01T00:00:00.000Z' WHERE seq = 3",
                       ()), "row_hash"),
        ("edited run_id", ("UPDATE audit_chain SET run_id = 'forged' WHERE seq = 1", ()),
         "row_hash"),
        ("edited kind", ("UPDATE audit_chain SET kind = 'egress_denied' WHERE seq = 2", ()),
         "row_hash"),
        ("edited key_id", ("UPDATE audit_chain SET key_id = '0123456789abcdef' WHERE seq = 4",
                           ()), "key_id_mismatch"),
        ("edited link", ("UPDATE audit_chain SET prev_hash = ? WHERE seq = 3", ("f" * 64,)),
         "link"),
        ("deleted middle row", ("DELETE FROM audit_chain WHERE seq = 2", ()), "sequence"),
        ("garbled hash", ("UPDATE audit_chain SET row_hash = 'zz' WHERE seq = 2", ()),
         "column_shape"),
        ("non-canonical fields", ("UPDATE audit_chain SET fields_json = '{}' WHERE seq = 1", ()),
         "row_hash"),
    ],
)  # fmt: skip
def test_editing_a_chained_row_breaks_the_chain(
    writer: AuditWriter,
    database: Database,
    directory: DataDirectory,
    key: AuditKey,
    label: str,
    statement: tuple[str, tuple[Any, ...]],
    check: str,
) -> None:
    fill(writer)
    verify_chain(database, key)
    raw(directory, statement)
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, key)
    assert excinfo.value.reason_code == (
        "audit_key_mismatch" if check == "key_id_mismatch" else "audit_chain_broken"
    )
    assert excinfo.value.check == check, label


def forge(
    directory: DataDirectory,
    database: Database,
    forger: AuditKey | None,
    *,
    first: int,
    edit: str,
    own_key_id: bool = False,
) -> None:
    """Edit row ``first``'s fields, then recompute every link from there as a forger would.

    ``forger`` is the key the forger signs with (``None``: plain SHA-256, no key at all). The
    recomputed rows keep the original ``key_id`` column unless ``own_key_id`` puts the forger's.
    """
    rows = database.query("SELECT * FROM audit_chain ORDER BY seq")
    statements: list[tuple[str, tuple[Any, ...]]] = []
    prev = rows[first - 2][7] if first > 1 else GENESIS_HASH
    for row in rows[first - 1 :]:
        seq, ts, run_id, kind, key_id, fields_json = row[:6]
        if seq == first:
            fields_json = edit
        if own_key_id and forger is not None:
            key_id = forger.key_id
        body = _body(
            seq=seq, ts=ts, run_id=run_id, kind=kind, key_id=key_id, fields_json=fields_json
        )
        link = _unkeyed_link(prev, body) if forger is None else forger.link(prev, body)
        statements.append(
            (
                "UPDATE audit_chain SET fields_json = ?, key_id = ?, prev_hash = ?, row_hash = ?"
                " WHERE seq = ?",
                (fields_json, key_id, prev, link, seq),
            )
        )
        prev = link
    raw(directory, *statements)


FORGED = (
    '{"model_tag":"embeddinggemma-2","payload_class":"paper","possible_disclosure":true,'
    '"reason_code":"x","role":"embedding"}'
)


def test_an_edit_with_a_recomputed_row_hash_still_breaks_the_next_link(
    writer: AuditWriter, database: Database, directory: DataDirectory, key: AuditKey
) -> None:
    fill(writer)
    (second,) = (r for r in read_rows(database, key) if r.seq == 2)
    new_hash = key.link(
        second.prev_hash,
        _body(
            seq=2,
            ts=second.ts,
            run_id=second.run_id,
            kind=second.kind,
            key_id=second.key_id,
            fields_json=FORGED,
        ),
    )
    raw(
        directory,
        (
            "UPDATE audit_chain SET fields_json = ?, row_hash = ? WHERE seq = 2",
            (FORGED, new_hash),
        ),
    )
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, key)
    assert (excinfo.value.seq, excinfo.value.check) == (3, "link")


def test_reads_refuse_a_chain_that_does_not_verify(
    writer: AuditWriter, database: Database, directory: DataDirectory, key: AuditKey
) -> None:
    fill(writer)
    raw(directory, ("UPDATE audit_chain SET run_id = 'forged' WHERE seq = 4", ()))
    with pytest.raises(AuditChainBroken):
        read_rows(database, key)
    with pytest.raises(AuditChainBroken):  # a filter does not let an intact row through
        read_rows(database, key, kind="egress_denied", run_id="run0")


def test_append_refuses_to_extend_a_tail_whose_own_hash_is_wrong(
    writer: AuditWriter, database: Database, directory: DataDirectory
) -> None:
    fill(writer, 2)
    raw(directory, ("UPDATE audit_chain SET run_id = 'forged' WHERE seq = 2", ()))
    with pytest.raises(AuditChainBroken):
        writer.append("egress_denied", run_id="run5", **DENIAL)
    raw(directory)  # nothing further was appended
    assert database.query("SELECT count(*) FROM audit_chain") == [(2,)]


def test_a_failed_append_rolls_back_and_leaves_the_chain_intact(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    fill(writer, 2)
    with pytest.raises(RuntimeError, match="later step failed"), database.transaction():
        writer.append("egress_denied", run_id="run8", **DENIAL)  # joins the outer transaction
        raise RuntimeError("later step failed")
    assert verify_chain(database, key).count == 2


def test_concurrent_appends_keep_one_unbroken_chain(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    errors: list[BaseException] = []

    def work(n: int) -> None:
        try:
            for i in range(10):
                writer.append("egress_denied", run_id=f"t{n}x{i}", **DENIAL)
        except BaseException as exc:  # noqa: BLE001 - collected and asserted empty below
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert verify_chain(database, key).count == 40


def test_each_row_records_the_key_id_and_never_the_key(
    directory: DataDirectory, database: Database, key: AuditKey, writer: AuditWriter
) -> None:
    secret = KEY_TEXT
    fill(writer)
    rows = read_rows(database, key)
    assert {r.key_id for r in rows} == {key.key_id}
    # Every column of every row, as text, and the database file with its write-ahead log.
    dump = repr(database.query("SELECT * FROM audit_chain"))
    assert secret not in dump
    assert key.key_id in dump
    database.query("PRAGMA wal_checkpoint(PASSIVE)")
    for path in sorted(Path(directory.root).iterdir()):
        if path.is_file():
            assert secret.encode() not in path.read_bytes(), path.name


# --- the writer fails closed ---------------------------------------------------------------


def test_the_writer_refuses_to_append_without_a_key(database: Database) -> None:
    keyless = AuditWriter(database, None)
    assert keyless.key_id is None
    before = counter("audit_rows_refused_count").value(reason_code="audit_key_absent")
    with pytest.raises(AuditKeyMissing) as excinfo:
        keyless.append("egress_denied", run_id="run1", **DENIAL)
    assert excinfo.value.reason_code == "audit_key_absent"
    assert database.query("SELECT count(*) FROM audit_chain") == [(0,)]
    assert counter("audit_rows_refused_count").value(reason_code="audit_key_absent") == before + 1
    with pytest.raises(AuditKeyMissing):  # even a row that is otherwise invalid says "no key" first
        keyless.append("not_a_kind", run_id="run1")
    with pytest.raises(AuditKeyMissing):
        keyless.verify()


def test_a_writer_under_another_key_refuses_to_extend_the_chain(
    database: Database, key: AuditKey
) -> None:
    other = AuditKey(OTHER_KEY_TEXT)
    AuditWriter(database, key).append("egress_denied", run_id="run1", **DENIAL)
    with pytest.raises(AuditChainBroken) as excinfo:
        AuditWriter(database, other).append("egress_denied", run_id="run1", **DENIAL)
    assert (excinfo.value.check, excinfo.value.reason_code) == (
        "key_id_mismatch",
        "audit_key_mismatch",
    )
    assert database.query("SELECT count(*) FROM audit_chain") == [(1,)]  # no silent fork


# --- audit verify (F-21) -------------------------------------------------------------------


def test_verify_without_a_key_fails_loudly_and_reads_no_row(
    writer: AuditWriter, database: Database, directory: DataDirectory, tmp_path: Path
) -> None:
    fill(writer)
    before = counter("audit_verify_refused_count").value(reason_code="audit_key_absent")
    with pytest.raises(AuditKeyMissing):
        verify_chain(database, None)
    with pytest.raises(AuditKeyMissing):
        read_rows(database, None)
    absent = tmp_path / "keys" / "audit.key"
    with pytest.raises(AuditKeyMissing):
        verify_chain_with_key_file(database, absent, data_dir=directory.root)
    assert not absent.exists()  # verify never generates a key
    assert counter("audit_verify_refused_count").value(reason_code="audit_key_absent") == before + 3


def test_verify_with_the_key_file_verifies_the_chain(
    writer: AuditWriter, database: Database, directory: DataDirectory, tmp_path: Path
) -> None:
    from martes.audit import provision_key

    key_file = tmp_path / "keys" / "audit.key"
    provisioned = provision_key(key_file, data_dir=directory.root)
    fill(AuditWriter(database, provisioned), 3)
    head = verify_chain_with_key_file(database, key_file, data_dir=directory.root)
    assert (head.count, head.key_id) == (3, provisioned.key_id)


@pytest.mark.parametrize(
    ("signer", "check", "reason_code"),
    [
        ("plain_sha256", "unkeyed_link", "audit_link_unkeyed"),
        ("other_key_same_id", "row_hash", "audit_chain_broken"),
        ("other_key_own_id", "key_id_mismatch", "audit_key_mismatch"),
    ],
)
def test_a_chain_recomputed_without_the_key_fails_verify(
    writer: AuditWriter,
    database: Database,
    directory: DataDirectory,
    key: AuditKey,
    signer: str,
    check: str,
    reason_code: str,
) -> None:
    fill(writer)
    verify_chain(database, key)
    forger = None if signer == "plain_sha256" else AuditKey(OTHER_KEY_TEXT)
    forge(
        directory, database, forger, first=2, edit=FORGED, own_key_id=signer == "other_key_own_id"
    )
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, key)
    assert (excinfo.value.seq, excinfo.value.check, excinfo.value.reason_code) == (
        2,
        check,
        reason_code,
    )


def test_an_unkeyed_link_is_refused_with_its_own_reason_code(
    database: Database, key: AuditKey
) -> None:
    """An M0 chain (plain SHA-256 links, this key's id on every row) is refused by name."""
    AuditWriter(database, key)  # creates the table
    prev = GENESIS_HASH
    rows = []
    for seq in (1, 2):
        fields_json = (
            '{"reason_code":"blocklisted_host","zone":"service","host_or_endpoint_id":"x"}'
        )
        ts = "2026-01-01T00:00:00.000Z"
        body = _body(
            seq=seq,
            ts=ts,
            run_id="run1",
            kind="egress_denied",
            key_id=key.key_id,
            fields_json=fields_json,
        )
        link = _unkeyed_link(prev, body)
        rows.append((seq, ts, "run1", "egress_denied", key.key_id, fields_json, prev, link))
        prev = link
    with database.transaction() as conn:
        conn.execute("DROP TRIGGER audit_chain_no_update")
        for row in rows:
            conn.execute("INSERT INTO audit_chain VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row)
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, key)
    assert (excinfo.value.seq, excinfo.value.check) == (1, "unkeyed_link")
    assert excinfo.value.reason_code == "audit_link_unkeyed"
    with pytest.raises(AuditChainBroken):  # and the writer will not extend it
        AuditWriter(database, key).append("egress_denied", run_id="run3", **DENIAL)
    assert database.query("SELECT count(*) FROM audit_chain") == [(2,)]


def test_a_wrong_key_link_is_refused_with_its_own_reason_code(
    writer: AuditWriter, database: Database
) -> None:
    fill(writer)
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, AuditKey(OTHER_KEY_TEXT))
    assert (excinfo.value.seq, excinfo.value.check) == (1, "key_id_mismatch")
    assert excinfo.value.reason_code == "audit_key_mismatch"


def test_a_row_whose_key_id_is_forged_to_the_real_one_still_fails_the_keyed_hash(
    database: Database, key: AuditKey
) -> None:
    """The key id is a label, not a proof: only a link made under the key verifies."""
    other = AuditKey(OTHER_KEY_TEXT)
    fields_json = '{"host_or_endpoint_id":"x","reason_code":"y","zone":"service"}'
    ts = "2026-01-01T00:00:00.000Z"
    body = _body(
        seq=1,
        ts=ts,
        run_id="run1",
        kind="egress_denied",
        key_id=key.key_id,
        fields_json=fields_json,
    )
    AuditWriter(database, key)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO audit_chain VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (1, ts, "run1", "egress_denied", key.key_id, fields_json, GENESIS_HASH,
             other.link(GENESIS_HASH, body)),
        )  # fmt: skip
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, key)
    assert (excinfo.value.seq, excinfo.value.check) == (1, "row_hash")


# --- test kinds: the same keyed rule, reported by kind --------------------------------------

TAG_CREATED = KindSpec.of(
    "test_tag_created",
    tag_name=StringField(r"martes-test-[0-9a-z]{1,64}-[0-9a-f]+", max_length=160),
    digest=StringField(r"[0-9a-f]{64}", max_length=64),
)
TAG_FIELDS = {"tag_name": "martes-test-run1-ab12cd", "digest": "c" * 64}


def test_test_kinds_verify_by_the_keyed_rule_and_are_reported_by_kind(
    writer: AuditWriter, database: Database, directory: DataDirectory, key: AuditKey
) -> None:
    writer.register_kind_extension(TAG_CREATED)
    fill(writer, 3)
    writer.append("test_tag_created", run_id="run1", **TAG_FIELDS)
    head = verify_chain(database, key)
    assert dict(head.kind_counts) == {"egress_denied": 2, "model_identity_changed": 1,
                                      "test_tag_created": 1}  # fmt: skip
    assert dict(head.test_kind_counts) == {"test_tag_created": 1}  # outside the product registry
    forged = '{"digest":"' + "d" * 64 + '","tag_name":"martes-test-run1-ab12cd"}'
    raw(directory, ("UPDATE audit_chain SET fields_json = ? WHERE seq = 4", (forged,)))
    with pytest.raises(AuditChainBroken) as excinfo:  # no exemption: the same rule finds the edit
        verify_chain(database, key)
    assert (excinfo.value.seq, excinfo.value.check) == (4, "row_hash")


def test_a_test_kind_row_recomputed_without_the_key_fails_verify(
    writer: AuditWriter, database: Database, directory: DataDirectory, key: AuditKey
) -> None:
    writer.register_kind_extension(TAG_CREATED)
    fill(writer, 2)
    writer.append("test_tag_created", run_id="run1", **TAG_FIELDS)
    forged = '{"digest":"' + "d" * 64 + '","tag_name":"martes-test-run1-ab12cd"}'
    forge(directory, database, None, first=3, edit=forged)
    with pytest.raises(AuditChainBroken) as excinfo:
        verify_chain(database, key)
    assert (excinfo.value.seq, excinfo.value.check) == (3, "unkeyed_link")


def test_a_chain_without_test_kinds_reports_none(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    fill(writer)
    assert dict(verify_chain(database, key).test_kind_counts) == {}


# --- the M1 row kinds ----------------------------------------------------------------------


def test_a_refusal_row_holds_category_rule_ids_and_the_keyed_hash_never_the_text(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    from martes.audit import AuditRowInvalid

    text = "a request that must never reach any row or file"
    row = writer.append(
        "request_refused",
        run_id="run1",
        category="refusal.dual_use",
        rule_ids="L1-HZ-001",
        keyed_hash=key.keyed_hash(text.encode()),
    )
    assert set(row.fields) == {"category", "rule_ids", "keyed_hash"}
    assert row.key_id == key.key_id
    with pytest.raises(AuditRowInvalid):  # no field can carry the request itself
        writer.append("request_refused", run_id="run1", category="refusal.dual_use",
                      rule_ids="L1-HZ-001", keyed_hash=key.keyed_hash(b"x"), text=text)  # fmt: skip
    with pytest.raises(AuditRowInvalid):
        writer.append("request_refused", run_id="run1", category=text, rule_ids="L1-HZ-001",
                      keyed_hash=key.keyed_hash(b"x"))  # fmt: skip
    dump = repr(database.query("SELECT * FROM audit_chain"))
    assert text not in dump
    assert verify_chain(database, key).count == 1


def test_one_config_snapshot_hash_per_run(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    from martes.audit import AuditRowInvalid

    writer.append("config_snapshot", run_id="run1", config_hash="e" * 64)
    with pytest.raises(AuditRowInvalid) as excinfo:
        writer.append("config_snapshot", run_id="run1", config_hash="f" * 64)
    assert excinfo.value.reason_code == "kind_once_per_run"
    writer.append("config_snapshot", run_id="run2", config_hash="f" * 64)  # another run is fine
    assert [r.run_id for r in read_rows(database, key, kind="config_snapshot")] == ["run1", "run2"]

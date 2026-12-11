"""T36 / S1: the exported ``vocabulary_digest`` is a row re-read by key, never the tail.

``vocabulary_digest`` is the ``paper_vocabulary`` audit row's HMAC ``row_hash``. The ontology
stage runs at sequence 6 and later stages append, so that row is normally **not** the chain's
tail by the time an operator checks it. The comparator is therefore "re-read the row by key and
compare its ``row_hash``", not "compare the current head" -- a tail comparison would
false-positive on every normal run. The second test pins the honest limit: ``verify_chain``
cannot see a row removed from the tail, so the exported digest is the control that does.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from martes.audit import AuditKey, AuditWriter, read_rows, verify_chain
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory

PUBLICATION_ID = "pub_" + "a" * 32
OTHER_PUBLICATION_ID = "pub_" + "b" * 32
KEY_TEXT = "vocabulary-digest-unit-tests-0123456789"


def _database(tmp_path: Path) -> Database:
    return Database.open(prepare_data_directory(tmp_path / "data"))


def test_the_digest_is_re_read_by_key_when_the_row_is_not_the_tail(tmp_path: Path) -> None:
    database = _database(tmp_path)
    key = AuditKey(KEY_TEXT)
    audit = AuditWriter(database, key)
    try:
        with run_scope(secrets.token_hex(8)):
            exported = audit.append(
                "paper_vocabulary", publication_id=PUBLICATION_ID, term_count=3
            ).row_hash
            later = audit.append(
                "paper_vocabulary", publication_id=OTHER_PUBLICATION_ID, term_count=1
            ).row_hash
        rows = read_rows(database, key, kind="paper_vocabulary")
        # The vocabulary row is not the tail (a later row exists), and re-reading by key still
        # finds the exported row's own hash.
        assert rows[-1].row_hash == later
        assert [
            row.row_hash for row in rows if row.fields.get("publication_id") == PUBLICATION_ID
        ] == [exported]
    finally:
        database.close()


def test_a_tail_removal_keeps_verify_chain_passing_but_the_exported_digest_is_gone(
    tmp_path: Path,
) -> None:
    database = _database(tmp_path)
    key = AuditKey(KEY_TEXT)
    audit = AuditWriter(database, key)
    try:
        with run_scope(secrets.token_hex(8)):
            exported = audit.append(
                "paper_vocabulary", publication_id=PUBLICATION_ID, term_count=3
            ).row_hash
        # Simulate a tail truncation. The append-only delete trigger is dropped for this one
        # proof only: a real attacker edits the file, which no trigger can see.
        with database.transaction() as connection:
            connection.execute("DROP TRIGGER audit_chain_no_delete")
            connection.execute("DELETE FROM audit_chain")
        # ``verify_chain`` cannot see a row removed from the tail: an empty chain verifies.
        assert verify_chain(database, key).count == 0
        reread = [row.row_hash for row in read_rows(database, key, kind="paper_vocabulary")]
        assert exported not in reread  # the export names a row the chain no longer has
    finally:
        database.close()

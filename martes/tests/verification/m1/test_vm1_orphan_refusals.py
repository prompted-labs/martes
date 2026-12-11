"""S-70-h5 -- the orphan path's load-bearing refusals, re-derived by the verifier.

Independent of the builder's matrix (``tests/unit/admin/test_admin_orphan_delete.py``): these
assertions are derived from the frozen rule text (G1-a9 §A.1, §A.2) and the shipped functions'
own behaviour, not from the builder's test cases. Two refusals are load-bearing enough that the
go/no-go must own them (G1-a9 §A.5):

* **Any row of any kind blocks.** Condition 3 is "zero rows of any kind for this name". A reader
  that copied the shipped ``_HISTORY_KINDS`` filter would make a ``test_tag_deleted`` or a prior
  ``test_tag_orphan_deleted`` row invisible and permit a second delete. Each of the four tag-row
  kinds is seeded here and must block.
* **A partial or unreadable chain never reads as zero rows.** Condition 3 is all-or-nothing: an
  unparseable ``fields_json`` or an unreadable table refuses the whole decision. A reader that
  skipped a bad row, or returned the rows it managed to parse, would read as "zero rows" for a
  name it simply failed to see.

One more is re-derived because it is the correction that makes the path able to remove the very
orphan it exists for (G1-a9 §A.2(ii)): the digest anchor is ``COPY_SOURCES | DRILL_SOURCES`` read
live -- ``DRILL_SOURCES`` alone, or ``COPY_SOURCES`` alone, refuses the pin-29 orphan.

Offline only: a prepared data directory, the product's own audit writer, and the pure decision
functions. No daemon, no network.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from admin.errors import AdminRefused
from admin.guard import GUARD_PASSED, check_orphan_delete
from admin.listing import TagEntry
from admin.names import DRILL_CREATE_SOURCE
from admin.record import (
    creation_writer,
    read_chain_tag_names,
    record_creation,
    record_deletion,
    record_orphan_deletion,
    record_repoint,
)
from martes.audit import AuditKey
from martes.state import Database, DataDirectory, prepare_data_directory

RUN: str = "refuserun01"
TAG: str = f"martes-test-{RUN}-0011223344556677"
OTHER: str = "martes-test-otherrun02-8899aabbccddeeff"
DIGEST: str = "a" * 64
OTHER_DIGEST: str = "b" * 64
KEY_TEXT: str = "verifier-orphan-refusal-key-0123456789"
MANIFESTS: tuple[tuple[str, tuple[str, ...]], ...] = ((RUN, (TAG,)),)


def _entry(name: str, digest: str | None) -> TagEntry:
    return TagEntry(
        name=name,
        model=name,
        digest=digest,
        raw_digest=digest,
        remote_model=None,
        remote_host=None,
    )


def _listing_holding_the_tag(
    tag_digest: str = DIGEST, *, source_digest: str = DIGEST
) -> tuple[TagEntry, ...]:
    """A live listing whose drill source carries ``source_digest`` and the tag ``tag_digest``."""
    return (
        _entry(DRILL_CREATE_SOURCE, source_digest),
        _entry(TAG, tag_digest),
        _entry("glm-5.3-flash:cloud", OTHER_DIGEST),
    )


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


def _writer(database: Database) -> Any:
    return creation_writer(database, AuditKey(KEY_TEXT))


def _decide(
    chain_tag_names: frozenset[str],
    listing: tuple[TagEntry, ...] = _listing_holding_the_tag(),
) -> Any:
    return check_orphan_delete(
        TAG,
        manifests=MANIFESTS,
        chain_tag_names=chain_tag_names,
        listing=listing,
    )


# ------------------------------------------------------------------ condition 3a: any row blocks

_SEEDERS: dict[str, Callable[[Any], Any]] = {
    "created": lambda w: record_creation(w, run_id=RUN, tag_name=TAG, digest=DIGEST),
    "repointed": lambda w: record_repoint(
        w, run_id=RUN, tag_name=TAG, old_digest=DIGEST, new_digest=OTHER_DIGEST
    ),
    "deleted": lambda w: record_deletion(w, run_id=RUN, tag_name=TAG, digest=DIGEST),
    "orphan_deleted": lambda w: record_orphan_deletion(w, run_id=RUN, tag_name=TAG, digest=DIGEST),
}


@pytest.mark.parametrize("kind", sorted(_SEEDERS))
def test_a_row_of_any_kind_blocks_the_orphan_path(kind: str, database: Database) -> None:
    """Every tag-row kind names the tag, and the decision refuses -- no kind is filtered out."""
    _SEEDERS[kind](_writer(database))
    names = read_chain_tag_names(database)
    assert TAG in names, f"the {kind} row must be visible to the unfiltered reader"
    decision = _decide(names)
    assert decision.allowed is False
    assert decision.reason_code == "orphan_chain_rows_present"


def test_a_prior_delete_row_blocks_a_second_delete(database: Database) -> None:
    """The exact shape a `_HISTORY_KINDS` copy would hide: a deletion row for the name."""
    record_deletion(_writer(database), run_id=RUN, tag_name=TAG, digest=DIGEST)
    decision = _decide(read_chain_tag_names(database))
    assert decision.allowed is False
    assert decision.reason_code == "orphan_chain_rows_present"


def test_a_clean_chain_permits_the_orphan(database: Database) -> None:
    """The positive control: with a row for another name only, this name is permitted."""
    record_creation(_writer(database), run_id="otherrun02", tag_name=OTHER, digest=OTHER_DIGEST)
    names = read_chain_tag_names(database)
    assert names == frozenset({OTHER})
    decision = _decide(names)
    assert decision.allowed is True
    assert decision.reason_code == GUARD_PASSED


# ------------------------------------------------------------------ condition 3b: never "zero rows"


def _tamper(directory: DataDirectory, sql: str) -> None:
    """Edit the database directly, the way a partial or damaged chain would look."""
    conn = sqlite3.connect(directory.db_path)
    try:
        conn.execute("DROP TRIGGER IF EXISTS audit_chain_no_update")
        conn.execute("DROP TRIGGER IF EXISTS audit_chain_no_delete")
        conn.execute(sql)
        conn.commit()
    finally:
        conn.close()


def test_an_unparseable_row_refuses_the_whole_read_not_as_zero_rows(
    directory: DataDirectory, database: Database
) -> None:
    """One bad ``fields_json`` refuses the decision; it is never read past as "zero rows"."""
    record_creation(_writer(database), run_id="otherrun02", tag_name=OTHER, digest=OTHER_DIGEST)
    _tamper(directory, "UPDATE audit_chain SET fields_json = '{not json'")
    with pytest.raises(AdminRefused) as refused:
        read_chain_tag_names(database)
    assert refused.value.reason_code == "chain_unverifiable"


def test_an_unreadable_table_refuses_the_whole_read(
    directory: DataDirectory, database: Database
) -> None:
    """A table that cannot be read is a refusal, never an empty set that reads as zero rows."""
    record_creation(_writer(database), run_id="otherrun02", tag_name=OTHER, digest=OTHER_DIGEST)
    _tamper(directory, "DROP TABLE audit_chain")
    with pytest.raises(AdminRefused) as refused:
        read_chain_tag_names(database)
    assert refused.value.reason_code == "chain_unreadable"


# ------------------------------------------------------------------ the anchor: COPY | DRILL


def test_a_drill_source_digest_is_an_anchor() -> None:
    """The §A.2(ii) correction: the pin-29 orphan's digest is a ``DRILL_SOURCES`` digest.

    Anchored to ``COPY_SOURCES`` alone this name refuses, and the path exists to remove exactly
    this name. The drill create source must therefore be admitted from the live listing.
    """
    assert DRILL_CREATE_SOURCE == "autotrust-jev:35b"
    decision = _decide(frozenset(), listing=_listing_holding_the_tag(DIGEST))
    assert decision.allowed is True


def test_a_digest_matching_no_source_is_refused() -> None:
    """A zero-row, manifest-listed name whose digest is not a live source digest is refused."""
    decision = _decide(frozenset(), listing=_listing_holding_the_tag("f" * 64))
    assert decision.allowed is False
    assert decision.reason_code == "digest_mismatch"

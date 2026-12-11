"""The M3 state migrations: ``inbox_jobs`` 2 -> 3, ``publications`` 1/2 -> 3 (S63; SEC-C3, N-5;
V2), ``stages`` 1 -> 2 and ``stage_spend`` 1 -> 2 (V2), and ``entity_merges`` 1 -> 2 (S9h delta 1).

The inbox and publication tables gain a nullable ``doi`` and the four document-origin columns of
the ``martes.inbox/2`` and ``martes.publish/1`` contracts (``document_origin`` /
``publication_origin``, ``document_id``, ``document_statement``, ``document_authored_by``).
SQLite cannot add a CHECK or relax a NOT NULL in place, so each table is rebuilt.

**V2 adds three rebuilds and the two new vocabulary tables.** ``publications`` 2 -> 3 appends the
four persisted vocabulary stats (A3); its predecessor may be the recorded v1 (pre-S63) or v2
(``HEAD``) schema, so both are accepted and the rebuild fills the origin columns NULL only when the
source predates them. ``stages`` 1 -> 2 appends ``stage_order_version`` (a copied historical row
is version 1, keeping its seq 11) and widens the stage/seq CHECKs; ``stage_spend`` 1 -> 2 widens
its stage CHECK. Both are new tables at version 1 — ``term_occurrences`` and ``term_mappings`` —
have no predecessor and are never rebuilt. The rebuild of a table another table references still
runs inside the same FK-off window as before.

**Backup first, before any rebuild and before ``SchemaMismatch``.** ``VACUUM INTO`` writes a
consistent copy (WAL folded in) to ``<data_dir>/backup/pre-migration-<ts>.sqlite3``; a backup that
cannot be written refuses the migration rather than risk the only prior evidence. The rebuild then
runs in one transaction: create the new table, copy every row, drop the old table, rename,
re-create the index and triggers, bump the version row. After the rebuild the triggers and indexes
are asserted in ``sqlite_master``; a missing control rolls the whole transaction back.

**Foreign-key enforcement is off for the rebuild only.** ``stages`` and ``stage_spend`` reference
``publications``, so on a populated database the rebuild's ``DROP TABLE`` would otherwise fail with
``FOREIGN KEY constraint failed`` and roll back. ``PRAGMA foreign_keys`` is a no-op inside a
transaction, so ``Database.foreign_keys_disabled`` switches it off before the transaction opens and
restores it in a ``finally`` on every exit path; every copied row keeps its id, so the restored
enforcement still passes ``PRAGMA foreign_key_check`` — asserted by the migration tests, not at
runtime. One backup file covers the whole batch (one transaction, one FK-off window), and it is
left on disk.

**The ``entity_merges`` rebuild widens a CHECK.** SQLite cannot alter a CHECK in place either, so
the ``material_key`` table is rebuilt the same way: create the new table, copy every row by name,
drop, rename, re-create the review index and both table triggers, bump the version. The junction
tables (``entity_merge_sources`` / ``entity_merge_evidence``) are not rebuilt — their rows and
triggers survive untouched — but their foreign key on ``entity_merges`` is why the same FK-off
window is used.

**Placement.** ``ensure_inbox_schema``, ``ensure_publication_schema``, ``ensure_stage_schema``,
``ensure_stage_spend_schema``, ``ensure_term_occurrence_schema``, ``ensure_term_mapping_schema``
and ``ensure_entity_merge_schema`` call this module *before* ``apply_schema``. The callers already
hold the engine lock (``orchestrate/ingest.py`` opens the services under it), so the migration
never runs unlocked.

**Refusals.** A migration refuses with its own named error, ``StateMigrationRefused``, at exit 6:
an unrecognised recorded version, an unwritable backup, or a missing trigger/index. The generic
``SchemaMismatch`` path is untouched (exit 70) for every other component.

The migration emits the existing ``state_schema_applied`` log message (no new event, no new
counter): ``obs/schema/m3_events.json`` and ``obs/counters.py`` are byte-identical across S63.
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Final

from martes.obs import get_logger
from martes.obs.records import format_ts
from martes.state.database import Database
from martes.state.entity_merge_schema import (
    ENTITY_MERGE_COLUMNS,
    ENTITY_MERGES_COMPONENT,
    ENTITY_MERGES_SCHEMA_VERSION,
    entity_merge_control_ddl,
    entity_merge_table_ddl,
)
from martes.state.errors import StateMigrationRefused
from martes.state.inbox_schema import (
    DOCUMENT_ORIGIN_COLUMNS as INBOX_ORIGIN_COLUMNS,
)
from martes.state.inbox_schema import (
    INBOX_COLUMNS,
    INBOX_COMPONENT,
    INBOX_SCHEMA_VERSION,
    inbox_control_ddl,
    inbox_table_ddl,
)
from martes.state.publication_schema import (
    DOCUMENT_ORIGIN_COLUMNS as PUBLICATION_ORIGIN_COLUMNS,
)
from martes.state.publication_schema import (
    PUBLICATION_COLUMNS,
    PUBLICATIONS_COMPONENT,
    PUBLICATIONS_SCHEMA_VERSION,
    VOCABULARY_STATS_COLUMNS,
    publication_control_ddl,
    publication_table_ddl,
)
from martes.state.stage_schema import (
    STAGE_COLUMNS,
    STAGES_COMPONENT,
    STAGES_SCHEMA_VERSION,
    stage_control_ddl,
    stage_table_ddl,
)
from martes.state.stage_spend_schema import (
    STAGE_SPEND_COLUMNS,
    STAGE_SPEND_COMPONENT,
    STAGE_SPEND_SCHEMA_VERSION,
    stage_spend_control_ddl,
    stage_spend_table_ddl,
)
from martes.state.term_mapping_schema import (
    TERM_MAPPINGS_COMPONENT,
    TERM_MAPPINGS_SCHEMA_VERSION,
)
from martes.state.term_occurrence_schema import (
    TERM_OCCURRENCES_COMPONENT,
    TERM_OCCURRENCES_SCHEMA_VERSION,
)

__all__ = ["migrate_state"]

_log = get_logger("martes.state")

_BACKUP_DIR: Final = "backup"

# component -> (target version, table name). A recorded version moves to the target only when it is
# one of the component's recognised predecessors (``_PREDECESSORS``); the rest refuse.
_COMPONENTS: Final = (
    (INBOX_COMPONENT, INBOX_SCHEMA_VERSION, "inbox_job"),
    (PUBLICATIONS_COMPONENT, PUBLICATIONS_SCHEMA_VERSION, "publications"),
    (STAGES_COMPONENT, STAGES_SCHEMA_VERSION, "stages"),
    (STAGE_SPEND_COMPONENT, STAGE_SPEND_SCHEMA_VERSION, "stage_spend"),
    (TERM_OCCURRENCES_COMPONENT, TERM_OCCURRENCES_SCHEMA_VERSION, "term_occurrences"),
    (TERM_MAPPINGS_COMPONENT, TERM_MAPPINGS_SCHEMA_VERSION, "term_mappings"),
    (ENTITY_MERGES_COMPONENT, ENTITY_MERGES_SCHEMA_VERSION, "entity_merges"),
)

# The recorded versions each component's rebuild accepts. ``publications`` accepts both the pre-S63
# v1 schema and the S63 v2 schema, so a data directory at either recorded version reaches v3; the
# two new vocabulary tables have no predecessor.
_PREDECESSORS: Final = {
    INBOX_COMPONENT: frozenset({INBOX_SCHEMA_VERSION - 1}),
    PUBLICATIONS_COMPONENT: frozenset({1, PUBLICATIONS_SCHEMA_VERSION - 1}),
    STAGES_COMPONENT: frozenset({STAGES_SCHEMA_VERSION - 1}),
    STAGE_SPEND_COMPONENT: frozenset({STAGE_SPEND_SCHEMA_VERSION - 1}),
    TERM_OCCURRENCES_COMPONENT: frozenset(),
    TERM_MAPPINGS_COMPONENT: frozenset(),
    ENTITY_MERGES_COMPONENT: frozenset({ENTITY_MERGES_SCHEMA_VERSION - 1}),
}

# The controls each migrated table must carry after its rebuild.
_INBOX_CONTROLS: Final = ("inbox_job_is_kept", "inbox_job_cannot_be_deleted", "inbox_job_run")
_PUBLICATION_CONTROLS: Final = (
    "publications_identity_is_fixed",
    "publications_are_kept",
    "publications_state",
)
# The stage table's index and its primary-key autoindex; the spend table's index (it has no key).
_STAGE_CONTROLS: Final = ("stages_publication", "sqlite_autoindex_stages_1")
_STAGE_SPEND_CONTROLS: Final = ("stage_spend_publication",)
# The four ``entity_merges`` triggers and its two indexes: the review index and the primary-key
# autoindex. The junction-table triggers survive the rebuild untouched; asserting them proves the
# rebuild did not disturb the tables that reference ``entity_merges``.
_ENTITY_MERGE_CONTROLS: Final = (
    "entity_merges_provenance_is_fixed",
    "entity_merges_are_kept",
    "entity_merge_sources_are_kept",
    "entity_merge_evidence_are_kept",
    "entity_merges_review",
    "sqlite_autoindex_entity_merges_1",
)


def migrate_state(database: Database) -> None:
    """Rebuild every component a recorded version moves forward: ``inbox_jobs`` 2 -> 3,
    ``publications`` 1 or 2 -> 3, ``stages`` 1 -> 2, ``stage_spend`` 1 -> 2 and ``entity_merges``
    1 -> 2.

    Idempotent: on a database already at every target version (or with none of the tables) it is
    a no-op and takes no backup. A recorded version other than a recognised predecessor, or a
    version row whose table is gone, refuses ``schema_version_unrecognised`` before any write.
    The rebuild runs with foreign-key enforcement off for its window only (see the module
    docstring); enforcement is restored whether the rebuild commits or rolls back.
    """
    pending = _pending(database)
    if not pending:
        return
    for component, version, table_present in pending:
        if version not in _PREDECESSORS[component] or not table_present:
            raise StateMigrationRefused("schema_version_unrecognised")
    _backup(database)
    # Off outside the transaction (the pragma is a no-op inside one) and restored on every exit.
    with database.foreign_keys_disabled(), database.transaction() as conn:
        for component, version, _ in pending:
            if version is None:  # the pre-check above already refused this
                raise StateMigrationRefused("schema_version_unrecognised")
            if component == INBOX_COMPONENT:
                _rebuild_inbox(conn)
            elif component == PUBLICATIONS_COMPONENT:
                _rebuild_publications(conn, version)
            elif component == STAGES_COMPONENT:
                _rebuild_stages(conn)
            elif component == STAGE_SPEND_COMPONENT:
                _rebuild_stage_spend(conn)
            elif component == ENTITY_MERGES_COMPONENT:
                _rebuild_entity_merges(conn)
            else:
                raise StateMigrationRefused("schema_version_unrecognised")
        _assert_controls(conn, {component for component, _, _ in pending})
        _log.debug("state_schema_applied")


def _pending(database: Database) -> list[tuple[str, int | None, bool]]:
    """The components whose recorded version is not the target (and their table's presence)."""
    pending: list[tuple[str, int | None, bool]] = []
    for component, target, table in _COMPONENTS:
        row = database.query(
            "SELECT version FROM schema_versions WHERE component = ?", (component,)
        )
        table_present = bool(
            database.query(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            )
        )
        if not row:
            # No version row: a bare table is a half state (refused); no table is a fresh install.
            if table_present:
                pending.append((component, None, True))
            continue
        version = int(row[0][0])
        if version != target:
            pending.append((component, version, table_present))
    return pending


def _backup(database: Database) -> None:
    """Write ``VACUUM INTO <data_dir>/backup/pre-migration-<ts>.sqlite3`` or refuse the migration.

    ``VACUUM INTO`` is the only consistent copy that folds in the WAL; it cannot run inside a
    transaction, and the connection is autocommit, so it runs here before the rebuild begins.
    """
    listed = database.query("PRAGMA database_list")
    db_path = next((str(file) for _seq, name, file in listed if name == "main" and file), "")
    if not db_path:
        raise StateMigrationRefused("migration_backup_unwritable")
    backup_dir = Path(db_path).parent / _BACKUP_DIR
    try:
        backup_dir.mkdir(mode=0o700, exist_ok=True)
        os.chmod(backup_dir, 0o700)
        target = _unique_backup_path(backup_dir)
        database.query("VACUUM INTO ?", (str(target),))
        os.chmod(target, 0o600)
    except (OSError, sqlite3.Error):
        raise StateMigrationRefused("migration_backup_unwritable") from None


def _unique_backup_path(backup_dir: Path) -> Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    candidate = backup_dir / f"pre-migration-{stamp}.sqlite3"
    suffix = 0
    while candidate.exists():
        suffix += 1
        candidate = backup_dir / f"pre-migration-{stamp}-{suffix}.sqlite3"
    return candidate


def _copy_rows_sql(
    target: str,
    columns: tuple[str, ...],
    null_columns: tuple[str, ...],
    source: str,
) -> str:
    """Copy ``source`` into ``target`` with every ``null_columns`` entry selected as ``NULL``.

    The predecessor lacks those columns (the four origin columns of a v1 row, or the four
    vocabulary stats of any pre-v3 row), so each is selected as ``NULL``; every other column keeps
    its name and its value, in ``columns`` order. The helper can emit only ``NULL`` here, which is
    why the vocabulary stats are declared nullable and read as 0.
    """
    select = ", ".join("NULL" if column in null_columns else column for column in columns)
    # ``columns``/``null_columns`` are module constants, never input (a false S608 hit).
    return f"INSERT INTO {target} ({', '.join(columns)}) SELECT {select} FROM {source}"  # noqa: S608


def _rebuild_inbox(conn: sqlite3.Connection) -> None:
    conn.execute(inbox_table_ddl("inbox_job_v3"))
    conn.execute(_copy_rows_sql("inbox_job_v3", INBOX_COLUMNS, INBOX_ORIGIN_COLUMNS, "inbox_job"))
    conn.execute("DROP TABLE inbox_job")
    conn.execute("ALTER TABLE inbox_job_v3 RENAME TO inbox_job")
    for statement in inbox_control_ddl("inbox_job"):
        conn.execute(statement)
    conn.execute(
        "UPDATE schema_versions SET version = ?, applied_at = ? WHERE component = ?",
        (INBOX_SCHEMA_VERSION, format_ts(time.time()), INBOX_COMPONENT),
    )


def _rebuild_publications(conn: sqlite3.Connection, from_version: int) -> None:
    """Rebuild ``publications`` to v3, from the recorded v1 or v2 predecessor.

    The v2 predecessor already carries the four origin columns; the v1 predecessor does not, so
    those are filled NULL. Either way the four vocabulary stats are copied NULL and read as 0 (they
    are written only when the ontology/mapping work finishes, V7).
    """
    conn.execute(publication_table_ddl("publications_v3"))
    # NULL only the columns the source predates. A v2 source already carries the origin columns
    # (live data) and lacks only the four stats; a v1 source lacks both. Passing
    # PUBLICATION_ORIGIN_COLUMNS for a v2 source would NULL a document row and trip the
    # exactly-one-origin CHECK.
    null_columns = (
        PUBLICATION_ORIGIN_COLUMNS if from_version == 1 else ()
    ) + VOCABULARY_STATS_COLUMNS
    conn.execute(
        _copy_rows_sql("publications_v3", PUBLICATION_COLUMNS, null_columns, "publications")
    )
    conn.execute("DROP TABLE publications")
    conn.execute("ALTER TABLE publications_v3 RENAME TO publications")
    for statement in publication_control_ddl("publications"):
        conn.execute(statement)
    conn.execute(
        "UPDATE schema_versions SET version = ?, applied_at = ? WHERE component = ?",
        (PUBLICATIONS_SCHEMA_VERSION, format_ts(time.time()), PUBLICATIONS_COMPONENT),
    )


def _rebuild_stages(conn: sqlite3.Connection) -> None:
    """Rebuild ``stages`` to v2: the version column is filled ``1`` for every historical row.

    A historical row keeps its seq (``publish`` at 11) and is version 1, so it validates under the
    eleven-stage order; new rows written by ``write_stage`` carry version 2 and seq 12.
    """
    conn.execute(stage_table_ddl("stages_v2"))
    # Copy the seven historical columns only: the new `stage_order_version` is omitted so the
    # table's `DEFAULT 1` marks every historical row as version 1 (see the docstring).
    historical_columns = tuple(
        column for column in STAGE_COLUMNS if column != "stage_order_version"
    )
    conn.execute(_copy_rows_sql("stages_v2", historical_columns, (), "stages"))
    conn.execute("DROP TABLE stages")
    conn.execute("ALTER TABLE stages_v2 RENAME TO stages")
    for statement in stage_control_ddl("stages"):
        conn.execute(statement)
    conn.execute(
        "UPDATE schema_versions SET version = ?, applied_at = ? WHERE component = ?",
        (STAGES_SCHEMA_VERSION, format_ts(time.time()), STAGES_COMPONENT),
    )


def _rebuild_stage_spend(conn: sqlite3.Connection) -> None:
    """Rebuild ``stage_spend`` to v2 (only its closed stage CHECK grows; every row is copied).

    No historical row names ``ontology``, so the widened CHECK accepts every v1 row unchanged.
    """
    conn.execute(stage_spend_table_ddl("stage_spend_v2"))
    conn.execute(_copy_rows_sql("stage_spend_v2", STAGE_SPEND_COLUMNS, (), "stage_spend"))
    conn.execute("DROP TABLE stage_spend")
    conn.execute("ALTER TABLE stage_spend_v2 RENAME TO stage_spend")
    for statement in stage_spend_control_ddl("stage_spend"):
        conn.execute(statement)
    conn.execute(
        "UPDATE schema_versions SET version = ?, applied_at = ? WHERE component = ?",
        (STAGE_SPEND_SCHEMA_VERSION, format_ts(time.time()), STAGE_SPEND_COMPONENT),
    )


def _rebuild_entity_merges(conn: sqlite3.Connection) -> None:
    """Widen the ``material_key`` CHECK by rebuilding the table; every row is copied by name."""
    conn.execute(entity_merge_table_ddl("entity_merges_v2"))
    # No origin columns: every column is copied as-is (the widened CHECK accepts every v1 key).
    conn.execute(_copy_rows_sql("entity_merges_v2", ENTITY_MERGE_COLUMNS, (), "entity_merges"))
    conn.execute("DROP TABLE entity_merges")
    conn.execute("ALTER TABLE entity_merges_v2 RENAME TO entity_merges")
    for statement in entity_merge_control_ddl("entity_merges"):
        conn.execute(statement)
    conn.execute(
        "UPDATE schema_versions SET version = ?, applied_at = ? WHERE component = ?",
        (ENTITY_MERGES_SCHEMA_VERSION, format_ts(time.time()), ENTITY_MERGES_COMPONENT),
    )


def _assert_controls(conn: sqlite3.Connection, components: set[str]) -> None:
    """Assert every control the migrated tables must carry; a miss rolls the rebuild back."""
    present = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('trigger', 'index')"
        ).fetchall()
    }
    required: list[str] = []
    if INBOX_COMPONENT in components:
        required.extend(_INBOX_CONTROLS)
    if PUBLICATIONS_COMPONENT in components:
        required.extend(_PUBLICATION_CONTROLS)
    if STAGES_COMPONENT in components:
        required.extend(_STAGE_CONTROLS)
    if STAGE_SPEND_COMPONENT in components:
        required.extend(_STAGE_SPEND_CONTROLS)
    if ENTITY_MERGES_COMPONENT in components:
        required.extend(_ENTITY_MERGE_CONTROLS)
    if not set(required) <= present:
        raise StateMigrationRefused("migration_control_missing")

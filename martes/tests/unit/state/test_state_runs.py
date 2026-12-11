"""The run row (A16): at most the allowed fields, no text column, write-once moves."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from martes.audit.key import KEY_ID_LENGTH, AuditKey
from martes.contracts import QuerySpec
from martes.contracts.query_spec import (
    AskTarget,
    ElementFilter,
    FormulaSelector,
    Preference,
    PropertyRange,
    QuerySpecV2,
)
from martes.state import (
    BIND_CHECK_VALUES,
    RUN_COLUMNS,
    Database,
    RunStart,
    RunTransitionRefused,
    SchemaMismatch,
    ensure_runs,
    finish_run,
    prepare_data_directory,
    read_run,
    set_daemon_bind_check,
    set_query_spec,
    start_run,
)
from martes.state import runs as runs_module

TS = "2026-11-29T10:00:00.000Z"
END = "2026-11-29T10:00:09.500Z"
KEY = AuditKey("audit-key-for-run-row-unit-tests-0123456789")

# The run row holds at most run_id, times, mode, byte length, keyed hash with key id,
# QuerySpec, status and exit code, plus the bind-check result and nothing else.
ALLOWED_COLUMNS = {
    "run_id",
    "started_at",
    "finished_at",
    "mode",
    "request_byte_length",
    "request_keyed_hash",
    "key_id",
    "query_spec",
    "status",
    "exit_code",
    "daemon_bind_check",
}


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_runs(db)
    try:
        yield db
    finally:
        db.close()


def make_start(run_id: str = "run1", **over: Any) -> RunStart:
    values: dict[str, Any] = {
        "run_id": run_id,
        "mode": "triage",
        "started_at": TS,
        "request_byte_length": 42,
        "request_keyed_hash": KEY.keyed_hash(b"a request the row never keeps"),
        "key_id": KEY.key_id,
    }
    return RunStart(**{**values, **over})


def make_spec() -> QuerySpec:
    return QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[
            ElementFilter(symbol="O", presence="required"),
            PropertyRange(property="band_gap", minimum=3.0, unit="eV"),
        ],
        preferences=[
            Preference(
                property="dielectric_constant",
                direction="maximize",
                weight=0.6,
                missing_rule="penalize",
            )
        ],
        fuzzy_defaults=[],
        mode="triage",
    )


def make_ask_spec_v2() -> QuerySpecV2:
    """A ``/2`` ask document: the ``/1`` fields plus typed targets and an answer kind."""
    return QuerySpecV2(
        material_class="oxide_dielectric",
        hard_filters=[],
        preferences=[],
        fuzzy_defaults=[],
        mode="ask",
        ask_targets=[
            AskTarget(selector=FormulaSelector(formula="LiFePO4"), property_id="band_gap")
        ],
        answer_kind="value",
    )


def test_the_run_row_has_exactly_the_allowed_columns(database: Database) -> None:
    columns = [row[1] for row in database.query("PRAGMA table_info(runs)")]
    assert set(columns) == ALLOWED_COLUMNS
    assert tuple(columns) == RUN_COLUMNS
    # every column is a typed scalar; the one text column that is not a closed code or a hash is
    # the QuerySpec JSON, and nothing in the schema is named for request text
    assert not {"request", "request_text", "text", "prompt", "brief"} & set(columns)


def test_the_key_id_length_is_the_audit_keys() -> None:
    assert runs_module.KEY_ID_LENGTH == KEY_ID_LENGTH == len(KEY.key_id)


def test_the_start_model_refuses_a_request_text_field() -> None:
    with pytest.raises(ValidationError):
        RunStart(**{**make_start().model_dump(), "request_text": "a request"})
    for bad in (
        {"request_keyed_hash": "a request in words"},
        {"key_id": "short"},
        {"mode": "research"},
        {"started_at": "yesterday"},
        {"request_byte_length": -1},
    ):
        with pytest.raises(ValidationError):
            make_start(**bad)


def test_a_run_row_is_written_in_moves_and_read_back(database: Database) -> None:
    start_run(database, make_start())
    row = read_run(database, "run1")
    assert row is not None
    assert (row.status, row.exit_code, row.finished_at, row.query_spec) == (
        "running",
        None,
        None,
        None,
    )
    assert row.request_byte_length == 42
    assert row.key_id == KEY.key_id

    spec = make_spec()
    set_query_spec(database, "run1", spec)
    set_daemon_bind_check(database, "run1", "loopback_only")
    finish_run(database, "run1", status="complete", exit_code=0, finished_at=END)
    row = read_run(database, "run1")
    assert row is not None
    # The reader parses the /2 superset; the stored /1 document reads back as its exact V2
    # parse (FU-M4-14: the two versions are compared by value, not by class).
    assert row.query_spec == QuerySpecV2.model_validate(spec.model_dump())
    assert (row.daemon_bind_check, row.status, row.exit_code, row.finished_at) == (
        "loopback_only",
        "complete",
        0,
        END,
    )
    assert read_run(database, "nosuchrun") is None


def test_a_v1_and_a_v2_document_both_read_back(database: Database) -> None:
    """FU-M4-14: the writer stores the version it is given, and both versions read back.

    The ``/1`` half is backward compatibility; the ``/2`` half is the falsifier. ``QuerySpec``
    forbids the two extra fields, so reverting the reader to it reddens the ``/2`` half with
    ``ContractInvalid: ... extra_forbidden`` while the ``/1`` half stays green.
    """
    start_run(database, make_start("run1"))
    set_query_spec(database, "run1", make_spec())
    start_run(database, make_start("run2"))
    set_query_spec(database, "run2", make_ask_spec_v2())

    v1 = read_run(database, "run1")
    v2 = read_run(database, "run2")
    assert v1 is not None and v2 is not None

    # /1 written, /2 read: the shared fields are identical and no ask field is invented.
    assert v1.query_spec == QuerySpecV2.model_validate(make_spec().model_dump())
    assert v1.query_spec is not None
    assert (v1.query_spec.ask_targets, v1.query_spec.answer_kind) == (None, None)

    # /2 written, /2 read: the typed target and the answer kind survive the round trip.
    assert v2.query_spec == make_ask_spec_v2()
    assert v2.query_spec is not None
    assert v2.query_spec.contract_id == "martes.query_spec/2"
    assert v2.query_spec.ask_targets is not None
    assert v2.query_spec.ask_targets[0].property_id == "band_gap"
    assert v2.query_spec.ask_targets[0].selector.formula == "LiFePO4"
    assert v2.query_spec.answer_kind == "value"


def test_each_move_happens_once(database: Database) -> None:
    start_run(database, make_start())
    with pytest.raises(RunTransitionRefused) as exc:
        start_run(database, make_start())
    assert exc.value.reason_code == "run_exists"

    set_query_spec(database, "run1", make_spec())
    with pytest.raises(RunTransitionRefused) as exc:
        set_query_spec(database, "run1", make_spec())
    assert exc.value.reason_code == "field_already_set"

    set_daemon_bind_check(database, "run1", "not_observed_by_engine")
    with pytest.raises(RunTransitionRefused):
        set_daemon_bind_check(database, "run1", "loopback_only")

    finish_run(database, "run1", status="refused", exit_code=2)
    with pytest.raises(RunTransitionRefused) as exc:
        finish_run(database, "run1", status="complete", exit_code=0)
    assert exc.value.reason_code == "run_finished"
    with pytest.raises(RunTransitionRefused) as exc:
        set_daemon_bind_check(database, "run1", "no_listener")
    assert exc.value.reason_code == "run_finished"
    with pytest.raises(RunTransitionRefused) as exc:
        finish_run(database, "ghost", status="failed", exit_code=3)
    assert exc.value.reason_code == "run_unknown"


def test_a_finished_run_has_the_exit_code_that_belongs_to_its_status(database: Database) -> None:
    start_run(database, make_start())
    for status, code in (
        ("running", 0),
        ("complete", 1),
        ("partial", 0),
        ("refused", 3),
        ("failed", 2),
        ("failed", 9),
        ("failed", True),
        ("done", 0),
    ):
        with pytest.raises(ValueError):
            finish_run(database, "run1", status=status, exit_code=code)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        finish_run(database, "run1", status="complete", exit_code=0, finished_at="today")
    assert read_run(database, "run1") is not None
    finish_run(database, "run1", status="failed", exit_code=7)


def test_only_a_query_spec_and_a_closed_bind_value_are_accepted(database: Database) -> None:
    start_run(database, make_start())
    with pytest.raises(TypeError):
        set_query_spec(database, "run1", "find me an oxide with a high dielectric constant")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        set_query_spec(database, "run1", make_spec().model_dump())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        set_daemon_bind_check(database, "run1", "127.0.0.1:11434")  # type: ignore[arg-type]
    assert set(BIND_CHECK_VALUES) == {
        "loopback_only",
        "non_loopback_refused",
        "no_listener",
        "not_observed_by_engine",
    }
    row = read_run(database, "run1")
    assert row is not None
    assert row.query_spec is None
    assert row.daemon_bind_check is None


def test_the_database_itself_refuses_text_and_bad_shapes(database: Database) -> None:
    insert = (
        "INSERT INTO runs (run_id, mode, started_at, request_byte_length, request_keyed_hash,"
        " key_id, status) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    good = ("run1", "triage", TS, 1, "a" * 64, KEY.key_id, "running")
    for bad in (
        ("RUN1", *good[1:]),
        (good[0], "research", *good[2:]),
        (*good[:3], "a request", *good[4:]),  # byte length is an integer column
        (*good[:4], "a request in words", *good[5:]),
        (*good[:5], "zz", good[6]),
        (*good[:6], "complete"),  # a finished status needs an exit code
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(insert, bad)
    with database.transaction() as conn:
        conn.execute(insert, good)


def test_identity_columns_cannot_change_and_a_run_row_cannot_be_deleted(
    database: Database,
) -> None:
    start_run(database, make_start())
    for column, value in (
        ("run_id", "run2"),
        ("mode", "ask"),
        ("started_at", END),
        ("request_byte_length", 1),
        ("request_keyed_hash", "b" * 64),
        ("key_id", "f" * KEY_ID_LENGTH),
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(f"UPDATE runs SET {column} = ? WHERE run_id = 'run1'", (value,))  # noqa: S608
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM runs WHERE run_id = 'run1'")
    row = read_run(database, "run1")
    assert row is not None
    assert row.request_byte_length == 42


def test_no_request_text_reaches_the_database_files(tmp_path: Path) -> None:
    canary = "CANARY-request-text-zq7x-find-a-lead-free-ceramic"
    directory = prepare_data_directory(tmp_path / "data")
    db = Database.open(directory)
    try:
        ensure_runs(db)
        data = canary.encode()
        start_run(
            db,
            make_start(request_byte_length=len(data), request_keyed_hash=KEY.keyed_hash(data)),
        )
        set_query_spec(db, "run1", make_spec())
        finish_run(db, "run1", status="complete", exit_code=0)
    finally:
        db.close()
    for path in directory.root.iterdir():
        if path.is_file():
            assert canary.encode() not in path.read_bytes()


def test_the_schema_version_is_recorded_and_checked(database: Database) -> None:
    ensure_runs(database)  # idempotent
    rows = database.query("SELECT version FROM schema_versions WHERE component = 'runs'")
    assert rows == [(2,)]  # S-96: runs v2 admits the ingest mode; v1 data dirs are refused
    database.query("SELECT 1")
    with pytest.raises(SchemaMismatch):
        database.apply_schema("runs", 3, ())

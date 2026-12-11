"""The LLM-call ledger: the required fields only, no text column, one row per call."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from martes.state import (
    Database,
    DataDirectory,
    LlmCallRecord,
    SchemaMismatch,
    ensure_ledger,
    prepare_data_directory,
    read_llm_calls,
    record_llm_call,
)

TS = "2026-11-27T10:00:00.000Z"
SHA = "a" * 64


def chat(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "started_at": TS,
        "run_id": "run1",
        "role": "martes",
        "call_kind": "chat",
        "model_tag": "deepseek-v4.1-flash:cloud",
        "output_mode": "tool",
        "prompt_id": "martes.prompt.write_up",
        "prompt_version": "0.1.0",
        "prompt_sha256": SHA,
        "input_tokens": 120,
        "output_tokens": 40,
        "duration_ms": 812.5,
        "status": "ok",
    }
    return {**base, **over}


def embed(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "started_at": TS,
        "run_id": "run1",
        "role": "embedding",
        "call_kind": "embed",
        "model_tag": "embeddinggemma-2",
        "model_digest": "b" * 64,
        "output_mode": "embedding",
        "input_tokens": 12,
        "output_tokens": 0,
        "duration_ms": 30,
        "status": "ok",
    }
    return {**base, **over}


def decision(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "started_at": TS,
        "run_id": "run1",
        "role": "classifier",
        "call_kind": "decision",
        "model_tag": "qwen3:4b",
        "model_digest": SHA,
        "output_mode": "decision",
        "prompt_id": "martes.prompt.classifier",
        "prompt_version": "1.0.0",
        "prompt_sha256": SHA,
        "input_tokens": 17,
        "output_tokens": None,
        "duration_ms": 210.5,
        "status": "ok",
    }
    return {**base, **over}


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
def ledger(database: Database) -> Database:
    ensure_ledger(database)
    return database


def test_rows_round_trip_in_call_order(ledger: Database) -> None:
    first = record_llm_call(ledger, LlmCallRecord(**chat()))
    second = record_llm_call(ledger, LlmCallRecord(**embed()))
    third = record_llm_call(ledger, LlmCallRecord(**chat(run_id="run2")))
    assert (first, second, third) == (1, 2, 3)
    rows = read_llm_calls(ledger)
    assert [r.call_id for r in rows] == [1, 2, 3]
    assert rows[0].prompt_id == "martes.prompt.write_up"
    assert rows[0].prompt_sha256 == SHA
    assert rows[1].model_digest == "b" * 64
    assert rows[1].prompt_id is None
    assert [r.call_id for r in read_llm_calls(ledger, run_id="run1")] == [1, 2]
    assert [r.call_id for r in read_llm_calls(ledger, role="embedding")] == [2]
    assert [r.call_id for r in read_llm_calls(ledger, run_id="run1", role="martes")] == [1]
    assert read_llm_calls(ledger, run_id="nope") == []


def test_a_failed_call_still_gets_its_row(ledger: Database) -> None:
    record_llm_call(
        ledger,
        LlmCallRecord(
            **chat(
                status="failed",
                reason_code="typed_output_failed",
                input_tokens=None,
                output_tokens=None,
            )  # fmt: skip
        ),
    )
    (row,) = read_llm_calls(ledger)
    assert row.status == "failed"
    assert row.reason_code == "typed_output_failed"
    assert row.input_tokens is None


def test_the_table_has_no_column_that_can_hold_text(ledger: Database) -> None:
    columns = {r[1] for r in ledger.query("PRAGMA table_info(llm_call_ledger)")}
    assert columns == {
        "call_id", "started_at", "run_id", "role", "call_kind", "model_tag", "model_digest",
        "output_mode", "prompt_id", "prompt_version", "prompt_sha256", "input_tokens",
        "output_tokens", "duration_ms", "status", "reason_code",
    }  # fmt: skip
    for forbidden in ("prompt", "response", "text", "content", "body", "hash", "key", "request"):
        assert forbidden not in columns  # exact names; the *_sha256 column is a template digest


@pytest.mark.parametrize("field", ["prompt_text", "response", "text", "keyed_hash", "payload"])
def test_the_record_model_refuses_any_extra_field(field: str) -> None:
    with pytest.raises(ValidationError):
        LlmCallRecord(**chat(**{field: "x"}))


@pytest.mark.parametrize(
    "bad",
    [
        chat(prompt_id=None),  # a chat call records its prompt triple
        chat(prompt_version=None),
        chat(prompt_sha256=None),
        chat(output_mode="embedding"),
        chat(input_tokens=None),  # a call that returned records its token counts
        chat(status="failed"),  # a failed call carries a reason code
        chat(reason_code="x_y"),  # only a failed call does
        chat(model_tag="Bad Tag"),
        chat(prompt_sha256="XYZ"),
        chat(run_id="Run-1"),
        chat(started_at="yesterday"),
        chat(duration_ms=-1.0),
        chat(input_tokens=-1),
        chat(output_mode="free_text"),
        chat(call_kind="complete"),
        decision(output_mode="tool"),  # a decision call has the decision output mode
        decision(output_mode="native"),
        chat(output_tokens=None),  # a chat call that returned records its output count
        embed(prompt_id="martes.prompt.x", prompt_version="1", prompt_sha256=SHA),
        embed(output_mode="tool"),
        embed(model_digest="not-a-digest"),
        decision(status="failed", reason_code=None),  # a failed decision row carries a reason
    ],
)
def test_the_record_model_refuses_malformed_rows(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        LlmCallRecord(**bad)


def test_the_database_checks_back_up_the_model(ledger: Database) -> None:
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError), ledger.transaction() as conn:
        conn.execute(
            "INSERT INTO llm_call_ledger (started_at, run_id, role, call_kind, model_tag,"
            " output_mode, duration_ms, status) VALUES (?, 'r', 'martes', 'chat', 'm', 'tool',"
            " 1, 'ok')",
            (TS,),
        )  # a chat row without a prompt triple
    assert read_llm_calls(ledger) == []


def test_read_validates_the_run_id_filter(ledger: Database) -> None:
    with pytest.raises(ValueError, match="run_id"):
        read_llm_calls(ledger, run_id="Bad;Id")


def test_a_decision_row_round_trips_without_an_output_count(ledger: Database) -> None:
    record_llm_call(ledger, LlmCallRecord(**decision()))
    row = read_llm_calls(ledger, role="classifier")[0]
    assert (row.call_kind, row.output_mode, row.status) == ("decision", "decision", "ok")
    assert (row.input_tokens, row.output_tokens) == (17, None)
    assert (row.prompt_id, row.prompt_version, row.prompt_sha256) == (
        "martes.prompt.classifier", "1.0.0", SHA
    )  # fmt: skip


def test_the_v2_schema_refuses_the_seven_malformed_rows(ledger: Database) -> None:
    """The seven rows the v2 DDL was authored against (the design record), at the table."""
    import sqlite3

    # role, call_kind, output_mode, prompt_id, prompt_version, prompt_sha256, in_tok, out_tok,
    # status, reason_code
    bad = [
        ("martes", "chat", "tool", None, None, None, 1, 1, "ok", None),
        ("classifier", "decision", "decision", None, None, None, 1, None, "ok", None),
        ("classifier", "decision", "tool", "p", "1", SHA, 1, None, "ok", None),
        ("embedding", "embed", "tool", None, None, None, 1, 1, "ok", None),
        ("martes", "chat", "embedding", "p", "1", SHA, 1, 1, "ok", None),
        ("martes", "chat", "tool", "p", "1", SHA, 1, 1, "failed", None),
        ("martes", "chat", "tool", "p", "1", SHA, 1, 1, "ok", "x_y"),
    ]
    with ledger.transaction() as conn:
        for role, kind, mode, prompt_id, version, prompt_sha256, *rest in bad:
            input_tokens, output_tokens, status, reason = rest
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO llm_call_ledger (started_at, run_id, role, call_kind,"
                    " model_tag, output_mode, prompt_id, prompt_version, prompt_sha256,"
                    " input_tokens, output_tokens, duration_ms, status, reason_code)"
                    " VALUES (?, 'r', ?, ?, 'm', ?, ?, ?, ?, ?, ?, 1.0, ?, ?)",
                    (
                        TS,
                        role,
                        kind,
                        mode,
                        prompt_id,
                        version,
                        prompt_sha256,
                        input_tokens,
                        output_tokens,
                        status,
                        reason,
                    ),
                )


def test_a_decision_ok_row_accepts_reported_counts(ledger: Database) -> None:
    record_llm_call(ledger, LlmCallRecord(**decision(output_tokens=5)))
    assert read_llm_calls(ledger)[0].output_tokens == 5


def test_ensure_ledger_is_idempotent_and_versioned(database: Database) -> None:
    ensure_ledger(database)
    ensure_ledger(database)
    assert database.query("SELECT version FROM schema_versions WHERE component = ?",
                          ("llm_call_ledger",)) == [(2,)]  # fmt: skip
    database.query("SELECT 1")
    with database.transaction() as conn:
        conn.execute("UPDATE schema_versions SET version = 9 WHERE component = 'llm_call_ledger'")
    with pytest.raises(SchemaMismatch):
        ensure_ledger(database)

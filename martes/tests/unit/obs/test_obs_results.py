"""The CLI result channel ``emit_result`` (a recorded change; martes.result/1)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from martes.obs import ResultRefused, emit_result, run_scope, secret_registry
from martes.obs.results import is_credential_key
from martes.obs.schema import admitted_line_schema, validate_result_line

CANARY = "CANARY-" + uuid.uuid4().hex


@pytest.fixture
def registered_canary() -> Iterator[str]:
    registry = secret_registry()
    registry.register("MARTES_MP_KEY", CANARY)
    yield CANARY
    registry.register("MARTES_MP_KEY", "")


def _one_line(out: str) -> dict[str, Any]:
    lines = out.splitlines()
    assert len(lines) == 1
    assert validate_result_line(lines[0]) == []
    assert admitted_line_schema(lines[0]) == "martes.result/1"
    record: dict[str, Any] = json.loads(lines[0])
    return record


def test_one_valid_result_line(capsys: pytest.CaptureFixture[str]) -> None:
    emit_result(
        "config_show",
        {"mp_key_present": True, "log_level": "info", "backups": 5, "ratio": 0.5, "note": None},
    )
    captured = capsys.readouterr()
    assert captured.err == ""
    record = _one_line(captured.out)
    assert record["schema"] == "martes.result/1"
    assert record["component"] == "martes.cli"
    assert record["command"] == "config_show"
    assert record["fields"] == {
        "mp_key_present": True,
        "log_level": "info",
        "backups": 5,
        "ratio": 0.5,
        "note": None,
    }
    assert "run_id" not in record


def test_run_id_explicit_or_from_the_run_scope(capsys: pytest.CaptureFixture[str]) -> None:
    emit_result("doctor", {"ok": True}, run_id="abc1")
    assert _one_line(capsys.readouterr().out)["run_id"] == "abc1"
    with run_scope("ctx2"):
        emit_result("doctor", {"ok": True})
    assert _one_line(capsys.readouterr().out)["run_id"] == "ctx2"


def test_every_value_is_redacted(
    capsys: pytest.CaptureFixture[str], registered_canary: str
) -> None:
    emit_result(
        "doctor",
        {
            "endpoint": f"http://host.example/x?k={registered_canary}",
            "detail": f"value {registered_canary}",
            "header": "Bearer " + "z" * 20,
        },
    )
    out = capsys.readouterr().out
    assert registered_canary not in out
    assert "z" * 20 not in out
    fields = _one_line(out)["fields"]
    assert fields["detail"] == "value [redacted]"


class _RequestText(str):
    """Stands in for a request-derived wrapper: any str subclass is refused by type."""


@pytest.mark.parametrize(
    "value",
    [_RequestText(CANARY), b"bytes", [1, 2], {"nested": 1}, object()],
)
def test_non_plain_values_are_refused_and_nothing_is_written(
    capsys: pytest.CaptureFixture[str], value: object
) -> None:
    with pytest.raises(ResultRefused) as raised:
        emit_result("doctor", {"value": value})  # type: ignore[dict-item]
    assert CANARY not in str(raised.value)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "key",
    [
        "mp_key",
        "martes_mp_key",
        "logfire_token",
        "authorization",
        "x_api_key",
        "secret",
        "db_password",
        "auth_token",
        "credentials",
    ],
)
def test_credential_keys_are_refused_whatever_the_value(
    capsys: pytest.CaptureFixture[str], key: str
) -> None:
    assert is_credential_key(key)
    for value in (CANARY, True, None):
        with pytest.raises(ResultRefused, match="credential"):
            emit_result("config_show", {key: value})
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("key", ["mp_key_present", "key_id", "input_tokens", "token_count"])
def test_presence_and_count_keys_are_not_credential_keys(key: str) -> None:
    assert not is_credential_key(key)


@pytest.mark.parametrize(
    ("command", "fields"),
    [
        ("Config Show", {"ok": True}),
        ("doctor", {"Bad Key": 1}),
        ("doctor", {"text": "two\nlines"}),
        ("doctor", {"text": "x" * 1025}),
        ("doctor", {"ratio": float("nan")}),
        ("doctor", {f"k{i}": i for i in range(257)}),
    ],
)
def test_records_that_fail_the_schema_are_refused(
    capsys: pytest.CaptureFixture[str], command: str, fields: dict[str, Any]
) -> None:
    with pytest.raises(ResultRefused, match="does not validate"):
        emit_result(command, fields)
    assert capsys.readouterr().out == ""


def test_bad_run_id_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ResultRefused):
        emit_result("doctor", {"ok": True}, run_id="Not-Tag-Safe")
    assert capsys.readouterr().out == ""

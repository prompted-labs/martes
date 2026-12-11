"""The protected-key-violation audit row for every ``ConfigLocked`` at start (S-04 delta item 3).

Every refusal keeps exit 6. A written row carries the key, the layer and the reason code, never
a value; a row that cannot be written is reported in the result and, where a log sink exists,
by an ``audit_row_unwritten`` event -- never skipped silently.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cli_support import CliResult, config_support, run_cli

from martes.audit import AuditRow, read_key_file, read_rows
from martes.cli.startup import (
    ENV_MEMBER,
    VIOLATION_KIND,
    new_run_id,
    record_violation,
    violation_rows,
)
from martes.config import ConfigLocked, EnvironmentRefused
from martes.obs.context import RUN_ID_PATTERN
from martes.state import Database, acquire_engine_lock, prepare_data_directory


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    config_support.clear_registry()
    yield
    config_support.clear_registry()


def _key_file(data_dir: Path) -> Path:
    """The site's audit key file: outside the data directory, never created by the test."""
    return data_dir.parent / "secrets" / "audit.key"


def _site(data_dir: Path, profile: str = "container") -> str:
    """A site layer naming the profile, the data directory and (last) the audit key file."""
    return (
        f'[deployment]\nprofile = "{profile}"\ndata_dir = "{data_dir}"\n'
        f'[audit]\nkey_file = "{_key_file(data_dir)}"\n'
    )


def _container_env(**extra: str) -> dict[str, str]:
    env: dict[str, str] = config_support.base_environ(
        MARTES_OLLAMA_URL=config_support.CONTAINER_URL
    )
    env.update(extra)
    return env


def _rows(data_dir: Path) -> list[AuditRow]:
    """The chain-verified violation rows; none when no audit table was ever created.

    Verified under the key read from the site's key file (the one martes generated).
    """
    database = Database.open(prepare_data_directory(data_dir))
    try:
        tables = database.query(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_chain'"
        )
        if not tables:
            return []
        key = read_key_file(_key_file(data_dir), data_dir=data_dir)
        return read_rows(database, key, kind=VIOLATION_KIND)
    finally:
        database.close()


def _refusal(result: CliResult) -> dict[str, Any]:
    assert result.returncode == 6
    assert result.stderr == b""
    (record,) = result.results()
    assert record["fields"]["status"] == "refused"
    return record


def test_scientist_protected_member_writes_one_value_free_row(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(),
        site=_site(data_dir),
        scientist="[telemetry]\nconsole = true\n",
    )
    record = _refusal(result)
    assert record["fields"]["audit_row"] == "written"
    assert record["fields"]["audit_rows"] == 1
    (row,) = _rows(data_dir)
    assert dict(row.fields) == {
        "config_key": "telemetry.console",
        "layer": "scientist",
        "reason_code": "protected_key",
    }
    assert row.run_id == record["run_id"]
    events = [log["event"] for log in result.logs()]
    assert "config_refused" in events and "protected_key_violation_recorded" in events


def test_a_refused_container_start_signs_its_row_with_the_sites_key_file(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    key_file = _key_file(data_dir)
    assert not key_file.exists()
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(OLLAMA_HOST="synthetic-a"),
        site=_site(data_dir),
    )
    assert _refusal(result)["fields"]["audit_row"] == "written"
    # martes generated the key where the site said, owner-only, outside the data directory,
    # and never printed it; the chain verifies under it (read_rows inside _rows).
    assert (key_file.stat().st_mode & 0o777) == 0o600
    leaked = key_file.read_bytes().strip() in result.stdout  # a bool: no key in a failure message
    assert not leaked
    assert len(_rows(data_dir)) == 1


def test_the_retired_audit_variable_neither_signs_nor_blocks_the_row(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    weak = "short-synthetic"
    env = _container_env(OLLAMA_HOST="synthetic-a", MARTES_AUDIT_KEY=weak)
    result = run_cli(tmp_path, ["config", "show"], environ=env, site=_site(data_dir))
    assert _refusal(result)["fields"]["audit_row"] == "written"
    assert weak.encode() not in result.stdout
    assert len(_rows(data_dir)) == 1


def test_refused_environment_variable_writes_an_env_row_without_its_value(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    marker = "CANARY-" + secrets.token_hex(16)
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(OLLAMA_HOST=marker),
        site=_site(data_dir),
    )
    record = _refusal(result)
    assert record["fields"]["audit_row"] == "written"
    (row,) = _rows(data_dir)
    assert dict(row.fields) == {
        "config_key": "env.OLLAMA_HOST",
        "layer": "environment",
        "reason_code": "env_refused",
    }
    assert marker.encode() not in result.stdout
    for path in data_dir.rglob("*"):
        if path.is_file():
            assert marker.encode() not in path.read_bytes()


def test_each_refused_variable_gets_its_own_row(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    env = _container_env(OLLAMA_HOST="synthetic-a", OPENAI_API_BASE="synthetic-b")
    record = _refusal(run_cli(tmp_path, ["config", "show"], environ=env, site=_site(data_dir)))
    assert record["fields"]["audit_rows"] == 2
    keys = sorted(row.fields["config_key"] for row in _rows(data_dir))
    assert keys == ["env.OLLAMA_HOST", "env.OPENAI_API_BASE"]


def test_bare_host_refusal_writes_the_row_in_a_prepared_data_directory(tmp_path: Path) -> None:
    data_dir = tmp_path / "fresh"
    site = _site(data_dir, "bare_host") + '[models.embedding]\ntag = "x-cloud"\n'
    record = _refusal(run_cli(tmp_path, ["config", "show"], site=site))
    assert record["fields"]["reason_code"] == "remote_name_form"
    assert record["fields"]["audit_row"] == "written"
    (row,) = _rows(data_dir)
    assert row.fields["config_key"] == "models.embedding"
    assert (data_dir.stat().st_mode & 0o777) == 0o700


def test_unusable_key_file_fails_closed_and_logs_the_unwritten_row(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    key_file = _key_file(data_dir)
    key_file.parent.mkdir(mode=0o700)
    key_file.write_text("0123456789abcdef" * 4 + "\n", encoding="ascii")
    os.chmod(key_file, 0o644)  # noqa: S103 - a deliberately readable key file, to be refused
    env = _container_env(OLLAMA_HOST="synthetic-a")
    result = run_cli(tmp_path, ["config", "show"], environ=env, site=_site(data_dir))
    record = _refusal(result)
    assert record["fields"]["error_type"] == "EnvironmentRefused"
    assert record["fields"]["audit_row"] == "not_written"
    assert record["fields"]["audit_reason_code"] == "audit_key_unusable"
    unwritten = [log for log in result.logs() if log["event"] == "audit_row_unwritten"]
    assert len(unwritten) == 1
    assert unwritten[0]["level"] == "error"
    assert unwritten[0]["reason_code"] == "audit_key_unusable"
    assert _rows(data_dir) == []


def test_unsafe_data_directory_fails_closed_and_says_so(tmp_path: Path) -> None:
    data_dir = tmp_path / "open"
    data_dir.mkdir()
    os.chmod(data_dir, 0o755)  # noqa: S103 - a deliberately open directory, to be refused
    result = run_cli(
        tmp_path,
        ["config", "show"],
        environ=_container_env(OLLAMA_HOST="synthetic-a"),
        site=_site(data_dir),
    )
    record = _refusal(result)
    assert record["fields"]["audit_row"] == "not_written"
    assert record["fields"]["audit_reason_code"] == "data_dir_unavailable"
    events = [(log["event"], log.get("reason_code")) for log in result.logs()]
    assert ("audit_row_unwritten", "data_dir_unavailable") in events
    assert list(data_dir.iterdir()) == []


def test_busy_engine_fails_closed_and_says_so(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    directory = prepare_data_directory(data_dir)
    with acquire_engine_lock(directory):
        result = run_cli(
            tmp_path,
            ["config", "show"],
            environ=_container_env(OLLAMA_HOST="synthetic-a"),
            site=_site(data_dir),
        )
    record = _refusal(result)
    assert record["fields"]["audit_row"] == "not_written"
    assert record["fields"]["audit_reason_code"] == "audit_store_unavailable"
    assert _rows(data_dir) == []


def test_config_invalid_writes_no_violation_row(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    site = _site(data_dir) + 'log_level = "verbose"\n'
    record = _refusal(run_cli(tmp_path, ["config", "show"], environ=_container_env(), site=site))
    assert record["fields"]["error_type"] == "ConfigInvalid"
    assert "audit_row" not in record["fields"]
    assert _rows(data_dir) == []


def test_run_ids_fit_the_c23_pattern_and_differ() -> None:
    ids = {new_run_id() for _ in range(200)}
    assert len(ids) == 200
    for run_id in ids:
        assert len(run_id) == 26 and RUN_ID_PATTERN.fullmatch(run_id)


def test_env_rows_use_the_audit_shape_or_the_refused_member() -> None:
    error = EnvironmentRefused(("ollama_host", "OLLAMA_" + "X" * 70, "OTEL_SDK_DISABLED"))
    keys = [row["config_key"] for row in violation_rows(error)]
    assert keys == ["env.OLLAMA_HOST", "env.OTEL_SDK_DISABLED", ENV_MEMBER]
    assert {row["layer"] for row in violation_rows(error)} == {"environment"}


def test_record_violation_without_a_directory_reports_it() -> None:
    error = ConfigLocked("telemetry.console", layer="scientist", reason_code="protected_key")
    outcome = record_violation(error, credentials=None, directory=None, log=None)
    assert not outcome.written and outcome.reason_code == "data_dir_unavailable"


def test_record_violation_without_a_key_file_reports_it(tmp_path: Path) -> None:
    error = ConfigLocked("telemetry.console", layer="scientist", reason_code="protected_key")
    directory = prepare_data_directory(tmp_path / "data")
    outcome = record_violation(error, credentials=None, directory=directory, log=None)
    assert not outcome.written and outcome.reason_code == "audit_key_unusable"


def test_record_violation_appends_in_process_under_the_given_key_file(tmp_path: Path) -> None:
    error = ConfigLocked("daemon.endpoint", layer="environment", reason_code="endpoint_host")
    directory = prepare_data_directory(tmp_path / "data")
    outcome = record_violation(
        error,
        credentials=None,  # the audit key is not a credential: only the key file matters
        directory=directory,
        log=None,
        key_file=_key_file(tmp_path / "data"),
    )
    assert outcome.written and outcome.rows == 1
    (row,) = _rows(tmp_path / "data")
    assert row.run_id == outcome.run_id
    assert row.fields["config_key"] == "daemon.endpoint"

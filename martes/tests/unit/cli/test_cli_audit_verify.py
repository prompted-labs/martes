"""``martes audit verify`` (plan S-48): the keyed chain, verified through the key file.

The command verifies with ``verify_chain_with_key_file``: the key comes from ``audit.key_file``
and is never created; a missing or unusable key file is a configuration error (exit 6) raised
before any row is read; a chain that was edited does not verify. Offline, over the ``world`` of the
C-19 tests (a real store and audit chain).
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from cli_support import run_cli

from martes.audit import AuditChainBroken, AuditKeyMissing, AuditKeyUnreadable
from martes.cli import COMMANDS, audit_verify
from martes.cli.exit_codes import exit_code_for
from martes.config import LoadedConfig
from martes.state import acquire_engine_lock, prepare_data_directory


def _records(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]


def _key_file(config: LoadedConfig) -> Path:
    return Path(config.snapshot.text("audit.key_file"))


def test_the_command_is_registered_and_takes_no_argument(tmp_path: Path) -> None:
    spec = COMMANDS[("audit", "verify")]

    assert spec.handler is audit_verify.run and spec.takes_arguments is False
    result = run_cli(tmp_path, ["audit", "verify", "--archive", "x"])
    assert result.returncode == 6
    (record,) = result.results()
    assert record["command"] == "usage" and record["fields"]["reason_code"] == "argument_unknown"


def test_a_verified_chain_reports_its_rows_key_id_and_head(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    world.run()
    capsys.readouterr()

    code = audit_verify.run([], world.config)

    (record,) = _records(capsys)
    fields = record["fields"]
    assert code == 0 and record["command"] == "audit_verify"
    assert fields["status"] == "verified" and fields["audit_chain_verified"] is True
    assert fields["audit_rows"] >= 1 and fields["key_id"] == world.key.key_id
    assert fields["kind_config_snapshot"] == 1
    assert len(fields["head_hash"]) == 64


def test_an_empty_chain_verifies_with_zero_rows(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    assert audit_verify.run([], world.config) == 0

    (record,) = _records(capsys)
    assert record["fields"]["audit_rows"] == 0


def test_an_edited_row_does_not_verify(world: Any, capsys: pytest.CaptureFixture[str]) -> None:
    world.run()
    capsys.readouterr()
    directory = prepare_data_directory(world.config.data_dir)
    connection = sqlite3.connect(directory.db_path)
    try:
        connection.execute("DROP TRIGGER audit_chain_no_update")
        connection.execute("UPDATE audit_chain SET run_id = 'forged' WHERE seq = 1")
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(AuditChainBroken) as caught:
        audit_verify.run([], world.config)

    assert capsys.readouterr().out == ""  # nothing is reported verified
    assert exit_code_for(caught.value) == 70  # an integrity fault stays outside the product table


def test_a_missing_key_file_is_exit_6_before_any_row_is_read_and_is_never_created(
    world: Any,
) -> None:
    world.run()
    key_file = _key_file(world.config)
    key_file.unlink()

    with pytest.raises(AuditKeyMissing) as caught:
        audit_verify.run([], world.config)

    assert exit_code_for(caught.value) == 6
    assert not key_file.exists()


def test_an_unusable_key_file_is_exit_6(world: Any) -> None:
    world.run()
    os.chmod(_key_file(world.config), 0o644)  # noqa: S103 - a deliberately open key file

    with pytest.raises(AuditKeyUnreadable) as caught:
        audit_verify.run([], world.config)

    assert exit_code_for(caught.value) == 6


def test_the_command_waits_on_a_held_engine_lock_instead_of_failing(world: Any) -> None:
    """The lock is taken without a wait bound (the CLI queues): a held lock is waited on, which
    this test proves by releasing it from another thread while the command waits."""
    import threading

    directory = prepare_data_directory(world.config.data_dir)
    lock = acquire_engine_lock(directory)
    releaser = threading.Timer(0.3, lock.release)
    releaser.start()
    try:
        assert audit_verify.run([], world.config) == 0
    finally:
        releaser.join()

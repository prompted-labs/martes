"""The data-directory lock: exclusive, non-blocking by default, released on exit or crash."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from martes.obs import counter
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.state import (
    DataDirectory,
    DataDirectoryUnsafe,
    EngineBusy,
    acquire_engine_lock,
    prepare_data_directory,
)


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


def test_a_second_acquire_fails_at_once_with_engine_busy(directory: DataDirectory) -> None:
    before = counter("engine_busy_count").total()
    with acquire_engine_lock(directory) as first:
        assert first.held
        with pytest.raises(EngineBusy) as excinfo:
            acquire_engine_lock(directory)
        assert excinfo.value.reason_code == "engine_busy"
    assert not first.held
    assert counter("engine_busy_count").total() == before + 1


def test_release_frees_the_lock_and_is_idempotent(directory: DataDirectory) -> None:
    lock = acquire_engine_lock(directory)
    lock.release()
    lock.release()
    with acquire_engine_lock(directory):
        pass


def test_the_lock_file_is_private(directory: DataDirectory) -> None:
    with acquire_engine_lock(directory):
        assert directory.lock_path.stat().st_mode & 0o777 == 0o600


def test_wait_seconds_queues_behind_the_holder(directory: DataDirectory) -> None:
    holder = acquire_engine_lock(directory)
    threading.Timer(0.3, holder.release).start()
    started = time.monotonic()
    with acquire_engine_lock(directory, wait_seconds=5.0) as queued:
        elapsed = time.monotonic() - started
        assert 0.2 <= elapsed < 4.0
        assert queued.waited_ms >= 200


def test_wait_seconds_gives_up_when_the_holder_stays(directory: DataDirectory) -> None:
    with acquire_engine_lock(directory):
        started = time.monotonic()
        with pytest.raises(EngineBusy):
            acquire_engine_lock(directory, wait_seconds=0.3)
        assert 0.25 <= time.monotonic() - started < 3.0


def test_negative_wait_is_a_programming_error(directory: DataDirectory) -> None:
    with pytest.raises(ValueError, match="negative"):
        acquire_engine_lock(directory, wait_seconds=-1)


def test_another_process_cannot_take_the_lock_and_a_crash_releases_it(
    directory: DataDirectory, tmp_path: Path
) -> None:
    child_code = textwrap.dedent(
        """
        import sys
        from pathlib import Path
        sys.path.insert(0, sys.argv[2])
        from martes.state import DataDirectory, EngineBusy, acquire_engine_lock

        directory = DataDirectory(root=Path(sys.argv[1]))
        try:
            acquire_engine_lock(directory)
        except EngineBusy:
            sys.exit(5)
        sys.exit(0)
        """
    )
    src = str(Path(__file__).resolve().parents[3] / "src")

    def run_child() -> int:
        return subprocess.run(  # noqa: S603 - fixed argv: this interpreter and a literal script
            [sys.executable, "-I", "-c", child_code, str(directory.root), src],
            check=False,
            timeout=60,
        ).returncode

    with acquire_engine_lock(directory):
        assert run_child() == 5
    assert run_child() == 0  # the child exited holding the lock; the kernel freed it


def test_a_planted_symlink_lock_file_is_refused(directory: DataDirectory, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("")
    directory.lock_path.symlink_to(target)
    with pytest.raises(DataDirectoryUnsafe) as excinfo:
        acquire_engine_lock(directory)
    assert excinfo.value.reason_code == "data_file_unsafe"


def test_lock_events_are_valid_log_lines(
    directory: DataDirectory, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="martes.state"):
        with acquire_engine_lock(directory):
            with pytest.raises(EngineBusy):
                acquire_engine_lock(directory)
    parsed = [json.loads(MartesFormatter().format(r)) for r in caplog.records]
    for line in parsed:
        assert validate_log_record(line) == [], line
    assert [(p["event"], p["level"]) for p in parsed] == [
        ("engine_lock_acquired", "info"),
        ("engine_busy", "error"),
    ]
    assert parsed[1]["error_type"] == "EngineBusy"
    assert parsed[1]["reason_code"] == "engine_busy"
    assert isinstance(parsed[0]["duration_ms"], int | float)
    assert str(directory.root) not in json.dumps(parsed)

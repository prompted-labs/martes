"""Handler ownership (PO-R3-07): the root handler, the excepthooks, the sinks; F-30 log shape.

Each case runs in a fresh child interpreter that installs C-23 and then exercises one or more
emission paths with a canary inside the would-be text. The parent asserts on raw fd 1 and fd 2
bytes: every line validates against ``martes.log/1`` and no canary byte appears anywhere.
"""

from __future__ import annotations

import json
import os
import stat
import uuid
from pathlib import Path

from obs_child import ChildResult, run_python

from martes.obs.schema import load_decision, validate_log_line

CANARY = "CANARY-" + uuid.uuid4().hex


def _assert_clean(result: ChildResult, *, stderr_empty: bool = True) -> list[dict[str, object]]:
    assert CANARY.encode() not in result.stdout
    assert CANARY.encode() not in result.stderr
    if stderr_empty:
        assert result.stderr == b""
    records = []
    for line in result.stdout_lines():
        assert validate_log_line(line) == [], line
        records.append(json.loads(line))
    return records


def _events(records: list[dict[str, object]]) -> list[object]:
    return [r["event"] for r in records]


def test_f30_every_emission_path_writes_only_valid_lines() -> None:
    result = run_python(
        f"""
        import asyncio, gc, logging, threading, warnings
        from martes.obs import (
            counter, get_logger, install_logging, new_event_loop, run_scope, secret_registry,
            span, stage,
        )
        install_logging(deployment="container", level="debug")
        secret_registry().register("MARTES_MP_KEY", "{CANARY}")
        log = get_logger("martes.f30")
        log.debug("engine_lock_acquired")
        log.info(
            "state_schema_applied",
            path="/v1/chat/completions",
            model_tag="glm-5.3-flash:cloud",
        )
        log.warning("llm_request_retried", reason_code="retrying")
        log.error("typed_output_failed", error_type="ValueError", reason_code="bad_input")
        log.info("report_not_written", error_message="{CANARY}", reason_code="x")
        log.info("evidence_source_failed", note="{CANARY}")
        log.exception_event("audit_row_refused", ValueError("{CANARY}"), reason_code="caught_error")
        log.info("not_a_registered_event")
        logging.getLogger("httpx").info("GET https://h/x?k={CANARY}")
        logging.getLogger("pydantic_ai").warning("%s", "{CANARY}")
        logging.getLogger("third.party").error("boom {CANARY}")
        try:
            raise KeyError("{CANARY}")
        except KeyError:
            logging.getLogger("third.party").exception("failed {CANARY}")
        logging.warning("root logger {CANARY}")
        warnings.warn("{CANARY}")
        with run_scope("f30run"):
            with stage("fetch"):
                log.info("engine_busy")
            try:
                with stage("explode"):
                    raise RuntimeError("{CANARY}")
            except RuntimeError:
                pass
        async def boom():
            raise ValueError("{CANARY}")
        async def main():
            asyncio.get_running_loop().create_task(boom())
            await asyncio.sleep(0.01)
        asyncio.run(main(), loop_factory=new_event_loop)
        gc.collect()
        t = threading.Thread(target=lambda: 1 / 0)
        t.start(); t.join()
        class Unraisable:
            def __del__(self):
                raise OSError("{CANARY}")
        Unraisable()
        gc.collect()
        raise RuntimeError("{CANARY}")
        """
    )
    assert result.returncode == 1
    records = _assert_clean(result)
    events = _events(records)
    for expected in (
        "engine_lock_acquired",
        "state_schema_applied",
        "llm_request_retried",
        "typed_output_failed",
        "log_record_invalid",
        "audit_row_refused",
        "library_log_record",
        "python_warning",
        "stage_started",
        "engine_busy",
        "stage_finished",
        "stage_failed",
        "thread_uncaught_exception",
        "unraisable_exception",
        "uncaught_exception",
    ):
        assert expected in events, expected
    # httpx, pydantic_ai, two from third.party, the root logger; asyncio's own debug lines too.
    assert events.count("library_log_record") >= 5
    # S-31i (SEC-03): error_message is not a martes.log/1 field, so the leaky line is replaced by
    # the fixed fallback and never written; the secret reaches no record.
    assert "report_not_written" not in events
    assert "log_record_invalid" in events
    # S-05: the event set is closed. A name that is in no registry and in no base member is
    # refused and re-emitted as the fixed fallback line, so a typo'd event is never written.
    assert "not_a_registered_event" not in events
    # asyncio: a never-retrieved task exception reaches the loop's handler at task teardown.
    assert "asyncio_unhandled_exception" in events
    assert records[-1]["event"] == "uncaught_exception"
    in_stage = next(r for r in records if r["event"] == "engine_busy")
    assert in_stage["run_id"] == "f30run"
    assert in_stage["stage"] == "fetch"


def test_excepthook_canary_emits_one_reduced_line() -> None:
    result = run_python(
        f"""
        from martes.obs import install_logging
        install_logging(deployment="container")
        raise RuntimeError("{CANARY}")
        """
    )
    assert result.returncode == 1
    records = _assert_clean(result)
    assert records == [
        {
            "ts": records[0]["ts"],
            "level": "error",
            "component": "martes.obs",
            "event": "uncaught_exception",
            "schema": "martes.log/1",
            "error_type": "RuntimeError",
            "reason_code": "uncaught_exception",
        }
    ]


def test_excepthook_uses_the_exceptions_own_reason_code() -> None:
    result = run_python(
        f"""
        from martes.obs import install_logging, run_scope
        install_logging(deployment="container")
        class EgressDenied(Exception):
            reason_code = "refused_address"
        with run_scope("r1"):
            raise EgressDenied("{CANARY}")
        """
    )
    (record,) = _assert_clean(result)
    assert record["error_type"] == "EgressDenied"
    assert record["reason_code"] == "refused_address"


def test_keyboard_interrupt_is_reported_without_a_traceback() -> None:
    result = run_python(
        """
        from martes.obs import install_logging
        install_logging(deployment="container")
        raise KeyboardInterrupt
        """
    )
    (record,) = _assert_clean(result)
    assert record["reason_code"] == "interrupted"


def test_thread_system_exit_is_silent_like_the_stdlib() -> None:
    result = run_python(
        """
        import sys, threading
        from martes.obs import install_logging
        install_logging(deployment="container")
        t = threading.Thread(target=lambda: sys.exit(3)); t.start(); t.join()
        """
    )
    assert result.returncode == 0
    assert _assert_clean(result) == []


def test_previous_root_handlers_are_removed() -> None:
    result = run_python(
        f"""
        import logging, sys
        logging.basicConfig(stream=sys.stderr, level=logging.INFO)
        from martes.obs import install_logging
        install_logging(deployment="container")
        logging.getLogger("lib").warning("{CANARY}")
        """
    )
    (record,) = _assert_clean(result)
    assert record["event"] == "library_log_record"


def test_default_level_is_info_so_debug_is_off() -> None:
    result = run_python(
        """
        from martes.obs import get_logger, install_logging
        install_logging(deployment="container")
        get_logger("martes.x").debug("doctor_started")
        get_logger("martes.x").info("doctor_finished")
        """
    )
    assert _events(_assert_clean(result)) == ["doctor_finished"]


def test_bare_host_sink_is_a_capped_rotating_file_mode_0600(data_dir: Path) -> None:
    result = run_python(
        f"""
        import sys
        from pathlib import Path
        from martes.obs import get_logger, install_logging
        install_logging(deployment="bare_host", data_dir=Path(sys.argv[1]),
                        max_bytes=2000, backups=2)
        log = get_logger("martes.sink")
        for i in range(200):
            log.info("filler_event", path="/v1/chat/completions")
        raise RuntimeError("{CANARY}")
        """,
        args=[str(data_dir)],
    )
    assert result.returncode == 1
    # On the bare host nothing is written to stdout or stderr: the sink is the file.
    assert result.stdout == b""
    assert result.stderr == b""
    log_dir = data_dir / "obs" / "logs"
    assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((data_dir / "obs").stat().st_mode) == 0o700
    files = sorted(p.name for p in log_dir.iterdir())
    assert files == ["martes.log", "martes.log.1", "martes.log.2"]
    lines: list[bytes] = []
    for name in files:
        path = log_dir / name
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert path.stat().st_size <= 2000
        content = path.read_bytes()
        assert CANARY.encode() not in content
        lines.extend(line for line in content.split(b"\n") if line)
    for line in lines:
        assert validate_log_line(line) == []
    current = (log_dir / "martes.log").read_bytes().split(b"\n")
    assert b'"event":"uncaught_exception"' in current[-2]


def test_bare_host_sink_requires_an_existing_data_dir(tmp_path: Path) -> None:
    result = run_python(
        """
        import sys
        from pathlib import Path
        from martes.obs import install_logging
        try:
            install_logging(deployment="bare_host", data_dir=Path(sys.argv[1]))
        except FileNotFoundError:
            sys.exit(0)
        sys.exit(9)
        """,
        args=[str(tmp_path / "missing")],
    )
    assert result.returncode == 0


def test_bare_host_sink_refuses_an_uncapped_file(data_dir: Path) -> None:
    result = run_python(
        """
        import sys
        from pathlib import Path
        from martes.obs import install_logging
        try:
            install_logging(deployment="bare_host", data_dir=Path(sys.argv[1]), max_bytes=0)
        except ValueError:
            sys.exit(0)
        sys.exit(9)
        """,
        args=[str(data_dir)],
    )
    assert result.returncode == 0
    assert not (data_dir / "obs").exists() or not any((data_dir / "obs").iterdir())


def test_log_dir_symlink_is_refused(data_dir: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, data_dir / "obs")
    result = run_python(
        """
        import sys
        from pathlib import Path
        from martes.obs import install_logging
        try:
            install_logging(deployment="bare_host", data_dir=Path(sys.argv[1]))
        except PermissionError:
            sys.exit(0)
        sys.exit(9)
        """,
        args=[str(data_dir)],
    )
    assert result.returncode == 0
    assert list(elsewhere.iterdir()) == []


def test_the_bare_host_path_and_modes_come_from_the_rotation_data(data_dir: Path) -> None:
    from martes.obs import log_file_path

    rule = load_decision("log_rotation")["bare_host_file"]
    assert log_file_path(data_dir) == data_dir / rule["relative_path"]
    assert (rule["dir_mode"], rule["file_mode"]) == ("0700", "0600")

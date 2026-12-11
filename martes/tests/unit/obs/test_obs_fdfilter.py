"""The fd-level filter ``python -m martes.obs.fdfilter`` (SEC-R4-04 (a) and (c), engine part).

The child commands write canaries straight to fd 1 and fd 2 with ``os.write`` (as native code
would), print Python tracebacks, and write valid ``martes.log/1`` lines. Only the valid lines
survive; every drop is reported as a reason-coded line that carries none of the dropped bytes.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
import uuid

import pytest
from obs_child import ChildResult, child_env, run_filtered

from martes.obs.fdfilter import MAX_LINE_BYTES, FdFilter
from martes.obs.redaction import SecretRegistry
from martes.obs.schema import admitted_line_schema, validate_log_line, validate_result_line

CANARY = "CANARY-" + uuid.uuid4().hex
VALID = (
    '{"ts":"2026-11-27T12:00:00.000Z","level":"info","component":"martes.engine",'
    '"event":"engine_started","schema":"martes.log/1"}'
)


def _records(stream: bytes) -> list[dict[str, object]]:
    lines = [line for line in stream.split(b"\n") if line]
    for line in lines:
        assert validate_log_line(line) == [], line
    return [json.loads(line) for line in lines]


def _admitted(stream: bytes) -> list[dict[str, object]]:
    """Lines of either admitted format (martes.log/1 or martes.result/1)."""
    lines = [line for line in stream.split(b"\n") if line]
    for line in lines:
        assert admitted_line_schema(line) is not None, line
    return [json.loads(line) for line in lines]


def _assert_no_canary(result: ChildResult) -> None:
    assert CANARY.encode() not in result.stdout
    assert CANARY.encode() not in result.stderr


def test_native_write_to_fd2_is_dropped() -> None:
    result = run_filtered(f"import os; os.write(2, b'{CANARY} native stderr\\n')")
    assert result.returncode == 0
    _assert_no_canary(result)
    assert _records(result.stdout) == []
    (notice,) = _records(result.stderr)
    assert notice["event"] == "fd_filter_stderr_dropped"
    assert notice["reason_code"] == "non_conforming_line"
    assert notice["level"] == "warning"


def test_native_write_to_fd1_is_dropped_and_valid_lines_pass_verbatim() -> None:
    result = run_filtered(
        f"""
        import os
        os.write(1, b'{CANARY} native stdout\\n')
        os.write(1, {VALID!r}.encode() + b'\\n')
        os.write(1, b'{CANARY} again\\n')
        os.write(1, b'{CANARY} and again\\n')
        """
    )
    _assert_no_canary(result)
    records = _records(result.stdout)
    assert [r["event"] for r in records] == [
        "fd_filter_stdout_dropped",
        "engine_started",
        "fd_filter_stdout_dropped",  # one notice per run of consecutive drops
    ]
    assert VALID.encode() + b"\n" in result.stdout
    assert result.stderr == b""


def test_uncaught_exception_traceback_without_c23_is_dropped() -> None:
    result = run_filtered(f"raise RuntimeError('{CANARY}')")
    assert result.returncode == 1
    _assert_no_canary(result)
    assert [r["reason_code"] for r in _records(result.stderr)] == ["non_conforming_line"]


def test_uncaught_exception_with_c23_installed_passes_as_one_reduced_line() -> None:
    result = run_filtered(
        f"""
        import os
        from martes.obs import install_logging
        install_logging(deployment="container")
        os.write(2, b'{CANARY} from native code\\n')
        raise RuntimeError('{CANARY}')
        """
    )
    assert result.returncode == 1
    _assert_no_canary(result)
    (line,) = _records(result.stdout)
    assert line["event"] == "uncaught_exception"
    assert line["error_type"] == "RuntimeError"
    assert [r["event"] for r in _records(result.stderr)] == ["fd_filter_stderr_dropped"]


def test_a_valid_line_carrying_a_registered_secret_is_dropped() -> None:
    leaky = VALID.replace("engine_started", "x").replace(
        '"schema"', f'"path":"/x/{CANARY}","schema"'
    )
    assert validate_log_line(leaky) == []
    result = run_filtered(
        f"import os; os.write(1, {leaky!r}.encode() + b'\\n')",
        env={"MARTES_MP_KEY": CANARY},
    )
    _assert_no_canary(result)
    (notice,) = _records(result.stdout)
    assert notice["reason_code"] == "registered_value_in_line"


def test_oversize_and_partial_lines() -> None:
    result = run_filtered(
        f"""
        import os
        os.write(1, b'{CANARY}' + b'x' * ({MAX_LINE_BYTES} * 3) + b'\\n')
        os.write(1, {VALID!r}.encode() + b'\\n')
        os.write(1, {VALID!r}.encode())
        """
    )
    _assert_no_canary(result)
    records = _records(result.stdout)
    assert [r.get("reason_code", r["event"]) for r in records] == [
        "oversize_line",
        "engine_started",
        "engine_started",  # the final line without a newline is still judged, then passed
    ]


def test_exit_status_is_propagated() -> None:
    assert run_filtered("import sys; sys.exit(3)").returncode == 3
    killed = run_filtered("import os, signal; os.kill(os.getpid(), signal.SIGKILL)")
    assert killed.returncode == 128 + signal.SIGKILL


def test_no_command_is_a_usage_error_record() -> None:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "martes.obs.fdfilter", "--"],
        env=child_env(),
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 64
    (record,) = _records(completed.stdout)
    assert record["event"] == "fd_filter_usage_error"
    assert completed.stderr == b""


def test_unspawnable_command_is_a_record_and_127() -> None:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "martes.obs.fdfilter", "--", f"/nonexistent/{CANARY}"],
        env=child_env(),
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 127
    assert CANARY.encode() not in completed.stdout + completed.stderr
    (record,) = _records(completed.stdout)
    assert record["event"] == "fd_filter_spawn_failed"
    assert completed.stderr == b""


def test_sigterm_is_forwarded_to_the_command() -> None:
    child_code = f"""
import os, signal, sys, time
def on_term(signum, frame):
    os.write(1, {VALID!r}.replace("engine_started", "engine_stopping").encode() + b"\\n")
    sys.exit(0)
signal.signal(signal.SIGTERM, on_term)
os.write(1, {VALID!r}.encode() + b"\\n")
time.sleep(30)
"""
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "martes.obs.fdfilter", "--", sys.executable, "-c", child_code],
        env=child_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    first = proc.stdout.readline()
    assert b"engine_started" in first
    proc.send_signal(signal.SIGTERM)
    out, err = proc.communicate(timeout=30)
    assert proc.returncode == 0
    assert [r["event"] for r in _records(out)] == ["engine_stopping"]
    assert err == b""


# --- the FdFilter engine in process, over real pipes ------------------------------------


def _pump(data: bytes, registry: SecretRegistry | None = None) -> tuple[bytes, bytes]:
    src_r, src_w = os.pipe()
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    flt = FdFilter(registry or SecretRegistry(), stdout_fd=out_w, stderr_fd=err_w)
    collected: dict[str, bytes] = {}

    def drain(name: str, fd: int) -> None:
        chunks = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
        collected[name] = b"".join(chunks)

    readers = [
        threading.Thread(target=drain, args=("out", out_r)),
        threading.Thread(target=drain, args=("err", err_r)),
    ]
    for reader in readers:
        reader.start()

    def feed() -> None:
        os.write(src_w, data)
        os.close(src_w)

    writer = threading.Thread(target=feed)
    writer.start()
    flt.pump(src_r, "stdout")
    writer.join()
    os.close(src_r)
    os.close(out_w)
    os.close(err_w)
    for reader in readers:
        reader.join()
    os.close(out_r)
    os.close(err_r)
    return collected["out"], collected["err"]


@pytest.mark.parametrize(
    "junk",
    [
        b"",
        b"plain text",
        b"{}",
        b'{"event":"x"}',
        b"\xff\xfe not utf-8",
        b"[1, 2, 3]",
        VALID.encode()[:-1],
        VALID.replace("martes.log/1", "martes.log/2").encode(),
    ],
)
def test_pump_drops_anything_that_is_not_a_valid_record(junk: bytes) -> None:
    out, err = _pump(junk + b"\n" + VALID.encode() + b"\n")
    records = _records(out)
    assert [r["event"] for r in records] == ["fd_filter_stdout_dropped", "engine_started"]
    assert out.endswith(VALID.encode() + b"\n")
    assert err == b""


def test_pump_handles_lines_split_across_reads() -> None:
    src_r, src_w = os.pipe()
    out_r, out_w = os.pipe()
    flt = FdFilter(SecretRegistry(), stdout_fd=out_w, stderr_fd=out_w)
    encoded = VALID.encode() + b"\n"

    def write_slowly() -> None:
        for i in range(0, len(encoded), 7):
            os.write(src_w, encoded[i : i + 7])
            time.sleep(0.001)
        os.close(src_w)

    writer = threading.Thread(target=write_slowly)
    writer.start()
    flt.pump(src_r, "stdout")
    writer.join()
    os.close(src_r)
    os.close(out_w)
    assert os.read(out_r, 65536) == encoded
    os.close(out_r)


# --- the second admitted format: martes.result/1 (a recorded change) ----------

RESULT = (
    '{"schema":"martes.result/1","ts":"2026-11-27T12:00:00.000Z","component":"martes.cli",'
    '"command":"doctor","fields":{"ok":true}}'
)


def test_a_native_canary_fails_both_formats_and_is_dropped() -> None:
    canary_line = f"{CANARY} native".encode()
    assert admitted_line_schema(canary_line) is None
    assert validate_result_line(canary_line) != []
    result = run_filtered(
        f"""
        import os
        os.write(1, b'{CANARY} native stdout\\n')
        os.write(2, b'{CANARY} native stderr\\n')
        os.write(1, b'{{"schema":"martes.result/1","command":"{CANARY}"}}\\n')
        """
    )
    _assert_no_canary(result)
    assert [r["event"] for r in _records(result.stdout)] == ["fd_filter_stdout_dropped"]
    assert [r["event"] for r in _records(result.stderr)] == ["fd_filter_stderr_dropped"]


def test_an_emitted_result_line_survives_the_filter_verbatim() -> None:
    result = run_filtered(
        f"""
        from martes.obs import emit_result, install_logging
        install_logging(deployment="container")
        emit_result("config_show", {{"mp_key_present": True, "log_level": "info"}})
        import os
        os.write(1, b'{CANARY} stray\\n')
        emit_result("doctor", {{"ok": True}}, run_id="r1")
        """
    )
    assert result.returncode == 0
    _assert_no_canary(result)
    records = _admitted(result.stdout)
    assert [r.get("command", r.get("event")) for r in records] == [
        "config_show",
        "fd_filter_stdout_dropped",
        "doctor",
    ]
    assert records[0]["fields"] == {"mp_key_present": True, "log_level": "info"}
    assert result.stderr == b""


def test_a_valid_result_line_holding_a_registered_secret_is_dropped() -> None:
    leaky = RESULT.replace('{"ok":true}', f'{{"detail":"{CANARY}"}}')
    assert admitted_line_schema(leaky) == "martes.result/1"
    result = run_filtered(
        f"import os; os.write(1, {leaky!r}.encode() + b'\\n')",
        env={"MARTES_MP_KEY": CANARY},
    )
    _assert_no_canary(result)
    (notice,) = _records(result.stdout)
    assert notice["reason_code"] == "registered_value_in_line"


def test_pump_admits_a_result_line() -> None:
    out, err = _pump(RESULT.encode() + b"\n")
    assert out == RESULT.encode() + b"\n"
    assert err == b""

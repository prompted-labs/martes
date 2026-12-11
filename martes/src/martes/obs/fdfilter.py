"""The fd-level filter: ``python -m martes.obs.fdfilter -- <command> [args...]`` (SEC-R4-04 (a)).

A container entrypoint runs its command under this filter. The command's fd 1 and fd 2 are
pipes the filter reads; a line survives, on the same stream, only if the schema package's
admission rule accepts it (a valid ``martes.log/1`` or ``martes.result/1`` line,
``admitted_line_schema``) and it contains no registered secret value. Everything else, including
native writes (``os.write(2, ...)``, a Rust panic, a C library's diagnostics) and Python's own
traceback printing, is dropped. Each run of consecutive dropped lines on a stream is reported
once, as one ``fd_filter_stdout_dropped`` / ``fd_filter_stderr_dropped`` warning line that
carries a reason code and nothing of the dropped bytes.

The filter forwards termination signals to the command and exits with its exit status
(128 + N when the command died of signal N). Its own diagnostics are ``martes.log/1`` lines.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Sequence
from types import FrameType, TracebackType
from typing import Any, Final

from martes.obs.records import error_type_name, format_ts, to_line
from martes.obs.redaction import SecretRegistry
from martes.obs.schema import LOG_SCHEMA_NAME, admitted_line_schema, validate_log_record

__all__ = ["MAX_LINE_BYTES", "FdFilter", "main"]

MAX_LINE_BYTES: Final = 64 * 1024
_READ_CHUNK: Final = 64 * 1024
_COMPONENT: Final = "martes.obs.fdfilter"
_FORWARDED_SIGNALS: Final = (
    signal.SIGTERM,
    signal.SIGINT,
    signal.SIGHUP,
    signal.SIGQUIT,
    signal.SIGUSR1,
    signal.SIGUSR2,
)
EX_USAGE: Final = 64
EX_SOFTWARE: Final = 70
EX_NOTFOUND: Final = 127

REASON_NON_CONFORMING: Final = "non_conforming_line"
REASON_OVERSIZE: Final = "oversize_line"
REASON_REGISTERED_VALUE: Final = "registered_value_in_line"


def _record(level: str, event: str, **fields: Any) -> bytes:
    record: dict[str, Any] = {
        "ts": format_ts(time.time()),
        "level": level,
        "component": _COMPONENT,
        "event": event,
        "schema": LOG_SCHEMA_NAME,
        **fields,
    }
    if validate_log_record(record):  # constants only; a failure is a defect in this module
        raise AssertionError(f"fd filter record {event!r} does not validate")
    return (to_line(record) + "\n").encode("ascii")


class _Output:
    """One output fd with a lock, so a line is written whole and lines never interleave."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._lock = threading.Lock()
        self._broken = False

    def write(self, data: bytes) -> None:
        with self._lock:
            if self._broken:
                return
            view = memoryview(data)
            try:
                while view:
                    written = os.write(self._fd, view)
                    view = view[written:]
            except BrokenPipeError:
                self._broken = True


class FdFilter:
    """Filters byte streams line by line onto outputs (fd 1 and fd 2 when run as ``main``)."""

    def __init__(self, registry: SecretRegistry, stdout_fd: int = 1, stderr_fd: int = 2) -> None:
        self._registry = registry
        self._outputs = {"stdout": _Output(stdout_fd), "stderr": _Output(stderr_fd)}

    def output(self, stream: str) -> _Output:
        return self._outputs[stream]

    def admit(self, line: bytes) -> str | None:
        """None if ``line`` (without its newline) may pass; otherwise the drop reason code."""
        if len(line) > MAX_LINE_BYTES:
            return REASON_OVERSIZE
        if admitted_line_schema(line) is None:
            return REASON_NON_CONFORMING
        if self._registry.contains_value(line):
            return REASON_REGISTERED_VALUE
        return None

    def pump(self, source_fd: int, stream: str) -> None:
        """Read ``source_fd`` to EOF, writing admitted lines to the matching output."""
        out = self._outputs[stream]
        buffer = bytearray()
        discarding = False  # inside an oversize line, until its newline
        in_drop_run = False

        def handle(line: bytes, reason: str | None) -> None:
            nonlocal in_drop_run
            if reason is None:
                out.write(line + b"\n")
                in_drop_run = False
                return
            if not in_drop_run:
                out.write(_record("warning", f"fd_filter_{stream}_dropped", reason_code=reason))
                in_drop_run = True

        while True:
            chunk = os.read(source_fd, _READ_CHUNK)
            if not chunk:
                break
            buffer.extend(chunk)
            while True:
                newline = buffer.find(b"\n")
                if newline < 0:
                    break
                line = bytes(buffer[:newline])
                del buffer[: newline + 1]
                if discarding:
                    discarding = False
                    continue
                handle(line, self.admit(line))
            if len(buffer) > MAX_LINE_BYTES:
                if not discarding:
                    handle(b"", REASON_OVERSIZE)
                discarding = True
                buffer.clear()
        if buffer and not discarding:
            handle(bytes(buffer), self.admit(bytes(buffer)))


def _exit_status(returncode: int) -> int:
    return 128 + (-returncode) if returncode < 0 else returncode


def _pump_guarded(flt: FdFilter, source_fd: int, stream: str) -> None:
    try:
        flt.pump(source_fd, stream)
    except Exception as exc:
        flt.output("stdout").write(
            _record(
                "error",
                "fd_filter_failed",
                error_type=error_type_name(type(exc)),
                reason_code="fd_filter_stream_failed",
            )
        )
    finally:
        os.close(source_fd)


def run(command: Sequence[str], flt: FdFilter) -> int:
    """Run ``command`` with its fd 1 and fd 2 filtered; return the exit status to use."""
    try:
        child = subprocess.Popen(  # noqa: S603 (the entrypoint's own argv, by design)
            list(command), stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True
        )
    except OSError as exc:
        flt.output("stdout").write(
            _record(
                "error",
                "fd_filter_spawn_failed",
                error_type=error_type_name(type(exc)),
                reason_code="child_spawn_failed",
            )
        )
        return EX_NOTFOUND
    if child.stdout is None or child.stderr is None:  # PIPE was requested for both
        raise RuntimeError("the child's output pipes were not created")

    def forward(signum: int, frame: FrameType | None) -> None:
        if child.poll() is None:
            child.send_signal(signum)

    previous = {sig: signal.signal(sig, forward) for sig in _FORWARDED_SIGNALS}
    stdout_fd = os.dup(child.stdout.fileno())
    stderr_fd = os.dup(child.stderr.fileno())
    child.stdout.close()
    child.stderr.close()
    pumps = [
        threading.Thread(target=_pump_guarded, args=(flt, stdout_fd, "stdout"), daemon=True),
        threading.Thread(target=_pump_guarded, args=(flt, stderr_fd, "stderr"), daemon=True),
    ]
    for pump in pumps:
        pump.start()
    try:
        returncode = child.wait()
        for pump in pumps:
            pump.join()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return _exit_status(returncode)


def _own_hooks(flt: FdFilter) -> None:
    """The filter's own uncaught errors and warnings become records too, never text."""

    def failed(exc_type: type[BaseException] | None) -> None:
        flt.output("stdout").write(
            _record(
                "error",
                "fd_filter_failed",
                error_type=error_type_name(exc_type),
                reason_code="fd_filter_internal_error",
            )
        )

    def excepthook(
        exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
    ) -> None:
        failed(exc_type)

    def thread_hook(args: threading.ExceptHookArgs) -> None:
        failed(args.exc_type)

    def unraisable_hook(unraisable: Any) -> None:
        failed(getattr(unraisable, "exc_type", None))

    sys.excepthook = excepthook
    threading.excepthook = thread_hook
    sys.unraisablehook = unraisable_hook
    warnings.simplefilter("ignore")


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "--":
        args = args[1:]
    registry = SecretRegistry()
    flt = FdFilter(registry)
    _own_hooks(flt)
    if not args:
        flt.output("stdout").write(
            _record(
                "error",
                "fd_filter_usage_error",
                error_type="ValueError",
                reason_code="no_command_given",
            )
        )
        return EX_USAGE
    try:
        registry.register_from_environment(os.environ)
        return run(args, flt)
    except Exception as exc:
        flt.output("stdout").write(
            _record(
                "error",
                "fd_filter_failed",
                error_type=error_type_name(type(exc)),
                reason_code="fd_filter_internal_error",
            )
        )
        return EX_SOFTWARE


if __name__ == "__main__":
    sys.exit(main())

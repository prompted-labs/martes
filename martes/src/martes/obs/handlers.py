"""Handler ownership for C-23 (design T-8 "Handler ownership", PO-R3-07).

``install_logging`` makes C-23 the only writer of log output in the process:

* the root logger gets exactly one handler, which writes validated, redacted ``martes.log/1``
  lines: to stdout in the container profile, or to a size-capped rotating file under the
  data directory (``obs/logs/``, mode 0700; the file mode 0600) on the bare host;
* third-party loggers propagate to it, and their messages are dropped (``library_log_record``);
* ``sys.excepthook``, ``threading.excepthook`` and ``sys.unraisablehook`` are replaced, so an
  uncaught exception emits one line carrying ``error_type`` and ``reason_code`` only;
* ``warnings.showwarning`` is replaced, so a warning emits one ``python_warning`` line;
* ``install_asyncio_handler`` / ``new_event_loop`` give an event loop the same treatment.

A handler that fails to write never prints to stderr; the failure is counted
(``log_emit_failures_count``).
"""

from __future__ import annotations

import asyncio
import logging
import os
import stat
import sys
import threading
import time
import warnings
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType
from typing import Any, Final, Literal, TextIO

from martes.obs.counters import counter
from martes.obs.log import MARTES_FIELDS_ATTR, get_logger
from martes.obs.records import (
    build_record,
    error_type_name,
    fallback_record,
    finalize,
    level_name,
    library_record,
    reason_code_for,
    to_line,
)
from martes.obs.schema import load_decision

__all__ = [
    "LOG_DIR_RELATIVE",
    "LOG_FILE_NAME",
    "Deployment",
    "MartesFormatter",
    "asyncio_exception_handler",
    "default_file_caps",
    "install_asyncio_handler",
    "install_logging",
    "log_file_path",
    "new_event_loop",
]

Deployment = Literal["container", "bare_host"]
LevelName = Literal["debug", "info", "warning", "error"]


def _bare_host_rule() -> tuple[Path, int, int]:
    """Path (relative to the data directory) and modes of the bare-host sink (log_rotation)."""
    rule = load_decision("log_rotation")["bare_host_file"]
    relative = Path(rule["relative_path"])
    if relative.is_absolute() or ".." in relative.parts or len(relative.parts) < 2:
        raise ValueError("log_rotation bare_host_file.relative_path must stay in the data dir")
    return relative, int(rule["dir_mode"], 8), int(rule["file_mode"], 8)


_LOG_RELATIVE, _DIR_MODE, _FILE_MODE = _bare_host_rule()
LOG_DIR_RELATIVE: Final = _LOG_RELATIVE.parent
LOG_FILE_NAME: Final = _LOG_RELATIVE.name
_LEVELS: Final[dict[str, int]] = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
}
_OBS_COMPONENT: Final = "martes.obs"


def default_file_caps() -> tuple[int, int]:
    """The package defaults of ``log.max_bytes`` and ``log.backups`` (``log_rotation.json``)."""
    defaults = load_decision("log_rotation")["bare_host_file"]["package_defaults"]
    return int(defaults["log.max_bytes"]), int(defaults["log.backups"])


def log_file_path(data_dir: Path) -> Path:
    """Where the bare-host sink writes: ``<data_dir>/obs/logs/martes.log``."""
    return data_dir / LOG_DIR_RELATIVE / LOG_FILE_NAME


class MartesFormatter(logging.Formatter):
    """Formats any ``LogRecord`` as one validated, redacted ``martes.log/1`` line."""

    def format(self, record: logging.LogRecord) -> str:
        try:
            fields = getattr(record, MARTES_FIELDS_ATTR, None)
            if isinstance(fields, dict) and isinstance(record.msg, str):
                raw = build_record(
                    created=record.created,
                    level=level_name(record.levelno),
                    component=record.name,
                    event=record.msg,
                    fields=fields,
                )
            else:
                raw = library_record(record)
            return to_line(finalize(raw, record.created))
        except Exception:
            # Never a traceback, never a partial line: the fixed fallback (F-30).
            return to_line(fallback_record(time.time()))


def _count_emit_failure() -> None:
    counter("log_emit_failures_count").add()


class _StdoutHandler(logging.StreamHandler[TextIO]):
    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 (stdlib name)
        _count_emit_failure()


class _OwnedRotatingFileHandler(RotatingFileHandler):
    """A size-capped rotating file whose files are created with mode 0600."""

    def _open(self) -> Any:
        fd = os.open(
            self.baseFilename,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0),
            _FILE_MODE,
        )
        os.fchmod(fd, _FILE_MODE)
        return os.fdopen(fd, "a", encoding="utf-8", errors="strict")

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 (stdlib name)
        _count_emit_failure()


def _prepare_log_dir(data_dir: Path) -> Path:
    if not data_dir.is_dir():
        raise FileNotFoundError("the data directory does not exist (S-06a creates it)")
    current = data_dir
    for part in LOG_DIR_RELATIVE.parts:
        current = current / part
        if current.is_symlink():
            raise PermissionError("a log directory component is a symbolic link")
        current.mkdir(mode=_DIR_MODE, exist_ok=True)
        os.chmod(current, _DIR_MODE)
    return current


def _make_handler(
    deployment: Deployment, data_dir: Path | None, max_bytes: int, backups: int
) -> logging.Handler:
    if deployment == "container":
        return _StdoutHandler(sys.stdout)
    if deployment == "bare_host":
        if data_dir is None:
            raise ValueError("the bare-host sink needs the data directory")
        if max_bytes <= 0 or backups < 1:
            raise ValueError("the bare-host sink must be size-capped (log.max_bytes, log.backups)")
        log_dir = _prepare_log_dir(data_dir)
        path = log_dir / LOG_FILE_NAME
        if path.is_symlink():
            raise PermissionError("the log file is a symbolic link")
        handler = _OwnedRotatingFileHandler(
            path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8", delay=False
        )
        if stat.S_IMODE(path.stat().st_mode) != _FILE_MODE:
            os.chmod(path, _FILE_MODE)
        return handler
    raise ValueError(f"unknown deployment {deployment!r}")


_install_lock = threading.Lock()
_installed_handler: logging.Handler | None = None


def install_logging(
    *,
    deployment: Deployment,
    data_dir: Path | None = None,
    level: LevelName = "info",
    max_bytes: int | None = None,
    backups: int | None = None,
) -> logging.Handler:
    """Install C-23 as the owner of every log path in this process; return the root handler."""
    global _installed_handler
    if level not in _LEVELS:
        raise ValueError(f"unknown log level {level!r}")
    default_bytes, default_backups = default_file_caps()
    handler = _make_handler(
        deployment,
        data_dir,
        default_bytes if max_bytes is None else max_bytes,
        default_backups if backups is None else backups,
    )
    handler.setFormatter(MartesFormatter())
    with _install_lock:
        root = logging.getLogger()
        for existing in list(root.handlers):
            root.removeHandler(existing)
            existing.close()
        root.addHandler(handler)
        root.setLevel(_LEVELS[level])
        logging.captureWarnings(False)
        warnings.showwarning = _showwarning
        sys.excepthook = _excepthook
        threading.excepthook = _threading_excepthook
        sys.unraisablehook = _unraisablehook
        _installed_handler = handler
    return handler


def _flush() -> None:
    handler = _installed_handler
    if handler is not None:
        try:
            handler.flush()
        except Exception:
            _count_emit_failure()


def _emit_uncaught(
    event: str, exc_type: type[BaseException] | None, exc: BaseException | None, default_reason: str
) -> None:
    get_logger(_OBS_COMPONENT).error(
        event,
        error_type=error_type_name(exc_type),
        reason_code=reason_code_for(exc, default_reason),
    )
    _flush()


def _excepthook(
    exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
) -> None:
    default = "interrupted" if issubclass(exc_type, KeyboardInterrupt) else "uncaught_exception"
    _emit_uncaught("uncaught_exception", exc_type, exc, default)


def _threading_excepthook(args: threading.ExceptHookArgs) -> None:
    if args.exc_type is SystemExit or (
        args.exc_type is not None and issubclass(args.exc_type, SystemExit)
    ):
        return  # the stdlib hook ignores SystemExit in a thread too
    _emit_uncaught(
        "thread_uncaught_exception", args.exc_type, args.exc_value, "thread_uncaught_exception"
    )


def _unraisablehook(unraisable: Any) -> None:
    exc_type = getattr(unraisable, "exc_type", None)
    exc = getattr(unraisable, "exc_value", None)
    _emit_uncaught("unraisable_exception", exc_type, exc, "unraisable_exception")


def _showwarning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: TextIO | None = None,
    line: str | None = None,
) -> None:
    get_logger(_OBS_COMPONENT).warning(
        "python_warning",
        error_type=error_type_name(category),
        reason_code="python_warning",
    )


def asyncio_exception_handler(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """The event-loop exception handler: the context's message and objects are never logged."""
    exc = context.get("exception")
    log = get_logger(_OBS_COMPONENT)
    if isinstance(exc, BaseException):
        log.error(
            "asyncio_unhandled_exception",
            error_type=error_type_name(type(exc)),
            reason_code=reason_code_for(exc, "asyncio_unhandled_exception"),
        )
    else:
        log.warning("asyncio_loop_error", reason_code="asyncio_context_without_exception")
    _flush()


def install_asyncio_handler(loop: asyncio.AbstractEventLoop) -> None:
    """Make C-23 the exception handler of ``loop``."""
    loop.set_exception_handler(asyncio_exception_handler)


def new_event_loop() -> asyncio.AbstractEventLoop:
    """A new event loop with the C-23 handler, for ``asyncio.run(..., loop_factory=...)``."""
    loop = asyncio.new_event_loop()
    install_asyncio_handler(loop)
    return loop

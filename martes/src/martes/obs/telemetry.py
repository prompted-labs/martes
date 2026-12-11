"""Telemetry configuration and the export allowlist for C-23 (T-8; ``telemetry_policy.json``).

``configure_telemetry`` calls the SDK's ``configure`` exactly once per process, with every
relevant argument passed explicitly, after:

1. removing ``LOGFIRE_API_KEY`` from the process environment (never read);
2. refusing a start with any other ``LOGFIRE_*`` switch or any ``OTEL_*`` variable present
   (the SDK reads both; C-01 refuses them at startup too);
3. creating the SDK's data and configuration directories under the data directory (0700) and
   emptying them, so no saved credentials file and no ``pyproject.toml`` is ever read.

The send decision follows the key state: absent, empty or the sentinel means
``send_to_logfire=False`` and one ``telemetry_export_disabled`` line; any other value means
send on with the token passed explicitly. The ``'if-token-present'`` default is never used.

``AllowlistSpanProcessor`` is the first span processor. On every ended span it rewrites, in
place and before any later processor (the exporter included) sees it, the span name, the
attributes, the events (exception events reduced to ``error_type`` and ``reason_code``), the
links, the status and the resource, so that only allowlisted attributes can leave.

No HTTP, Pydantic, pydantic-ai or OpenAI instrumentation is ever called from here. The SDK
is imported only inside the functions that need it, after the environment checks, because it
reads ``LOGFIRE_*`` variables when it is imported.

``ExportFailureWatch`` (plan step S-49, F-38) is how a failing export becomes visible. The SDK
never raises an export failure to the caller; it logs it (the OpenTelemetry exporter on
``opentelemetry.*``, Logfire's disk retryer on ``logfire``). When export is on, a handler on those
two loggers recognises the SDK's own failure records by their fixed format strings and adds one
to the ``export_failures_count`` counter, labelled with a closed reason (``export_unreachable``,
``export_rejected`` or ``export_timeout``). It keeps no message, argument or URL. The counter is
what ``martes.obs.alerts`` reads: an export failure never fails a run, and it raises
``export_failing`` and the ``alerts.export_failures`` alert at the end of the run.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from opentelemetry.attributes import BoundedAttributes
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, SpanProcessor
from opentelemetry.trace import Link, Status

from martes.obs.context import is_snake_case, register_end_of_run_hook
from martes.obs.counters import alert_input_counter, counter
from martes.obs.log import get_logger
from martes.obs.redaction import default_redactor
from martes.obs.schema import (
    advanced_options,
    export_attribute_allowed,
    export_name,
    export_resource_attributes,
    is_refused_environment_variable,
    load_decision,
    send_decision,
)
from martes.obs.spans import DEFAULT_REASON, EXCEPTION_EVENT

__all__ = [
    "EXPORT_RESOURCE",
    "AllowlistSpanProcessor",
    "ExportFailureWatch",
    "TelemetryAlreadyConfigured",
    "TelemetryConfigError",
    "TelemetryHandle",
    "clear_sdk_data_dir",
    "configure_arguments",
    "configure_telemetry",
    "empty_directory",
    "install_export_failure_watch",
    "prepare_sdk_directories",
    "refused_environment",
    "remove_export_failure_watch",
    "sdk_config_dir",
    "sdk_data_dir",
]

_DIR_MODE: Final = 0o700
_OTEL_PREFIX: Final = "OTEL_"
_ERROR_TYPE_SEGMENT: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The exported resource is exactly the allowlist's ``resource`` rule: the SDK's default
# resource (host name, OS, process id, git revision, ...) is not on the export allowlist.
EXPORT_RESOURCE: Final = Resource(export_resource_attributes())


class TelemetryConfigError(RuntimeError):
    """Telemetry cannot be configured as the policy requires (the run must not start)."""


class TelemetryAlreadyConfigured(TelemetryConfigError):
    """``configure_telemetry`` is called once per process."""


@lru_cache(maxsize=1)
def _policy() -> dict[str, Any]:
    return load_decision("telemetry")


# --- SDK directories (T-8 "directories"; retention.json) ----------------------------------


def _relative(key: str) -> Path:
    relative = Path(_policy()["directories"][key]["relative_path"])
    if relative.is_absolute() or ".." in relative.parts:
        raise TelemetryConfigError(f"{key} must be a relative path inside the data directory")
    return relative


def sdk_data_dir(data_dir: Path) -> Path:
    """The SDK's data (credentials) directory under the martes data directory."""
    return data_dir / _relative("sdk_data_dir")


def sdk_config_dir(data_dir: Path) -> Path:
    """The SDK's configuration (``pyproject.toml``) directory under the martes data directory."""
    return data_dir / _relative("sdk_config_dir")


def _ensure_private_dir(data_dir: Path, relative: Path) -> Path:
    if not data_dir.is_dir():
        raise TelemetryConfigError("the data directory does not exist (S-06a creates it)")
    current = data_dir
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise TelemetryConfigError("an SDK directory component is a symbolic link")
        current.mkdir(mode=_DIR_MODE, exist_ok=True)
        if not current.is_dir():
            raise TelemetryConfigError("an SDK directory component is not a directory")
        os.chmod(current, _DIR_MODE)
    return current


def empty_directory(path: Path) -> int:
    """Remove every entry inside ``path`` (never following a link); the directory stays."""
    if path.is_symlink() or not path.is_dir():
        raise TelemetryConfigError("refusing to empty a path that is not a real directory")
    removed = 0
    with os.scandir(path) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
            else:
                os.unlink(entry.path)
            removed += 1
    return removed


def prepare_sdk_directories(data_dir: Path) -> tuple[Path, Path]:
    """Create (0700) and empty the SDK's data and configuration directories."""
    data = _ensure_private_dir(data_dir, _relative("sdk_data_dir"))
    config = _ensure_private_dir(data_dir, _relative("sdk_config_dir"))
    empty_directory(data)
    empty_directory(config)
    for path in (data, config):
        if stat.S_IMODE(path.stat().st_mode) != _DIR_MODE:
            raise TelemetryConfigError("an SDK directory is not mode 0700")
    return data, config


def clear_sdk_data_dir(data_dir: Path) -> int:
    """Retention: remove every entry inside the SDK data directory (end of each run)."""
    path = sdk_data_dir(data_dir)
    if not path.exists() and not path.is_symlink():
        return 0
    return empty_directory(path)


# --- environment ---------------------------------------------------------------------------


def refused_environment(environ: Mapping[str, str]) -> list[str]:
    """Names (never values) of refused ``LOGFIRE_*`` switches and ``OTEL_*`` variables present."""
    return sorted(
        name
        for name in environ
        if is_refused_environment_variable(name) or name.startswith(_OTEL_PREFIX)
    )


def _clear_before_configure() -> None:
    for rule in _policy()["environment"]["cleared_before_configure"]:
        os.environ.pop(rule["name"], None)


# --- the allowlist span processor ----------------------------------------------------------


def _error_type_from_otel(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    segment = value.rsplit(".", 1)[-1]
    if _ERROR_TYPE_SEGMENT.fullmatch(segment) and len(segment) <= 128:
        return segment
    return None


class AllowlistSpanProcessor(SpanProcessor):
    """Rewrites every ended span so only allowlisted attributes can be exported (T-8 L958-969).

    It holds no queue and no resource, so it keeps the SDK base class's start, flush and
    shutdown behaviour; only ``on_end`` acts.
    """

    def __init__(self) -> None:
        self._redactor = default_redactor()
        self._dropped = counter("telemetry_attributes_dropped_count")
        self._spans = counter("telemetry_spans_filtered_count")

    def on_end(self, span: ReadableSpan) -> None:
        events = tuple(self._event(event) for event in span.events)
        links = tuple(Link(link.context) for link in span.links)
        name = export_name(span.name, "span")
        attributes = self._filter(span.attributes or {}, on_event=False)
        # In place: the later processors in the SDK's group receive this same object.
        span._name = name
        span._attributes = BoundedAttributes(attributes=attributes, immutable=True)
        span._events = events
        span._links = links
        span._status = Status(span.status.status_code)
        span._resource = EXPORT_RESOURCE
        self._spans.add()

    def _filter(self, attributes: Mapping[str, Any], *, on_event: bool) -> dict[str, Any]:
        kept: dict[str, Any] = {}
        dropped = 0
        for key, value in attributes.items():
            if self._redactor.is_denied_header(key):
                dropped += 1
                continue
            if isinstance(value, str) and self._redactor.changes(value):
                dropped += 1
                continue
            if export_attribute_allowed(key, value, on_event=on_event):
                kept[key] = value
            else:
                dropped += 1
        if dropped:
            self._dropped.add(dropped)
        return kept

    def _event(self, event: Event) -> Event:
        source = dict(event.attributes or {})
        if event.name == EXCEPTION_EVENT:
            error_type = source.get("error_type")
            if not isinstance(error_type, str):
                error_type = _error_type_from_otel(source.get("exception.type")) or "BaseException"
            reason = source.get("reason_code")
            if not is_snake_case(reason):
                reason = DEFAULT_REASON
            dropped = len([k for k in source if k not in ("error_type", "reason_code")])
            if dropped:
                self._dropped.add(dropped)
            source = {"error_type": error_type, "reason_code": reason}
        name = export_name(event.name, "event")
        return Event(name, self._filter(source, on_event=True), timestamp=event.timestamp)


# --- export failures (F-38) -----------------------------------------------------------------

# The SDK's own failure records. The format strings are read from the pinned SDK sources and
# checked against them by the S-49 test, so an SDK change fails loudly instead of going quiet.
_WATCHED_LOGGERS: Final = ("opentelemetry", "logfire")
_OTEL_EXPORT_FAILED: Final = "Failed to export"
_OTEL_BATCH_RAISED: Final = "Exception while exporting"
_OTEL_TRANSIENT: Final = "Transient error"
_OTEL_GAVE_UP: Final = "timeout, max retries or shutdown"
_LOGFIRE_RETRYING: Final = "Currently retrying %s failed export(s) (%s bytes)"
# A Logfire retry warning that follows an exporter failure within this window is the same batch.
_SAME_BATCH_SECONDS: Final = 5.0


def _kind_of(error: object) -> str | None:
    """``export_timeout`` / ``export_unreachable`` from an exception's class names, else None."""
    names = {c.__name__ for c in type(error).__mro__}
    if names & {"Timeout", "TimeoutError", "ReadTimeout", "ConnectTimeout"}:
        return "export_timeout"
    if names & {"ConnectionError", "ConnectError", "SuppressedConnectionError"}:
        return "export_unreachable"
    return None


class ExportFailureWatch(logging.Handler):
    """Counts the SDK's export-failure log records (see the module text). Keeps no record text."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self._counter = alert_input_counter("export_failures_count")
        self._transient_kind: str | None = None
        self._last_exporter_failure = float("-inf")

    def emit(self, record: logging.LogRecord) -> None:
        try:
            reason = self._classify(record)
            if reason is not None:
                self._counter.add(reason_code=reason)
        except Exception:  # a watch never disturbs logging or the run
            return

    def _classify(self, record: logging.LogRecord) -> str | None:
        fixed = record.msg if isinstance(record.msg, str) else ""
        if record.name == "logfire":
            if fixed != _LOGFIRE_RETRYING:
                return None
            if time.monotonic() - self._last_exporter_failure < _SAME_BATCH_SECONDS:
                return None
            return "export_unreachable"
        if not record.name.startswith("opentelemetry"):
            return None
        if record.levelno == logging.WARNING:
            if fixed.startswith(_OTEL_TRANSIENT) and record.args:
                args = record.args if isinstance(record.args, tuple) else (record.args,)
                self._transient_kind = _kind_of(args[0])
            return None
        if record.levelno < logging.ERROR:
            return None
        if record.exc_info and fixed.startswith(_OTEL_BATCH_RAISED):
            reason = _kind_of(record.exc_info[1]) or "export_rejected"
        elif fixed.startswith(_OTEL_EXPORT_FAILED):
            text = record.getMessage()
            if _OTEL_GAVE_UP in text:
                reason = self._transient_kind or "export_unreachable"
            else:
                reason = "export_rejected"
        else:
            return None
        self._transient_kind = None
        self._last_exporter_failure = time.monotonic()
        return reason


_watch_lock = threading.Lock()
_watch: ExportFailureWatch | None = None


def install_export_failure_watch() -> ExportFailureWatch:
    """Attach the watch to the SDK's loggers (once per process; later calls return the same)."""
    global _watch
    with _watch_lock:
        if _watch is None:
            _watch = ExportFailureWatch()
            for name in _WATCHED_LOGGERS:
                logging.getLogger(name).addHandler(_watch)
        return _watch


def remove_export_failure_watch() -> None:
    """Detach the watch (tests; a process normally keeps it until it exits)."""
    global _watch
    with _watch_lock:
        if _watch is not None:
            for name in _WATCHED_LOGGERS:
                logging.getLogger(name).removeHandler(_watch)
            _watch = None


# --- configure -----------------------------------------------------------------------------


def _target_base_url(target: str, profile: str | None) -> str:
    for row in _policy()["destination"]["targets"]:
        if row["target"] == target:
            required = row.get("requires_profile")
            if required is not None and profile != required:
                raise TelemetryConfigError(
                    f"telemetry.target {target!r} is only valid in the {required!r} profile"
                )
            return str(row["base_url"])
    known = sorted(row["target"] for row in _policy()["destination"]["targets"])
    raise TelemetryConfigError(f"unknown telemetry.target {target!r}; known: {known}")


def configure_arguments(
    *,
    data_dir: Path,
    token: str | None,
    target: str,
    profile: str | None,
    processors: Sequence[SpanProcessor],
) -> dict[str, Any]:
    """The explicit keyword arguments of the one ``logfire.configure`` call (pure)."""
    import logfire  # imported only after the environment checks: the SDK reads it on import

    if not processors or not isinstance(processors[0], AllowlistSpanProcessor):
        raise TelemetryConfigError("the allowlist span processor must be installed first")
    decision = send_decision(token)
    send = decision["send_to_logfire"]
    if not isinstance(send, bool):
        raise TelemetryConfigError("the send decision must be an explicit boolean")
    # Arguments whose value the runtime supplies; every other policy row carries a literal.
    computed: dict[str, Any] = {
        "send_to_logfire": send,
        "token": token.strip() if send and token is not None else None,
        "data_dir": sdk_data_dir(data_dir),
        "config_dir": sdk_config_dir(data_dir),
        "additional_span_processors": list(processors),
        "advanced": logfire.AdvancedOptions(**advanced_options(_target_base_url(target, profile))),
    }
    arguments: dict[str, Any] = {}
    for row in _policy()["configure_arguments"]:
        name = row["argument"]
        if name in computed:
            arguments[name] = computed[name]
        elif isinstance(row.get("value"), bool | int | float) or row.get("value") is None:
            if "value" not in row:
                raise TelemetryConfigError(f"{row['id']}: no value and not runtime-supplied")
            arguments[name] = row["value"]
        else:
            raise TelemetryConfigError(f"{row['id']}: no runtime value for {name!r}")
    missing = sorted(set(computed) - set(arguments))
    if missing:
        raise TelemetryConfigError(f"telemetry policy rows missing for {missing}")
    if any(value == "if-token-present" for value in arguments.values()):
        raise TelemetryConfigError("'if-token-present' is never passed")
    return arguments


@dataclass(frozen=True)
class TelemetryHandle:
    """What ``configure_telemetry`` did; ``end_run`` is registered as an end-of-run hook."""

    send_to_logfire: bool
    target: str
    data_dir: Path
    processor: AllowlistSpanProcessor
    watch: ExportFailureWatch | None = None

    def end_run(self) -> None:
        """Flush (a failure is counted, never raised) and clear the SDK data directory."""
        import logfire

        try:
            if logfire.force_flush(timeout_millis=10_000) is False:
                counter("telemetry_flush_failures_count").add()
        except Exception:
            counter("telemetry_flush_failures_count").add()
        clear_sdk_data_dir(self.data_dir)


_configure_lock = threading.Lock()
_configured = False


def configure_telemetry(
    *,
    data_dir: Path,
    token: str | None,
    target: str = "logfire",
    profile: str | None = None,
) -> TelemetryHandle:
    """Configure the SDK once, explicitly, after the environment checks (T-8)."""
    global _configured
    with _configure_lock:
        if _configured:
            raise TelemetryAlreadyConfigured("telemetry is configured once per process")
        _configured = True
        _clear_before_configure()
        refused = refused_environment(os.environ)
        if refused:
            raise TelemetryConfigError("refused telemetry variables are set: " + ", ".join(refused))
        prepare_sdk_directories(data_dir)
        import logfire

        processor = AllowlistSpanProcessor()
        arguments = configure_arguments(
            data_dir=data_dir,
            token=token,
            target=target,
            profile=profile,
            processors=[processor],
        )
        logfire.configure(**arguments)
    watch = install_export_failure_watch() if arguments["send_to_logfire"] else None
    handle = TelemetryHandle(
        send_to_logfire=arguments["send_to_logfire"],
        target=target,
        data_dir=data_dir,
        processor=processor,
        watch=watch,
    )
    event = send_decision(token)["log_once_event"]
    if event is not None:
        get_logger("martes.obs.telemetry").info(event)
    register_end_of_run_hook(handle.end_run)
    return handle

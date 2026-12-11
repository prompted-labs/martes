"""Telemetry configure (T-8 "Telemetry configuration"; ``telemetry_policy.json``; F-44 offline).

Pure argument construction is checked in process for every key state. The real one-shot
``logfire.configure`` call runs in a child interpreter with the sentinel key only, so no
exporter is created and no connection is attempted (keyed export is PT-9, live, S-24).
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import logging
import os
import re
import socket
import stat
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path

import logfire
import pytest
from obs_child import run_python
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from martes.obs import telemetry
from martes.obs.counters import counters_delta, counters_snapshot, series_by, series_total
from martes.obs.schema import (
    advanced_options,
    export_resource_attributes,
    load_decision,
    validate_log_line,
)
from martes.obs.telemetry import (
    EXPORT_RESOURCE,
    AllowlistSpanProcessor,
    ExportFailureWatch,
    TelemetryConfigError,
    clear_sdk_data_dir,
    configure_arguments,
    empty_directory,
    install_export_failure_watch,
    prepare_sdk_directories,
    refused_environment,
    remove_export_failure_watch,
    sdk_config_dir,
    sdk_data_dir,
)

POLICY = load_decision("telemetry")
SENTINEL = POLICY["send_decision"]["sentinel"]
FAKE_TOKEN = "pylf_v1_us_" + "t" * 24  # assembled test value, never a real token
CANARY = "CANARY-" + uuid.uuid4().hex
OBS_SRC = Path(__file__).resolve().parents[3] / "src" / "martes" / "obs"


def _arguments(
    data_dir: Path, token: str | None, target: str = "logfire", profile: str | None = None
) -> dict[str, object]:
    return configure_arguments(
        data_dir=data_dir,
        token=token,
        target=target,
        profile=profile,
        processors=[AllowlistSpanProcessor()],
    )


@pytest.mark.parametrize("token", [None, "", "   ", SENTINEL, f"  {SENTINEL} "])
def test_absent_empty_or_sentinel_key_means_send_off(data_dir: Path, token: str | None) -> None:
    arguments = _arguments(data_dir, token)
    assert arguments["send_to_logfire"] is False
    assert arguments["token"] is None


def test_any_other_key_means_send_on_with_the_token_passed_explicitly(data_dir: Path) -> None:
    arguments = _arguments(data_dir, f" {FAKE_TOKEN} ")
    assert arguments["send_to_logfire"] is True
    assert arguments["token"] == FAKE_TOKEN


def test_every_policy_argument_is_passed_explicitly(data_dir: Path) -> None:
    arguments = _arguments(data_dir, SENTINEL)
    for row in POLICY["configure_arguments"]:
        assert row["argument"] in arguments, row["id"]
    assert arguments["console"] is False
    assert arguments["inspect_arguments"] is False
    assert arguments["data_dir"] == data_dir / "obs" / "logfire" / "data"
    assert arguments["config_dir"] == data_dir / "obs" / "logfire" / "config"
    processors = arguments["additional_span_processors"]
    assert isinstance(processors, list)
    assert isinstance(processors[0], AllowlistSpanProcessor)
    advanced = arguments["advanced"]
    assert isinstance(advanced, logfire.AdvancedOptions)
    assert advanced.base_url == "https://logfire-us.pydantic.dev"
    assert advanced.pending_spans is False
    assert advanced.emit_configuration_span is False
    assert arguments["add_baggage_to_attributes"] is False
    assert arguments["metrics"] is False
    assert all(value != "if-token-present" for value in arguments.values())


def test_the_receiver_target_needs_the_proving_profile(data_dir: Path) -> None:
    advanced = _arguments(data_dir, SENTINEL, "proving_receiver", "proving")["advanced"]
    assert isinstance(advanced, logfire.AdvancedOptions)
    assert advanced.base_url == "http://otlp-receiver:4318"
    with pytest.raises(TelemetryConfigError, match="proving"):
        _arguments(data_dir, SENTINEL, "proving_receiver", None)
    with pytest.raises(TelemetryConfigError, match="unknown telemetry.target"):
        _arguments(data_dir, SENTINEL, "https://example.org")


def test_the_allowlist_processor_must_come_first(data_dir: Path) -> None:
    with pytest.raises(TelemetryConfigError, match="first"):
        configure_arguments(
            data_dir=data_dir, token=None, target="logfire", profile=None, processors=[]
        )


def test_refused_environment_names_only() -> None:
    environ = {
        "LOGFIRE_TOKEN": "x",
        "LOGFIRE_API_KEY": "x",
        "LOGFIRE_BASE_URL": CANARY,
        "LOGFIRE_CONSOLE": "true",
        "OTEL_EXPORTER_OTLP_ENDPOINT": CANARY,
        "MARTES_DATA_DIR": "x",
    }
    assert refused_environment(environ) == [
        "LOGFIRE_BASE_URL",
        "LOGFIRE_CONSOLE",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ]


def test_sdk_directories_are_created_0700_and_emptied(data_dir: Path) -> None:
    data, config = sdk_data_dir(data_dir), sdk_config_dir(data_dir)
    data.mkdir(parents=True)
    config.mkdir(parents=True)
    (data / "logfire_credentials.json").write_text("{}")
    (data / "nested").mkdir()
    (data / "nested" / "file").write_text("x")
    (config / "pyproject.toml").write_text("[tool.logfire]\n")
    assert prepare_sdk_directories(data_dir) == (data, config)
    for path in (data, config, data.parent, data.parent.parent):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert list(data.iterdir()) == []
    assert list(config.iterdir()) == []


def test_emptying_never_follows_a_link(data_dir: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    prepare_sdk_directories(data_dir)
    data = sdk_data_dir(data_dir)
    os.symlink(outside, data / "link")
    assert clear_sdk_data_dir(data_dir) == 1
    assert (outside / "keep").exists()
    assert list(data.iterdir()) == []
    with pytest.raises(TelemetryConfigError):
        empty_directory(data / "missing")


def test_a_symlinked_sdk_directory_is_refused(data_dir: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (data_dir / "obs").mkdir()
    os.symlink(outside, data_dir / "obs" / "logfire")
    with pytest.raises(TelemetryConfigError, match="symbolic link"):
        prepare_sdk_directories(data_dir)


def test_no_instrumentation_entry_point_is_called_anywhere_in_obs() -> None:
    forbidden: set[str] = set()
    for rule in POLICY["instrumentation"]:
        forbidden.update(call.rsplit(".", 1)[-1] for call in rule.get("forbidden_calls", ()))
    forbidden.update({"instrument_httpx", "instrument_pydantic_ai", "instrument_openai"})
    pattern = re.compile(r"\binstrument_[a-z_]+\s*\(")
    for path in OBS_SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            name = match.group(0).split("(")[0].strip()
            assert name not in forbidden, f"{path.name} calls {name}"
        assert "logfire.instrument" not in text, path.name


# --- the real configure call, in a child interpreter ----------------------------------------

_CONFIGURE = """
import json, os, sys
from pathlib import Path
from martes.obs import counter, install_logging, run_scope, span
from martes.obs import telemetry
install_logging(deployment="container")
data_dir = Path(sys.argv[1])
"""


def test_configure_once_offline_with_the_sentinel(data_dir: Path) -> None:
    data, config = sdk_data_dir(data_dir), sdk_config_dir(data_dir)
    data.mkdir(parents=True)
    config.mkdir(parents=True)
    (data / "logfire_credentials.json").write_text(json.dumps({"token": CANARY}))
    (config / "pyproject.toml").write_text(f'[tool.logfire]\ntoken = "{CANARY}"\n')
    result = run_python(
        _CONFIGURE
        + f"""
handle = telemetry.configure_telemetry(data_dir=data_dir, token={SENTINEL!r})
report = {{
    "api_key_in_env": "LOGFIRE_API_KEY" in os.environ,
    "send": handle.send_to_logfire,
    "data_after_configure": sorted(os.listdir(data_dir / "obs/logfire/data")),
    "config_after_configure": sorted(os.listdir(data_dir / "obs/logfire/config")),
}}
import logfire
cfg = logfire.DEFAULT_LOGFIRE_INSTANCE.config
report["first_processor"] = type(cfg.additional_span_processors[0]).__name__
report["sdk_send"] = cfg.send_to_logfire
report["sdk_console"] = cfg.console
report["sdk_baggage"] = cfg.add_baggage_to_attributes
report["sdk_pending"] = cfg.advanced.pending_spans
with run_scope("run1"):
    with span("fetch", note="{CANARY}", status_code=200):
        pass
    (data_dir / "obs/logfire/data/leftover.json").write_text("x")
report["data_after_run"] = sorted(os.listdir(data_dir / "obs/logfire/data"))
report["filtered"] = counter("telemetry_spans_filtered_count").total()
try:
    telemetry.configure_telemetry(data_dir=data_dir, token=None)
except telemetry.TelemetryAlreadyConfigured:
    report["second_call"] = "refused"
sys.stderr.write(json.dumps(report))
""",
        env={"LOGFIRE_API_KEY": CANARY},
        args=[str(data_dir)],
    )
    assert result.returncode == 0, result.stderr
    assert CANARY.encode() not in result.stdout
    report = json.loads(result.stderr)
    assert report == {
        "api_key_in_env": False,
        "send": False,
        "data_after_configure": [],
        "config_after_configure": [],
        "first_processor": "AllowlistSpanProcessor",
        "sdk_send": False,
        "sdk_console": False,
        "sdk_baggage": False,
        "sdk_pending": False,
        "data_after_run": [],
        "filtered": 1,
        "second_call": "refused",
    }
    events = [json.loads(line)["event"] for line in result.stdout.splitlines()]
    assert events == ["telemetry_export_disabled"]


@pytest.mark.parametrize(
    "variable", ["LOGFIRE_BASE_URL", "LOGFIRE_SEND_TO_LOGFIRE", "OTEL_EXPORTER_OTLP_ENDPOINT"]
)
def test_configure_refuses_a_refused_variable(data_dir: Path, variable: str) -> None:
    result = run_python(
        _CONFIGURE
        + """
try:
    telemetry.configure_telemetry(data_dir=data_dir, token=None)
except telemetry.TelemetryConfigError as exc:
    sys.stderr.write(str(exc))
    sys.exit(0)
sys.exit(9)
""",
        env={variable: CANARY},
        args=[str(data_dir)],
    )
    assert result.returncode == 0
    assert variable.encode() in result.stderr
    assert CANARY.encode() not in result.stderr + result.stdout
    assert not (data_dir / "obs").exists()


def test_the_data_dir_is_cleared_when_a_run_fails(data_dir: Path) -> None:
    result = run_python(
        _CONFIGURE
        + f"""
telemetry.configure_telemetry(data_dir=data_dir, token=None)
try:
    with run_scope("run2"):
        (data_dir / "obs/logfire/data/leftover.json").write_text("x")
        raise RuntimeError("{CANARY}")
except RuntimeError:
    pass
sys.stderr.write(json.dumps(sorted(os.listdir(data_dir / "obs/logfire/data"))))
""",
        args=[str(data_dir)],
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stderr) == []


def test_arguments_come_from_the_policy_rows(data_dir: Path) -> None:
    arguments = _arguments(data_dir, SENTINEL)
    assert set(arguments) == {row["argument"] for row in POLICY["configure_arguments"]}
    for row in POLICY["configure_arguments"]:
        if isinstance(row.get("value"), bool):
            assert arguments[row["argument"]] is row["value"], row["id"]
    advanced = arguments["advanced"]
    assert isinstance(advanced, logfire.AdvancedOptions)
    for field, value in advanced_options("https://logfire-us.pydantic.dev").items():
        assert getattr(advanced, field) == value, field
    assert list(advanced.log_record_processors) == []


def test_the_exported_resource_is_the_allowlist_rule() -> None:
    assert dict(EXPORT_RESOURCE.attributes) == export_resource_attributes()


# --- F-38: a failing export becomes visible (plan step S-49) ----------------------------------

_FAILURES = "export_failures_count"


def _record(
    name: str,
    level: int,
    fixed: str,
    args: tuple[object, ...] | None = None,
    exc: BaseException | None = None,
) -> logging.LogRecord:
    exc_info = (type(exc), exc, None) if exc is not None else None
    return logging.LogRecord(name, level, __file__, 1, fixed, args, exc_info)


def _failures_after(watch: ExportFailureWatch, *records: logging.LogRecord) -> dict[str, int]:
    before = counters_snapshot()
    for record in records:
        watch.emit(record)
    return series_by(counters_delta(before, counters_snapshot()), _FAILURES, "reason_code")


_OTEL_ERROR = "opentelemetry.exporter.otlp.proto.http.trace_exporter"
_REJECTED = "Failed to export %s batch code: %s, reason: %s"
_GAVE_UP = "Failed to export %s batch due to timeout, max retries or shutdown."
_TRANSIENT = "Transient error %s encountered while exporting %s batch, retrying in %.2fs."


class _ReadTimeout(Exception):  # named like the requests class: the watch reads class names
    pass


_ReadTimeout.__name__ = "ReadTimeout"


class _Timeout(Exception):
    pass


_Timeout.__name__ = "Timeout"


class _ConnectionError(Exception):
    pass


_ConnectionError.__name__ = "ConnectionError"


def test_the_watch_recognises_the_sdk_s_own_failure_records_by_reason() -> None:
    watch = ExportFailureWatch()
    rejected = _record(_OTEL_ERROR, logging.ERROR, _REJECTED, ("spans", 500, "Server Error"))
    assert _failures_after(watch, rejected) == {"export_rejected": 1}
    unreachable = _record(_OTEL_ERROR, logging.ERROR, _GAVE_UP, ("spans",))
    assert _failures_after(watch, unreachable) == {"export_unreachable": 1}
    timed_out = _record(_OTEL_ERROR, logging.WARNING, _TRANSIENT, (_ReadTimeout(), "spans", 1.0))
    assert _failures_after(watch, timed_out) == {}  # a retry in progress is not yet a failure
    assert _failures_after(watch, unreachable) == {"export_timeout": 1}
    assert _failures_after(watch, unreachable) == {"export_unreachable": 1}  # the memo is spent
    refused = _record(_OTEL_ERROR, logging.WARNING, _TRANSIENT, (_ConnectionError(), "s", 1.0))
    assert _failures_after(watch, refused, unreachable) == {"export_unreachable": 1}


def test_the_watch_classifies_an_exception_raised_by_the_exporter_by_its_class() -> None:
    watch = ExportFailureWatch()
    fixed = "Exception while exporting %s."
    sdk = "opentelemetry.sdk._shared_internal"
    cases = {
        "export_timeout": _Timeout(),
        "export_unreachable": _ConnectionError(),
        "export_rejected": ValueError("anything else"),
    }
    for reason, error in cases.items():
        record = _record(sdk, logging.ERROR, fixed, ("Span",), error)
        assert _failures_after(watch, record) == {reason: 1}


def test_a_logfire_retry_warning_counts_unless_it_follows_the_exporter_s_own_failure() -> None:
    watch = ExportFailureWatch()
    retrying = "Currently retrying %s failed export(s) (%s bytes)"
    alone = _record("logfire", logging.WARNING, retrying, (1, 400))
    assert _failures_after(watch, alone) == {"export_unreachable": 1}
    rejected = _record(_OTEL_ERROR, logging.ERROR, _REJECTED, ("spans", None, "HTTPError"))
    same_batch = _record("logfire", logging.WARNING, retrying, (1, 400))
    assert _failures_after(watch, rejected, same_batch) == {"export_rejected": 1}


def test_the_watch_ignores_everything_else_and_never_raises() -> None:
    watch = ExportFailureWatch()
    ignored = (
        _record("martes.obs", logging.ERROR, "Failed to export %s batch code: %s", ("s", 1)),
        _record(_OTEL_ERROR, logging.INFO, _REJECTED, ("spans", 500, "x")),
        _record(_OTEL_ERROR, logging.ERROR, "Failed to encode span batch: %s", ("x",)),
        _record("logfire", logging.WARNING, "Something else entirely", ()),
        _record("logfire", logging.ERROR, "Export and retry failed: %s", ("x",)),
        _record("httpx", logging.ERROR, _REJECTED, ("s", 1, "x")),
    )
    assert _failures_after(watch, *ignored) == {}
    broken = _record(_OTEL_ERROR, logging.ERROR, _REJECTED, ("only one",))  # args do not fit
    assert _failures_after(watch, broken) in ({"export_rejected": 1}, {})  # counted or ignored


def test_the_watch_keeps_no_record_text() -> None:
    watch = ExportFailureWatch()
    before = counters_snapshot()
    leaky = _record(_OTEL_ERROR, logging.ERROR, _REJECTED, ("spans", CANARY, CANARY))
    watch.emit(leaky)
    snapshot = counters_delta(before, counters_snapshot())
    assert CANARY not in repr(snapshot) and CANARY not in repr(vars(watch))


def test_the_watch_installs_once_on_the_sdk_loggers_and_removes_cleanly() -> None:
    remove_export_failure_watch()
    try:
        first = install_export_failure_watch()
        assert install_export_failure_watch() is first
        for name in ("opentelemetry", "logfire"):
            assert first in logging.getLogger(name).handlers
        assert first.level == logging.WARNING
    finally:
        remove_export_failure_watch()
    for name in ("opentelemetry", "logfire"):
        assert not [
            h for h in logging.getLogger(name).handlers if isinstance(h, ExportFailureWatch)
        ]


def _source_of(module: str) -> str:
    spec = importlib.util.find_spec(module)
    assert spec is not None and spec.origin is not None
    return Path(spec.origin).read_text(encoding="utf-8")


def test_the_formats_the_watch_matches_are_the_installed_sdk_s_own() -> None:
    http_client = _source_of("opentelemetry.exporter.otlp.common.http")
    assert _REJECTED in http_client and _GAVE_UP in http_client
    assert _TRANSIENT in http_client
    assert telemetry._OTEL_EXPORT_FAILED in _REJECTED
    assert telemetry._OTEL_GAVE_UP in _GAVE_UP
    assert telemetry._OTEL_TRANSIENT in _TRANSIENT
    assert f'"{telemetry._OTEL_BATCH_RAISED} %s."' in _source_of(
        "opentelemetry.sdk._shared_internal"
    )
    assert telemetry._LOGFIRE_RETRYING in _source_of("logfire._internal.exporters.otlp").replace(
        "'Currently retrying", '"Currently retrying'
    ).replace("bytes)'", 'bytes)"')


@pytest.fixture
def watched() -> Iterator[None]:
    remove_export_failure_watch()
    install_export_failure_watch()
    try:
        yield
    finally:
        remove_export_failure_watch()


def _export_one_span(port: int) -> None:
    exporter = OTLPSpanExporter(endpoint=f"http://127.0.0.1:{port}/v1/traces", timeout=2)
    provider = TracerProvider()
    provider.add_span_processor(BatchSpanProcessor(exporter))
    with provider.get_tracer("s49").start_as_current_span("canary-free"):
        pass
    provider.force_flush(10_000)
    provider.shutdown()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest.mark.usefixtures("watched")
def test_the_real_otlp_exporter_against_a_port_nothing_listens_on_is_counted_unreachable() -> None:
    before = counters_snapshot()
    _export_one_span(_free_port())  # a refusing listener: the connection is refused
    delta = counters_delta(before, counters_snapshot())
    assert series_by(delta, _FAILURES, "reason_code") == {"export_unreachable": 1}


@pytest.mark.usefixtures("watched")
def test_the_real_otlp_exporter_against_a_listener_that_answers_500_is_counted_rejected() -> None:
    class Refusing(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 (stdlib name)
            self.rfile.read(int(self.headers.get("content-length", 0)))
            self.send_response(500)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), Refusing)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        before = counters_snapshot()
        _export_one_span(int(server.server_address[1]))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    delta = counters_delta(before, counters_snapshot())
    assert series_by(delta, _FAILURES, "reason_code") == {"export_rejected": 1}
    assert series_total(delta, _FAILURES) == 1


_F38_CHILD = """
import json, socket, sys, threading, http.server
from pathlib import Path
from martes.obs import install_logging, run_scope, span
from martes.obs import telemetry
from martes.obs.alerts import AlertMonitor, AlertThresholds, WindowStore

install_logging(deployment="container")
data_dir = Path(sys.argv[1])
mode = sys.argv[2]
if mode == "refuse":
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # nothing listens: the connection is refused
else:
    class Answer500(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            self.send_response(500)
            self.end_headers()
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Answer500)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
# The product configure call, with the receiver address pointed at the local listener.
telemetry._target_base_url = lambda target, profile: f"http://127.0.0.1:{port}"
handle = telemetry.configure_telemetry(data_dir=data_dir, token=sys.argv[3])
monitor = AlertMonitor(WindowStore(data_dir), AlertThresholds.defaults())
monitor.start()
with run_scope("f38run"):
    with span("fetch", status_code=200):
        pass
    handle.end_run()  # the flush: the export is attempted here and fails
    results = monitor.finish("f38run")
rows = monitor.summary()[1]
export_row = [r for r in rows if r["alert_key"] == "alerts.export_failures"][0]
sys.stderr.write(json.dumps({"watch": handle.watch is not None, "export_row": export_row}))
"""


@pytest.mark.parametrize(
    ("mode", "reason"), [("refuse", "export_unreachable"), ("answer500", "export_rejected")]
)
def test_f38_a_refusing_listener_gives_export_failing_and_the_doctor_reads_failing(
    data_dir: Path, mode: str, reason: str
) -> None:
    result = run_python(_F38_CHILD, args=[str(data_dir), mode, FAKE_TOKEN], timeout=120.0)
    assert result.returncode == 0, result.stderr
    lines = [json.loads(line) for line in result.stdout.splitlines() if line]
    for raw in result.stdout.splitlines():
        if raw:
            assert validate_log_line(raw) == [], raw
    failing = [line for line in lines if line["event"] == "export_failing"]
    assert [(r["level"], r["reason_code"], r["run_id"]) for r in failing] == [
        ("warning", reason, "f38run")
    ]
    crossed = [line for line in lines if line["event"] == "alert_threshold_crossed"]
    assert [r["reason_code"] for r in crossed] == ["export_failures"]
    report = json.loads(result.stderr.splitlines()[-1])
    assert report["watch"] is True
    assert report["export_row"]["status"] == "failing"
    assert report["export_row"]["crossed"] == reason
    assert FAKE_TOKEN.encode() not in result.stdout + result.stderr

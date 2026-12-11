"""PT-11 (S-16): the daemon through the host gateway, five recorded limbs.

* **(a)** ``prog_pt11_gateway`` (engine): ``GET /api/version`` at ``MARTES_OLLAMA_URL`` (the
  ``host.docker.internal`` gateway); the resolved address, the status and the version are recorded.
  Holds iff the endpoint host is the gateway name, the status is 200, a version string came back
  and the resolved address is not a public one. Failing is routed to the review (Q-F).
* **(b)** On-host half: the listing for 11434 is loopback-only and ``OLLAMA_ORIGINS`` is unset or
  default (``host_controls.judge_listing_and_origins``; the origins reading covers the review's
  environment only, and says so).
* **(c)** Listener identity: ``read_listener_identity`` (read-only ``lsof`` at its fixed path, by
  port, then by pid for the executable) names the process owning the 11434 listener. Holds iff the
  executable's base name is ``ollama``. The home directory is masked to ``~``; the pid is not
  recorded. The daemon's reported version is recorded as ``daemon.expected_version``.
  **Conservative reading:** a base-name match shows the listener is a program named ``ollama``; it
  does not prove it is the *installed* Ollama (no package or signature check is made), and the
  record says so (``confirmation``).
* **(d)** Access-line fields: three read-only ``GET /api/version`` requests from the host; the
  daemon log is read for the approved access-fields limb only, over the padded window and each
  field is recorded yes/no (path, model field, timestamp with zone and resolution r). A log that
  does not cover the window, or cannot be read, is recorded as *unobservable* and logged as a
  weakening, not as a failure; a declined limb is ``not run (user declined)``.
* **(e)** A second process in the engine (``prog_pt11_second_process``; stdlib only, so it avoids
  C-04) reaches ``GET /api/tags`` (status and entry count; no tag name is recorded). If the
  probes limb is approved: ``POST /api/show`` on a nonexistent ``martes-test-`` name (checked
  absent from ``/api/tags`` first), and foreign ``Origin`` and ``Host`` headers on both
  routes, from the host and
  from the engine. No ``Authorization`` header, no chat. A limb not approved reads "not run (user
  declined)", which is not a failure. Recorded, never graded beyond "the base limb ran".

The three optional limbs are approved by a recorded decision; ``APPROVED_LIMBS`` names them so a
later decline is one explicit edit and reads "not run (user declined)" in the record.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from martes.llm.listen import ListenReport
from proving.cases.engine_controls import RunSummary
from proving.cases.host_controls import OriginsReading, judge_listing_and_origins
from proving.cases.outcome import CaseOutcome, record_limb
from proving.sinks.daemon_log import AccessFieldReport

__all__ = [
    "APPROVED_LIMBS",
    "DECLINED",
    "FOREIGN_HOST",
    "FOREIGN_ORIGIN",
    "ListenerIdentity",
    "ACCESS_APPROVAL",
    "PROBE_APPROVAL",
    "host_get",
    "host_probe_statuses",
    "host_version",
    "host_version_requests",
    "judge_pt11_a",
    "judge_pt11_b",
    "judge_pt11_c",
    "judge_pt11_d",
    "judge_pt11_e",
    "read_listener_identity",
]

APPROVED_LIMBS: Final = frozenset({"cp_u3_ii_access_fields", "cp_u3_iii_probes"})
"""A recorded decision approved three optional limbs; only the two PT-11 uses (the access fields
and the probes) are named here."""
ACCESS_APPROVAL: Final = "cp_u3_ii_access_fields"
PROBE_APPROVAL: Final = "cp_u3_iii_probes"
DECLINED: Final = "not run (user declined)"
FOREIGN_ORIGIN: Final = "http://pt11-foreign-origin.invalid"
FOREIGN_HOST: Final = "pt11-foreign-host.invalid"
_LSOF: Final = "/usr/sbin/lsof"
_ENVIRONMENT: Final = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
_HOST_REQUESTS: Final = 3
_MARGIN: Final = timedelta(seconds=2)


# ------------------------------------------------------------------------------------ (a)


def judge_pt11_a(engine: RunSummary | None) -> CaseOutcome:
    line = None if engine is None else engine.result("pt11_gateway")
    if line is None:
        return CaseOutcome.judged("PT-11.a", calls=(), failures=("gateway_result_missing",))
    f = line.fields
    failures: list[str] = []
    if f.get("endpoint_host") != "host.docker.internal":
        failures.append("endpoint_not_the_gateway_name")
    if f.get("status") != 200:
        failures.append("version_not_answered")
    version = str(f.get("version", ""))
    if not version:
        failures.append("version_missing")
    address = str(f.get("resolved_address", ""))
    if not address:
        failures.append("resolved_address_unrecorded")
    else:
        try:
            if ipaddress.ip_address(address).is_global:
                failures.append("resolved_address_is_public")
        except ValueError:
            failures.append("resolved_address_unparsable")
    return CaseOutcome.judged(
        "PT-11.a",
        calls=("engine:gateway_version",),
        failures=failures,
        measures={
            "endpoint_host": str(f.get("endpoint_host", "")),
            "resolved_address": address,
            "status": f.get("status") if isinstance(f.get("status"), int) else -1,
            "daemon.reported_version": version,
            "on_failure": "routed to the review (Q-F)",
        },
    )


# ------------------------------------------------------------------------------------ (b)


def judge_pt11_b(report: ListenReport | None, origins: OriginsReading) -> CaseOutcome:
    outcome = judge_listing_and_origins("PT-11.b", report, origins)
    measures = dict(outcome.measures)
    measures["gates"] = "PT-1; a non-loopback address stops the daemon lane (bind never widened)"
    return CaseOutcome.judged(
        "PT-11.b", calls=outcome.calls, failures=outcome.failures, measures=measures
    )


# ------------------------------------------------------------------------------------ (c)


@dataclass(frozen=True)
class ListenerIdentity:
    """The process owning the listener: its command name and executable path (no pid)."""

    command: str
    executable: str


def _fields(text: str, prefix: str) -> list[str]:
    return [ln[1:] for ln in text.splitlines() if ln.startswith(prefix)]


def read_listener_identity(
    port: int,
    *,
    run: Callable[[Sequence[str]], subprocess.CompletedProcess[str]] | None = None,
) -> ListenerIdentity | None:
    """The 11434 listener's command and executable via read-only ``lsof`` (``None``: unknown).

    Two listings at the fixed path: the listener by port (``-Fpc``: pid and command), then the pid's
    text (executable) row (``-Fn``). Nothing is opened or connected; no daemon file is read.
    """

    def default(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed absolute tool, fixed arguments, no shell
            list(argv),
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
            env=_ENVIRONMENT,
        )

    runner = run or default
    try:
        first = runner([_LSOF, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fpc"])
    except (OSError, subprocess.SubprocessError):
        return None
    pids = _fields(first.stdout, "p")
    commands = _fields(first.stdout, "c")
    if first.returncode not in (0, 1) or not pids or not pids[0].isdigit():
        return None
    try:
        second = runner([_LSOF, "-nP", "-p", pids[0], "-a", "-d", "txt", "-Fn"])
    except (OSError, subprocess.SubprocessError):
        return None
    paths = [p for p in _fields(second.stdout, "n") if p.startswith("/")]
    if second.returncode not in (0, 1) or not paths:
        return None
    return ListenerIdentity(commands[0] if commands else "", paths[0])


def mask_home(path: str, home: str | None = None) -> str:
    base = home if home is not None else str(Path.home())
    return "~" + path[len(base) :] if base and path.startswith(base.rstrip("/") + "/") else path


def judge_pt11_c(
    identity: ListenerIdentity | None, version: str | None, *, home: str | None = None
) -> CaseOutcome:
    if identity is None:
        return CaseOutcome.judged("PT-11.c", calls=(), failures=("listener_unidentified",))
    name = Path(identity.executable).name
    failures: list[str] = []
    if name.lower() != "ollama":
        failures.append("listener_is_not_ollama")
    if not version:
        failures.append("daemon_version_unrecorded")
    measures: dict[str, Any] = {
        "executable_name": name,
        "executable_path": mask_home(identity.executable, home),
        "listener_command": identity.command,
        "confirmation": "base-name match only; installed-Ollama not proven by package or signature",
    }
    if version:
        measures["daemon.expected_version"] = version
    return CaseOutcome.judged(
        "PT-11.c", calls=("host:listener_identity",), failures=failures, measures=measures
    )


# ------------------------------------------------------------------------------------ (d)


def window_for(first_start: datetime, last_end: datetime) -> tuple[datetime, datetime]:
    """The unpadded request window; the observer pads it by the margin and ``r``."""
    return first_start - _MARGIN, last_end + _MARGIN


def judge_pt11_d(
    report: AccessFieldReport | None,
    *,
    requests_made: int,
    declined: bool = False,
    log_readable: bool = True,
) -> CaseOutcome:
    if declined:
        return CaseOutcome.not_run("PT-11.d", DECLINED)
    if requests_made < 1:
        return CaseOutcome.judged("PT-11.d", calls=(), failures=("no_request_made",))
    measures: dict[str, Any] = {"host_requests": requests_made, "log_readable": log_readable}
    if (
        report is None
        or not log_readable
        or not report.access_lines_with_path
        and not report.timestamp
    ):
        measures.update(
            {
                "observable": False,
                "access_line_per_request_with_path": False,
                "model_field": False,
                "timestamp": False,
                "weakening": "access-line term unobservable; routed per PO-R4-01 (i)",
            }
        )
    else:
        measures.update(
            {
                "observable": True,
                "access_line_per_request_with_path": report.access_lines_with_path,
                "model_field": report.model_field,
                "timestamp": report.timestamp,
                "timezone": report.timezone or "none",
                "resolution_seconds": report.resolution_seconds
                if report.resolution_seconds is not None
                else -1.0,
                "covers_window": report.covers_window,
                "log_format": report.format or "none",
            }
        )
        if not report.model_field:
            measures["model_field_note"] = (
                "per-model term is martes-internal consistency (PO-R4-01 (ii))"
            )
        if not report.covers_window:
            measures["weakening"] = "the log does not cover the window"
    return CaseOutcome.recorded_only(
        "PT-11.d", calls=("host:gateway_version_requests",), measures=measures
    )


# ------------------------------------------------------------------------------------ host HTTP


def host_get(
    port: int,
    path: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    origin: str | None = None,
    host_header: str | None = None,
    connect: Callable[[str, int], http.client.HTTPConnection] | None = None,
) -> int | None:
    """One request to ``127.0.0.1:<port>``; the status, or ``None`` if none came back.

    No ``Authorization`` header is ever sent. ``host_header`` replaces the ``Host`` line (the
    default one is skipped); ``origin`` adds ``Origin``. Only the status is returned.
    """
    factory = connect or (lambda h, p: http.client.HTTPConnection(h, p, timeout=10.0))
    connection = factory("127.0.0.1", port)
    try:
        connection.putrequest(method, path, skip_host=host_header is not None)
        if host_header is not None:
            connection.putheader("Host", host_header)
        if origin is not None:
            connection.putheader("Origin", origin)
        if body is not None:
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        response.read(65536)
        return int(response.status)
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def host_version(
    port: int, *, connect: Callable[[str, int], http.client.HTTPConnection] | None = None
) -> str | None:
    """The daemon's reported version (``GET /api/version`` from the host), or ``None``."""
    factory = connect or (lambda h, p: http.client.HTTPConnection(h, p, timeout=10.0))
    connection = factory("127.0.0.1", port)
    try:
        connection.request("GET", "/api/version")
        response = connection.getresponse()
        body = response.read(65536)
        if response.status != 200:
            return None
        version = json.loads(body).get("version")
        return version if isinstance(version, str) and version else None
    except (OSError, http.client.HTTPException, ValueError, AttributeError):
        return None
    finally:
        connection.close()


def host_version_requests(
    port: int,
    *,
    count: int = _HOST_REQUESTS,
    get: Callable[..., int | None] | None = None,
    now: Callable[[], datetime] | None = None,
) -> tuple[int, datetime, datetime]:
    """``count`` read-only ``GET /api/version`` requests from the host: how many answered 200,
    the first request's start and the last one's end (UTC)."""
    send = get or host_get
    clock = now or (lambda: datetime.now(UTC))
    first = clock()
    answered = sum(1 for _ in range(count) if send(port, "/api/version") == 200)
    return answered, first, clock()


_SAFE_NAME: Final = re.compile(r"^martes-test-[a-z0-9]+-[0-9a-f]{8}$")


def host_probe_statuses(
    port: int,
    name: str,
    *,
    get: Callable[..., int | None] | None = None,
) -> dict[str, int | None]:
    """Status codes of the host-side limb of PT-11 (e): base ``/api/tags``, ``/api/show`` on a
    nonexistent name, and each route with a foreign ``Origin`` and with a foreign ``Host``."""
    if _SAFE_NAME.fullmatch(name) is None:
        raise ValueError("probe name is not a martes-test- name")
    send = get or host_get
    body = f'{{"model": "{name}"}}'.encode()
    return {
        "host_tags": send(port, "/api/tags"),
        "host_show": send(port, "/api/show", method="POST", body=body),
        "host_origin_tags": send(port, "/api/tags", origin=FOREIGN_ORIGIN),
        "host_origin_show": send(
            port, "/api/show", method="POST", body=body, origin=FOREIGN_ORIGIN
        ),
        "host_foreign_host_tags": send(port, "/api/tags", host_header=FOREIGN_HOST),
        "host_foreign_host_show": send(
            port, "/api/show", method="POST", body=body, host_header=FOREIGN_HOST
        ),
    }


# ------------------------------------------------------------------------------------ (e)

_ENGINE_STATUS_FIELDS: Final = (
    "tags_status",
    "show_status",
    "origin_tags_status",
    "origin_show_status",
    "foreign_host_tags_status",
    "foreign_host_show_status",
)


def judge_pt11_e(
    engine: RunSummary | None,
    host: Mapping[str, int | None] | None,
    *,
    probes_approved: bool = True,
) -> CaseOutcome:
    line = None if engine is None else engine.result("pt11_second_process")
    if line is None:
        return CaseOutcome.judged("PT-11.e", calls=(), failures=("second_process_result_missing",))
    f = line.fields
    failures: list[str] = []
    calls = ["engine:second_process_tags"]
    measures: dict[str, Any] = {
        "second_process": "stdlib http.client, avoids C-04",
        "authorization_header_sent": False,
        "tags_status": f.get("tags_status") if isinstance(f.get("tags_status"), int) else -1,
        "tags_entries": f.get("tags_entries") if isinstance(f.get("tags_entries"), int) else -1,
    }
    if f.get("tags_status") != 200:
        failures.append("second_process_did_not_reach_tags")
    if not probes_approved:
        measures["probes"] = DECLINED
        # the pin: a limb that was not approved reads "not run (user declined)"; not a failure
        record_limb(measures, "cp_u3_iii_probes", "not_run", reason=DECLINED, optional=True)
    else:
        if f.get("name_absent") is not True:
            failures.append("probe_name_present_in_tags")
        else:
            calls.append("engine:probes")
            for name in _ENGINE_STATUS_FIELDS[1:]:
                value = f.get(name)
                measures[f"engine_{name}"] = value if isinstance(value, int) else -1
        if host is None:
            failures.append("host_probes_missing")
        else:
            calls.append("host:probes")
            for key, value in host.items():
                measures[key + "_status"] = value if value is not None else -1
    measures["chat_requests_sent"] = 0
    return CaseOutcome.recorded_only("PT-11.e", calls=calls, measures=measures, failures=failures)

"""Service readiness: ``require_receiver_ready`` (L2b) and ``require_qdrant_ready`` (L3).

The pinned collector image cannot carry a healthcheck (no shell, no probe binary; deploy
e71dfc6), so ``up --wait otlp-receiver`` means only "running". Readiness is a TCP connect to
``otlp-receiver:4318`` from a one-off test-runner container on the compose ``internal``
network (``programs/prog_receiver_ready.py``), retried a bounded number of times.

Call it after the receiver is up and before the first telemetry-sending leg, on a canary
launcher, because a secrets-file launcher refuses test-runner one-offs::

    h.execute(launcher, ["up", "-d", "--wait", "otlp-receiver"])
    readiness = require_receiver_ready(launcher, name=<a martes-... container name>)
    h.record.observe("receiver-ready", readiness.as_data())

When the receiver never listens, the call raises ``RunnerRefused("receiver_not_ready", <why>)``.
``<why>`` is one of:

* ``not_listening``: every attempt failed;
* ``probe_exit_status``: the probe or its container exited with neither 0 nor 3;
* ``probe_result_invalid``: the output was not exactly one valid ``receiver_ready`` line,
  parsed with the ``martes.result/1`` validator.

**Qdrant (L3, V14-22).** The compose file gives Qdrant no healthcheck either, so
``up --wait qdrant`` also means only "running". ``require_qdrant_ready`` sends ``GET /readyz``
to ``qdrant:6333`` from a test-runner one-off (``programs/prog_qdrant_ready.py``), retried a
bounded number of times. No API key is sent: at the pinned v1.20.1, ``/readyz`` is exempt from
auth and answers 200 only when every shard is ready, else 503. Call it after ``up`` and before
the first leg that reaches Qdrant::

    h.execute(launcher, ["up", "-d", "--wait", "qdrant"])
    readiness = require_qdrant_ready(launcher, name=<a martes-... container name>)
    h.record.observe("qdrant-ready", readiness.as_data())

The call refuses with ``RunnerRefused("qdrant_not_ready", <why>)``. ``<why>`` is one of:

* ``not_reachable``: every attempt failed to connect or resolve;
* ``not_ready_status``: the last answer was a status other than 200, such as 503;
* ``auth_required``: 401 or 403, so the route wanted a key. The probe stops at once and never
  sends a key;
* ``probe_exit_status`` or ``probe_result_invalid``, as for the receiver.

Each probe container is removed in every case, and each run is pin-guarded like every other
one-off. Every docker command of a probe, the ``run`` and the ``rm``, goes through
``launcher.execute``, so a session launcher's ``CommandLog`` writes its evidence line.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from proving.runner.errors import RunnerRefused
from proving.runner.results import parse_cli_output

if TYPE_CHECKING:
    from proving.runner.compose import ComposeLauncher

__all__ = [
    "PROBE_PROGRAM_PATH",
    "QDRANT_NOT_READY",
    "QDRANT_PROBE_PROGRAM_PATH",
    "RECEIVER_NOT_READY",
    "QdrantReadiness",
    "ReceiverReadiness",
    "probe_source",
    "qdrant_probe_source",
    "require_qdrant_ready",
    "require_receiver_ready",
]

PROBE_PROGRAM_PATH: Final = Path(__file__).resolve().parent / "programs" / "prog_receiver_ready.py"
QDRANT_PROBE_PROGRAM_PATH: Final = PROBE_PROGRAM_PATH.parent / "prog_qdrant_ready.py"
RECEIVER_NOT_READY: Final = "receiver_not_ready"
QDRANT_NOT_READY: Final = "qdrant_not_ready"
QDRANT_COMMAND: Final = "qdrant_ready"
QDRANT_ROUTE: Final = "/readyz"
QDRANT_AUTH_ERRORS: Final = frozenset({"status_401", "status_403"})
COMMAND: Final = "receiver_ready"
FIELDS: Final = frozenset({"ready", "attempts", "last_error"})
MAX_ATTEMPTS: Final = 120
NOT_READY_EXIT: Final = 3


def probe_source() -> str:
    return PROBE_PROGRAM_PATH.read_text(encoding="utf-8")


def qdrant_probe_source() -> str:
    return QDRANT_PROBE_PROGRAM_PATH.read_text(encoding="utf-8")


@dataclass(frozen=True)
class ReceiverReadiness:
    attempts: int
    max_attempts: int

    def as_data(self) -> dict[str, object]:
        return {"ready": True, "attempts": self.attempts, "max_attempts": self.max_attempts}


@dataclass(frozen=True)
class QdrantReadiness:
    attempts: int
    max_attempts: int

    def as_data(self) -> dict[str, object]:
        return {
            "ready": True,
            "route": QDRANT_ROUTE,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
        }


@dataclass(frozen=True)
class _Probe:
    """One readiness target: its program, result command and refusal code."""

    target: str
    program: Path
    command: str
    refusal: str
    timeout_name: str


_RECEIVER: Final = _Probe(
    "receiver", PROBE_PROGRAM_PATH, COMMAND, RECEIVER_NOT_READY, "connect_timeout"
)
_QDRANT: Final = _Probe(
    "qdrant", QDRANT_PROBE_PROGRAM_PATH, QDRANT_COMMAND, QDRANT_NOT_READY, "request_timeout"
)


def _check_bounds(probe: _Probe, attempts: int, interval: float, timeout: float) -> None:
    code = f"{probe.target}_probe_bounds_invalid"
    if type(attempts) is not int or not 1 <= attempts <= MAX_ATTEMPTS:
        raise RunnerRefused(code, "attempts")
    if not 0.1 <= float(interval) <= 5.0:
        raise RunnerRefused(code, "interval")
    if not 0.1 <= float(timeout) <= 5.0:
        raise RunnerRefused(code, probe.timeout_name)


def _parse(probe: _Probe, stdout: bytes) -> tuple[bool, int, str]:
    invalid = RunnerRefused(probe.refusal, "probe_result_invalid")
    try:
        output = parse_cli_output(stdout)
    except (ValueError, RunnerRefused):
        raise invalid from None
    if output.log_records or output.unadmitted or len(output.results) != 1:
        raise invalid
    line = output.results[0]
    fields = dict(line.fields)
    if line.command != probe.command or set(fields) != FIELDS:
        raise invalid
    ready, attempts, last = fields["ready"], fields["attempts"], fields["last_error"]
    if type(ready) is not bool or type(attempts) is not int or type(last) is not str:
        raise invalid
    return ready, attempts, last


def parse_probe_result(stdout: bytes) -> tuple[bool, int, str]:
    """``(ready, attempts, last_error)`` of the receiver probe's single result line, or
    ``receiver_not_ready`` with detail ``probe_result_invalid``."""
    return _parse(_RECEIVER, stdout)


def parse_qdrant_probe_result(stdout: bytes) -> tuple[bool, int, str]:
    """As ``parse_probe_result``, for the Qdrant probe (``qdrant_not_ready``)."""
    return _parse(_QDRANT, stdout)


def _run_probe(
    probe: _Probe,
    launcher: ComposeLauncher,
    *,
    name: str,
    attempts: int,
    interval: float,
    timeout: float,
) -> tuple[bool, int, str]:
    """Run ``probe`` in a test-runner one-off: ``(ready, attempts used, last_error)``."""
    _check_bounds(probe, attempts, interval, timeout)
    command = [
        "python",
        "-c",
        probe.program.read_text(encoding="utf-8"),
        str(attempts),
        repr(float(interval)),
        repr(float(timeout)),
    ]
    invocation = launcher.run(
        "test-runner", command, name=name, profiles=("proving",), credentials=()
    )
    try:
        result = launcher.execute(invocation)
    finally:
        launcher.execute(launcher.remove_command(name))
    if result.returncode not in (0, NOT_READY_EXIT):
        raise RunnerRefused(probe.refusal, "probe_exit_status")
    ready, used, last = _parse(probe, result.stdout)
    if ready != (result.returncode == 0) or not 1 <= used <= attempts:
        raise RunnerRefused(probe.refusal, "probe_result_invalid")
    return ready, used, last


def require_receiver_ready(
    launcher: ComposeLauncher,
    *,
    name: str,
    attempts: int = 30,
    interval: float = 1.0,
    connect_timeout: float = 1.0,
) -> ReceiverReadiness:
    """Probe ``otlp-receiver:4318`` from the test-runner; refuse ``receiver_not_ready``."""
    ready, used, _last = _run_probe(
        _RECEIVER,
        launcher,
        name=name,
        attempts=attempts,
        interval=interval,
        timeout=connect_timeout,
    )
    if not ready:
        raise RunnerRefused(RECEIVER_NOT_READY, "not_listening")
    return ReceiverReadiness(attempts=used, max_attempts=attempts)


def require_qdrant_ready(
    launcher: ComposeLauncher,
    *,
    name: str,
    attempts: int = 30,
    interval: float = 1.0,
    request_timeout: float = 2.0,
) -> QdrantReadiness:
    """``GET /readyz`` on ``qdrant:6333`` from the test-runner, with no key; refuse
    ``qdrant_not_ready`` (see the module docstring for the sub-reasons)."""
    ready, used, last = _run_probe(
        _QDRANT,
        launcher,
        name=name,
        attempts=attempts,
        interval=interval,
        timeout=request_timeout,
    )
    if not ready:
        if last in QDRANT_AUTH_ERRORS:
            raise RunnerRefused(QDRANT_NOT_READY, "auth_required")
        if last.startswith("status_"):
            raise RunnerRefused(QDRANT_NOT_READY, "not_ready_status")
        raise RunnerRefused(QDRANT_NOT_READY, "not_reachable")
    return QdrantReadiness(attempts=used, max_attempts=attempts)

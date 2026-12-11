"""The host side of a live case (plan S-13; S-12b runner; CP-D1 item 10; CP-D0 C5; M-2).

``LiveHarness`` is one proving run for one case, on the host:

* ``LiveHarness.open(spec, authorisation)`` starts a ``ProvingSession`` for the authorised step
  (fresh run id; every credential a ``CANARY-`` value in memory; the two ephemeral keys known
  only by key id) and loads the S-14p image pins from ``MARTES_PROVING_PINS``;
* ``launcher(site=..., ollama_url=...)`` -- a canary-only ``ComposeLauncher`` (S-12b: the real
  ``.env`` is never read; ``config``/``inspect`` are refused). ``site`` is a test layer written by
  ``layer``; it reaches the engine as ``MARTES_SITE_CONFIG``, bound read-only at
  ``/etc/martes/site.toml``. ``ollama_url`` defaults to ``http://host.docker.internal:11434``;
* ``record_images(launcher)`` -- the local image ids against the pins (CP-D1 item 10);
* ``run_engine`` / ``run_program`` -- a one-off engine container: a CLI command, or a program from
  ``proving/cases/engine/`` passed as ``python -c <source>`` (it imports only ``martes`` and the
  standard library; the engine image holds no test code);
* ``run_leg`` -- a one-off test-runner container running a registered leg
  (``python -m proving.cases``); the leg's JSON report comes back through the staging mount;
* ``conclude(spec, outcome, image=...)`` -- the outcome into the run record. A passing outcome on
  an image whose id differs from its pin is turned into a failure
  (``result_on_superseded_digest``): it does not count toward the DoD;
* ``base_site()`` -- the run's generated base site layer (``proving.cases.site``), built once,
  recorded as ``site-base``; ``layer`` derives every test layer from it;
* **a pin breach** (D4; ``ImagePinBreach`` from the session's ``PinGuard``) never crashes a case:
  the command's own output is kept, the harness is stopped, every later one-off or ``up`` is
  recorded as not run (``session_stopped``) instead of being sent, and ``conclude`` turns any
  outcome into a failure carrying ``image_changed_during_run`` (the run record is already not
  credited, ``RunRecord.stop``);
* **a failed timeout clean-up** (fixL6b; ``ContainerCleanupFailed`` from the launcher) stops
  the session the same way: the error is raised to the case that hit it, the session's
  ``SessionHalt`` refuses every later ``run`` and ``up``, every later one-off or ``up`` here is
  recorded as not run (``session_stopped``), and ``conclude`` turns any later outcome into a
  failure carrying ``container_cleanup_failed``;
* ``finish`` -- writes the run record once and, when ``MARTES_PROVING_EVIDENCE`` names a
  directory (``python -m proving.runner live --evidence``), saves every captured stream there
  (``logs/<run_id>/``, M-2, after the real-credential check) with an ``index.json`` of names,
  byte counts, sha256 and canary counts;
* ``streams`` -- every stdout, stderr and container log captured, as sink-set members
  (``stream`` / ``container_log``); ``save_logs`` writes them after an in-memory check for every
  real credential value of the host environment (M-2; C5), names and counts only on refusal.

Every container a case starts is named, its log-driver output is read, and it is removed. No
command prints an environment value, and no credential value is ever on a command line.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

from capture.capture import STAGING_ROOT
from capture.scrub import credential_hits
from proving.cases.authorise import LIVE_STEP_ENV, Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.counts import note_activity
from proving.cases.outcome import CaseOutcome
from proving.cases.receiver_watch import (
    RECEIVER_SERVICE,
    ReceiverObservation,
    observation_from,
)
from proving.cases.site import (
    SITE_ENV,
    bootstrap_of,
    fill_base,
    local_role_tags,
    supplied_layer,
    with_local_digests,
    with_overrides,
    write_layer,
)
from proving.runner.budget import LegBudget
from proving.runner.canary_env import CANARY_CREDENTIALS
from proving.runner.compose import (
    DEFAULT_SECRETS_FILE,
    CommandResult,
    CommandRunner,
    ComposeLauncher,
    subprocess_runner,
)
from proving.runner.errors import RunnerRefused
from proving.runner.ids import new_run_id
from proving.runner.pins import ImagePinBreach
from proving.runner.real_key import RealKeyCount, real_key_count
from proving.runner.receiver import require_qdrant_ready, require_receiver_ready
from proving.runner.record import RunRecord
from proving.runner.results import CliOutput, parse_cli_output
from proving.runner.session import ProvingSession
from proving.sinks.enumerator import BytesSink

__all__ = [
    "CONTAINER_DAEMON_URL",
    "CONTAINER_TESTS",
    "ENGINE_PROGRAMS",
    "IMAGE_REFERENCES",
    "LEG_BOOTSTRAP",
    "BREACH_REASON",
    "EVIDENCE_ENV",
    "PINS_ENV",
    "ContainerRun",
    "ImagePins",
    "LegRun",
    "LiveHarness",
    "compose_progress",
    "container_lines",
    "leg_failure",
    "not_ready_outcome",
    "program_failure",
    "container_path",
    "record_host_outcome",
]

PINS_ENV: Final = "MARTES_PROVING_PINS"
EVIDENCE_ENV: Final = "MARTES_PROVING_EVIDENCE"
BREACH_REASON: Final = "image_changed_during_run"
STOPPED_REASON: Final = "session_stopped"
NOT_SENT: Final = -1
"""The return code of a command the harness did not send because the session was stopped."""
CONTAINER_DAEMON_URL: Final = "http://host.docker.internal:11434"
SERVICE_VERBS: Final = frozenset({"up", "down", "logs", "stop", "rm"})
"""What ``LiveHarness.execute`` sends to Compose: never ``build`` or ``run`` (S28-05)."""
IMAGE_REFERENCES: Final[Mapping[str, str]] = {
    "engine": "martes-engine:m0",
    "test_runner": "martes-test-runner:m0",
    "otlp_receiver": "martes-otlp-receiver:m0",
    "parser": "martes-parser:m0",
    "qdrant": "martes-qdrant:m0",
}
CONTAINER_TESTS: Final = Path("/opt/martes/tests")
ENGINE_PROGRAMS: Final = Path(__file__).resolve().parent / "engine"
LEG_BOOTSTRAP: Final = (
    "import runpy, sys; sys.path.insert(0, '/opt/martes/tests'); "
    "runpy.run_module('proving.cases', run_name='__main__', alter_sys=True)"
)
_LABEL: Final = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*", re.ASCII)
_PROGRAM: Final = re.compile(r"[a-z][a-z0-9_]*", re.ASCII)
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_LOG_STAMP: Final = re.compile(rb"^\d{4}-\d{2}-\d{2}T[0-9:.]+Z ", re.ASCII)


_COMPOSE_STATE: Final = (
    rb"(?:Creating|Created|Starting|Started|Waiting|Healthy|Running|Recreate|Recreated"
    rb"|Stopping|Stopped|Removing|Removed)"
)
_COMPOSE_PROJECT_OBJECT: Final = re.compile(
    rb" (?:Network|Volume) martes_[a-z0-9][a-z0-9_.-]{0,62} " + _COMPOSE_STATE + rb" ?", re.ASCII
)
_COMPOSE_HEADER: Final = re.compile(rb"\[\+\] [A-Z][a-z]+ [0-9]{1,3}/[0-9]{1,3} ?", re.ASCII)


READINESS_PROBES: Final[Mapping[str, Callable[..., Any]]] = {
    "otlp-receiver": require_receiver_ready,
    "qdrant": require_qdrant_ready,
}
"""The runner's readiness probe per compose service a case brings up before its first leg."""


_SESSION_BASE_SITES: dict[tuple[str, str, str, str], tuple[dict[str, Any], dict[str, Any]]] = {}
"""One base site layer per pytest session (fixL2 (i)): keyed by step, staging root, the supplied
layer path and the pins path, holding the layer and the ``site-base`` observation of the run
that made the one model-list read."""


def run_ok(read: Mapping[str, Any]) -> bool:
    """A model-list read worth reusing: it was sent, exited 0 and the daemon answered 200."""
    return read.get("exit_code") == 0 and read.get("status") == 200


def compose_progress(stderr: bytes, container: str) -> tuple[bytes, int]:
    """T3: ``stderr`` without Compose's own progress lines, and how many there were.

    ``docker compose run`` writes its progress to the attached stderr, ahead of the container's
    own output: `` Container <this run's container name> Creating`` / ``Created`` (and the other
    lifecycle words), `` Network martes_<name> Creating`` / `` Volume martes_<name> ...`` for this
    compose project, and ``[+] Running n/m`` headers. Only those exact shapes are attributed to
    Compose: the container name must be this run's own, the network or volume this project's
    (``martes_``). Any other line, including a Compose line naming another container or an
    ``Image ... Pulling`` line, stays and is judged as the container's output. With quiet progress
    (no such lines) nothing is removed."""
    own = re.compile(
        rb" Container " + re.escape(container.encode("ascii")) + rb" " + _COMPOSE_STATE + rb" ?",
        re.ASCII,
    )
    kept: list[bytes] = []
    removed = 0
    for line in stderr.split(b"\n"):
        if (
            own.fullmatch(line)
            or _COMPOSE_PROJECT_OBJECT.fullmatch(line)
            or _COMPOSE_HEADER.fullmatch(line)
        ):
            removed += 1
            continue
        kept.append(line)
    return b"\n".join(kept), removed


def container_path(host_path: Path, *, staging_root: Path = STAGING_ROOT) -> str:
    """The test-runner path of a file under the host staging tree (the compose bind mount)."""
    relative = host_path.resolve().relative_to(staging_root.resolve())
    return str(CONTAINER_TESTS / "staging" / relative)


def container_lines(logs: bytes) -> bytes:
    """``docker logs --timestamps`` output with each line's timestamp prefix removed."""
    return b"\n".join(_LOG_STAMP.sub(b"", line) for line in logs.split(b"\n"))


def record_host_outcome(
    spec: CaseSpec,
    authorisation: Authorisation,
    outcome: CaseOutcome,
    *,
    staging_root: Path = STAGING_ROOT,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Write a host-only case's outcome (no image, no container) as its own run record."""
    run_id = new_run_id(authorisation.step_id)
    record = RunRecord(run_id=run_id, step_id=authorisation.step_id, key_ids={})
    record.record_versions()
    record.observe(spec.record_name, outcome.as_data())
    record.finish()
    path = staging_root / authorisation.step_id / run_id / "run_record.json"
    return record.write(path, environ=os.environ if environ is None else environ)


@dataclass(frozen=True)
class ImagePins:
    """The S-14p image ids (``sha256:<64 hex>``), by image kind."""

    pins: Mapping[str, str]

    @classmethod
    def load(cls, path: Path) -> ImagePins:
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise RunnerRefused("image_pins_invalid")
        pins: dict[str, str] = {}
        for kind in IMAGE_REFERENCES:
            value = document.get(kind)
            if value is None:
                continue
            if not isinstance(value, str) or _IMAGE_ID.fullmatch(value) is None:
                raise RunnerRefused("image_pin_invalid", kind)
            pins[kind] = value
        if "engine" not in pins or "test_runner" not in pins:
            raise RunnerRefused("image_pins_incomplete")
        return cls(pins)

    def pin(self, kind: str) -> str:
        if kind not in self.pins:
            raise RunnerRefused("image_pin_missing", kind)
        return self.pins[kind]


@dataclass(frozen=True)
class ContainerRun:
    """One one-off container: the attached run's result, its parsed output and its logs."""

    name: str
    result: CommandResult
    logs: CommandResult | None
    stopped: str | None = None
    """``image_changed_during_run`` (this command breached a pin) or ``session_stopped`` (not
    sent: an earlier command breached one); ``None`` for an ordinary run."""

    @property
    def exit_code(self) -> int:
        return self.result.returncode

    @property
    def output(self) -> CliOutput:
        """The ``martes.result/1`` and ``martes.log/1`` lines of the container's stdout."""
        if self.logs is not None:
            return parse_cli_output(container_lines(self.logs.stdout))
        return parse_cli_output(self.result.stdout)

    def fields(self, command: str, **match: object) -> Mapping[str, Any] | None:
        """The fields of the one ``command`` result line whose fields equal ``match``; else None."""
        found = [
            line.fields
            for line in self.output.results
            if line.command == command and all(line.fields.get(k) == v for k, v in match.items())
        ]
        return found[0] if len(found) == 1 else None

    @property
    def attached_stderr(self) -> bytes:
        """The attached stderr without Compose's own progress lines (``compose_progress``)."""
        return compose_progress(self.result.stderr, self.name)[0]

    @property
    def compose_lines(self) -> int:
        return compose_progress(self.result.stderr, self.name)[1]

    @property
    def stderr_output(self) -> CliOutput:
        if self.logs is not None:
            return parse_cli_output(container_lines(self.logs.stderr))
        return parse_cli_output(self.attached_stderr)


_DISPATCHER_KEYS: Final = (
    frozenset({"refused"}),
    frozenset({"stage", "refused"}),
    frozenset({"stage", "error_type", "reason_code"}),
    frozenset({"error_type", "reason_code"}),
)
_UNSAFE: Final = re.compile(r"[^a-z0-9_.:/-]", re.ASCII)


def _word(value: object) -> str:
    return _UNSAFE.sub("_", str(value).lower())[:40] or "none"


def leg_failure(leg: str, report: Mapping[str, Any] | None, run: ContainerRun) -> str | None:
    """Why a leg's report is unusable, as an outcome label; ``None`` for a leg's own report.

    ``leg_not_sent:<leg>:<reason>`` (session stopped), ``leg_no_report:<leg>:exit_<n>``,
    ``leg_refused:<leg>:<stage>:<code>``, ``leg_raised:<leg>:<stage>:<type>:<code>``."""
    name = _word(leg)
    if run.stopped == STOPPED_REASON:
        return f"leg_not_sent:{name}:{run.stopped}"
    if report is None:
        return f"leg_no_report:{name}:exit_{run.exit_code}"
    if frozenset(report) not in _DISPATCHER_KEYS:
        return None
    stage = _word(report.get("stage", "leg"))
    if "refused" in report:
        return f"leg_refused:{name}:{stage}:{_word(report['refused'])}"
    return f"leg_raised:{name}:{stage}:{_word(report['error_type'])}:{_word(report['reason_code'])}"


_RAISED_TYPE: Final = re.compile(
    rb"^([A-Za-z_][A-Za-z0-9_.]{0,80}(?:Error|Exception|Locked|Refused))(?::|$)"
)


def not_ready_outcome(spec: CaseSpec, failure: str) -> CaseOutcome:
    """The outcome of a case whose service never became ready: no leg ran, so no call; the
    readiness label (``qdrant_not_ready:<why>``, ``receiver_not_ready:<why>``) names why."""
    return CaseOutcome.judged(
        spec.case_id, calls=(), failures=(failure,), measures={"service_ready": False}
    )


def program_failure(program: str, run: ContainerRun) -> str | None:
    """Why an engine program left no result line, as an outcome label; ``None`` otherwise.

    ``program_not_sent:<program>:<reason>`` (session stopped) or
    ``program_no_result:<program>:exit_<n>[:<type>]``, where ``<type>`` is the exception class
    named by the last traceback line of its stderr (the class name only; never the message). A
    judge's ``*_reported_nothing`` is then never the only signal (fixL2 (iii), as T2 for legs)."""
    name = _word(program)
    if run.stopped == STOPPED_REASON:
        return f"program_not_sent:{name}:{run.stopped}"
    try:
        results = run.output.results
    except (ValueError, RunnerRefused):
        results = ()
    if results:
        return None
    label = f"program_no_result:{name}:exit_{run.exit_code}"
    stderr = container_lines(run.logs.stderr) if run.logs is not None else run.attached_stderr
    for line in reversed(stderr.strip().split(b"\n")):
        match = _RAISED_TYPE.match(line.strip())
        if match is not None:
            return f"{label}:{_word(match.group(1).decode('ascii').rsplit('.', 1)[-1])}"
    return label


def _merged(failures: Sequence[str], more: Sequence[str]) -> tuple[str, ...]:
    """``failures`` then ``more``, each once, without ``no_real_call_observed`` (which
    ``CaseOutcome.judged`` adds back itself when the outcome has no call)."""
    return tuple(f for f in dict.fromkeys((*failures, *more)) if f != "no_real_call_observed")


@dataclass(frozen=True)
class LegRun:
    """A test-runner leg: its container run and its JSON report.

    ``report`` is ``None`` when the leg wrote none or wrote only the dispatcher's own refusal or
    error report; ``failure`` then names why (``leg_failure``), so a judge's
    ``*_reported_nothing`` is never the only signal (T2)."""

    container: ContainerRun
    report: Mapping[str, Any] | None
    report_path: Path
    failure: str | None = None

    def require(self) -> Mapping[str, Any]:
        if self.report is None:
            raise RunnerRefused("leg_report_missing", self.container.name)
        return self.report


class LiveHarness:
    """See the module docstring."""

    def __init__(
        self,
        session: ProvingSession,
        *,
        pins: ImagePins,
        runner: CommandRunner = subprocess_runner,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.session = session
        self.pins = pins
        self._runner = runner
        self._environ = dict(os.environ if environ is None else environ)
        self.streams: list[BytesSink] = []
        self._counter = 0
        self._base_site: dict[str, Any] | None = None
        self.diagnostics: list[str] = []
        """Why a leg or engine program produced no usable report (``leg_failure``); added to a
        failing outcome's failures by ``conclude``."""
        self.breach: tuple[str, ...] = ()
        self.case_id = ""
        """The case this harness was opened for (``open`` sets it); names its daemon activity."""
        self.record = session.record
        self.record.record_versions()

    # ------------------------------------------------------------------ lifecycle

    @classmethod
    @contextmanager
    def open(
        cls,
        spec: CaseSpec,
        authorisation: Authorisation,
        *,
        runner: CommandRunner = subprocess_runner,
        environ: Mapping[str, str] | None = None,
        staging_root: Path = STAGING_ROOT,
    ) -> Iterator[LiveHarness]:
        env = dict(os.environ if environ is None else environ)
        if authorisation.case_id != spec.case_id or env.get(LIVE_STEP_ENV) != authorisation.step_id:
            raise RunnerRefused("authorisation_mismatch", spec.case_id)
        pins_path = env.get(PINS_ENV)
        if not pins_path:
            raise RunnerRefused("image_pins_unset", PINS_ENV)
        pins = ImagePins.load(Path(pins_path))
        session = ProvingSession.start(authorisation.step_id, staging_root=staging_root)
        harness = cls(session, pins=pins, runner=runner, environ=env)
        harness.case_id = spec.case_id
        harness.session.staging.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            yield harness
        finally:
            harness.finish()

    @property
    def step_id(self) -> str:
        return self.session.step_id

    @property
    def run_id(self) -> str:
        return self.session.run_id

    @property
    def staging(self) -> Path:
        return self.session.staging

    def container_path(self, host_path: Path) -> str:
        """The test-runner path of a file under this run's staging tree."""
        return container_path(host_path, staging_root=self.session.staging.parents[1])

    def evidence_directory(self) -> Path | None:
        """The directory ``live --evidence`` names (``MARTES_PROVING_EVIDENCE``), if any."""
        text = self._environ.get(EVIDENCE_ENV)
        return Path(text) if text else None

    def finish(self) -> Path | None:
        """Write the run record once (``run_record.json`` in the run's staging directory)."""
        path = self.session.record_path()
        if path.exists():
            return None
        evidence = self._environ.get(EVIDENCE_ENV)
        if evidence:
            self.record.observe("evidence-logs", self._save_evidence(Path(evidence)))
        self.record.finish()
        return self.record.write(path, environ=self._environ)

    def _save_evidence(self, evidence: Path) -> dict[str, Any]:
        directory = evidence / "logs" / self.run_id
        try:
            written = self.save_logs(directory)
        except RunnerRefused as refused:
            return {"saved": False, "reason": refused.reason_code}
        canaries = self.session.canaries()
        index = [
            {
                "name": path.name,
                "bytes": len(sink.data),
                "sha256": hashlib.sha256(sink.data).hexdigest(),
                "canary_count": canaries.count_bytes(sink.data),
            }
            for sink, path in zip(self.streams, written, strict=True)
        ]
        index_path = directory / "index.json"
        fd = os.open(index_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(index, sort_keys=True, indent=2) + "\n")
        return {"saved": True, "members": len(index)}

    # ------------------------------------------------------------------ pin breach (D4)

    @property
    def stopped(self) -> bool:
        guard = self.session.pin_guard
        breached = bool(self.breach) or (guard is not None and guard.stopped)
        return breached or self.session.halt.stopped

    def _breached(self, breach: ImagePinBreach) -> None:
        self.breach = tuple(sorted(set(self.breach) | set(breach.kinds)))

    def _breach_kinds(self) -> tuple[str, ...]:
        guard = self.session.pin_guard
        return tuple(sorted(set(self.breach) | set(guard.breached if guard else ())))

    def _not_sent(self, argv: Sequence[str]) -> CommandResult:
        return CommandResult(tuple(argv), NOT_SENT, b"", b"", 0.0, 0.0)

    # ------------------------------------------------------------------ configuration

    def layer(self, name: str, overrides: Mapping[str, Any]) -> Path:
        """A test site layer derived from the base layer, written to ``layers/<name>.toml``."""
        if _LABEL.fullmatch(name) is None:
            raise RunnerRefused("layer_name_invalid")
        doc = with_overrides(self.base_site(), overrides)
        return write_layer(doc, self.staging / "layers" / f"{name}.toml")

    def base_site(self) -> dict[str, Any]:
        """The run's base site layer, generated once (``proving.cases.site``; fixL1).

        Starts from ``MARTES_SITE_CONFIG`` if the host environment names one, else from an
        empty layer; fills the profile, data directory, log level and plan role tags it lacks;
        then reads each local role's digest from the daemon's model list (one ``GET /api/tags``
        through the product's daemon zone, ``engine/prog_site_tags.py``, on a bootstrap layer
        without the local roles) and fills it where unset. Written to ``layers/site-base.toml``
        and recorded as ``site-base``: source, keys filled, the read's outcome, the digests and
        the run that made the read (``read_by_run``).

        **Once per pytest session** (fixL2 (i)): a successful read (exit 0, status 200) is kept
        for the session, and every later harness of the same step, staging root, supplied layer
        and pins reuses that layer and records the first run's observation with
        ``reused: true`` instead of reading again, so the session's daemon contact before PT-0's
        first leg is one read, not one per case. A failed read is not kept (the next case reads
        again, and its record says so)."""
        if self._base_site is not None:
            return with_overrides(self._base_site, {})
        key = (
            self.step_id,
            str(self.session.staging.parents[1]),
            self._environ.get(SITE_ENV, ""),
            self._environ.get(PINS_ENV, ""),
        )
        cached = _SESSION_BASE_SITES.get(key)
        if cached is not None:
            doc, observation = cached
            write_layer(doc, self.staging / "layers" / "site-base.toml")
            self.record.observe("site-base", {**observation, "reused": True})
            self._base_site = with_overrides(doc, {})
            return with_overrides(doc, {})
        supplied = supplied_layer(self._environ)
        doc, filled = fill_base(supplied or {})
        roles = local_role_tags(doc)
        read: dict[str, Any] = {"made": False}
        observed: dict[str, str | None] = {}
        if roles:
            boot = write_layer(bootstrap_of(doc), self.staging / "layers" / "site-bootstrap.toml")
            argv = ["--run-id", self.run_id, *(f"{r}={t}" for r, t in sorted(roles.items()))]
            with self.launcher(site=boot) as launcher:
                run = self.run_program(launcher, "prog_site_tags", argv, label="site-tags")
            fields = run.fields("site_tags") or {}
            read = {
                "made": run.stopped is None,
                "exit_code": run.exit_code,
                "stopped": run.stopped,
                "status": fields.get("status"),
                "error_type": fields.get("error_type"),
                "reason_code": fields.get("reason_code"),
            }
            for role in roles:
                usable = fields.get(f"{role}_present") is True and (
                    fields.get(f"{role}_remote") is False
                )
                digest = fields.get(f"{role}_digest")
                observed[role] = digest if usable and isinstance(digest, str) else None
        doc, digests_filled = with_local_digests(doc, observed)
        write_layer(doc, self.staging / "layers" / "site-base.toml")
        observation = {
            "source": "supplied" if supplied is not None else "generated",
            "filled": filled + digests_filled,
            "local_roles": dict(sorted(roles.items())),
            "model_list_read": read,
            "observed_digests": dict(sorted(observed.items())),
            "read_by_run": self.run_id,
        }
        self.record.observe("site-base", {**observation, "reused": False})
        if read.get("made") and run_ok(read):
            _SESSION_BASE_SITES[key] = (with_overrides(doc, {}), observation)
        self._base_site = doc
        return with_overrides(doc, {})

    def launcher(
        self,
        *,
        site: Path,
        ollama_url: str = CONTAINER_DAEMON_URL,
        secrets_file: bool = False,
    ) -> ComposeLauncher:
        """A canary-only launcher whose containers read ``site`` as their site layer.

        ``site`` is required: without it compose would bind its default ``./site.toml``.
        ``ollama_url`` defaults to the container profile's daemon endpoint.

        ``secrets_file=True`` is for the real-key legs only (PT-3 at S-20, DOCTOR at S-26): the
        runner's launcher then passes ``MARTES_SECRETS_FILE=<DEFAULT_SECRETS_FILE>`` to the
        engine, and refuses (``secrets_file_not_authorised``) for every other step, PT-0 above
        all. The path is handed over as a path; nothing here opens, stats or hashes the file.
        """
        passthrough: dict[str, str] = {
            LIVE_STEP_ENV: self.step_id,
            "MARTES_SITE_CONFIG": str(site.resolve()),
            "MARTES_OLLAMA_URL": ollama_url,
        }
        options: dict[str, Any] = {}
        if secrets_file:
            options["secrets_file"] = DEFAULT_SECRETS_FILE
        return self.session.launcher(
            runner=self._runner, base_environ=self._environ, passthrough=passthrough, **options
        )

    def record_images(
        self, launcher: ComposeLauncher, kinds: Sequence[str] = ("engine", "test_runner")
    ) -> dict[str, bool]:
        """Record each image kind's local id against its S-14p pin; ``True`` where they match."""
        matches: dict[str, bool] = {}
        for kind in kinds:
            reference = IMAGE_REFERENCES[kind]
            observed = launcher.image_id(reference)
            matches[kind] = self.record.record_image(
                kind, reference=reference, observed=observed, pinned=self.pins.pin(kind)
            )
        return matches

    # ------------------------------------------------------------------ containers

    def _name(self, label: str) -> str:
        if _LABEL.fullmatch(label) is None:
            raise RunnerRefused("container_label_invalid")
        self._counter += 1
        return f"martes-{self.step_id[2:].lower()}-{self.run_id}-{label}-{self._counter}"

    def _keep(self, name: str, result: CommandResult, kind: str) -> None:
        """``run``: the attached streams (``stream``); ``logs``: the log driver's output."""
        sink_kind: Literal["stream", "container_log"] = (
            "stream" if kind == "run" else "container_log"
        )
        self.streams.append(BytesSink(f"{name}-{kind}-stdout", sink_kind, result.stdout))
        self.streams.append(BytesSink(f"{name}-{kind}-stderr", sink_kind, result.stderr))

    def _one_off(
        self,
        launcher: ComposeLauncher,
        service: str,
        command: Sequence[str],
        *,
        label: str,
        profiles: Sequence[str],
        credentials: Sequence[str],
        budget: LegBudget | None = None,
        stdin: bytes | None = None,
    ) -> ContainerRun:
        name = self._name(label)
        invocation = launcher.run(
            service,
            command,
            name=name,
            profiles=profiles,
            credentials=credentials,
            extra_env_names=[LIVE_STEP_ENV] if service == "test-runner" else [],
            budget=budget,
            stdin=stdin is not None,
        )
        if self.stopped:
            return ContainerRun(
                name=name, result=self._not_sent(invocation.argv), logs=None, stopped=STOPPED_REASON
            )
        logs: CommandResult | None = None
        stopped: str | None = None
        started = datetime.now(UTC)
        try:
            try:
                if stdin is None:
                    result = launcher.execute(invocation)
                else:
                    result = launcher.execute_with_input(invocation, stdin)
            except ImagePinBreach as breach:
                self._breached(breach)
                stopped = BREACH_REASON
                result = self._breach_result(breach, invocation.argv)
            self._keep(name, result, "run")
            logs = launcher.execute(launcher.logs_command(name))
            self._keep(name, logs, "logs")
        finally:
            launcher.execute(launcher.remove_command(name))
            # every container run may touch the daemon: the bracketed windows keep clear of it
            note_activity(self.case_id, started, datetime.now(UTC))
        return ContainerRun(name=name, result=result, logs=logs, stopped=stopped)

    def _breach_result(self, breach: ImagePinBreach, argv: Sequence[str]) -> CommandResult:
        result = breach.result
        return result if isinstance(result, CommandResult) else self._not_sent(argv)

    def run_engine(
        self,
        launcher: ComposeLauncher,
        command: Sequence[str],
        *,
        label: str,
        credentials: Sequence[str] = CANARY_CREDENTIALS,
        stdin: bytes | None = None,
        budget: LegBudget | None = None,
    ) -> ContainerRun:
        """``docker compose run engine <command>`` (the engine's fd-filter entrypoint).

        ``stdin`` pipes bytes to the one-off's stdin in memory (``run -T``): the S-56 fetch's
        structural specs travel this way, never on a command line and never in a file. A
        ``budget`` sizes the one-off's timeout from the work (``LegBudget``; amendment 4 § 2);
        without one the launcher's fixed default applies, recorded ``launcher_default``."""
        return self._one_off(
            launcher,
            "engine",
            command,
            label=label,
            profiles=(),
            credentials=credentials,
            budget=budget,
            stdin=stdin,
        )

    def run_cli(
        self,
        launcher: ComposeLauncher,
        words: Sequence[str],
        *,
        label: str,
        credentials: Sequence[str] = CANARY_CREDENTIALS,
    ) -> ContainerRun:
        """``martes <words>`` in a one-off engine container."""
        return self.run_engine(
            launcher, ["python", "-m", "martes.cli", *words], label=label, credentials=credentials
        )

    def run_program(
        self,
        launcher: ComposeLauncher,
        program: str,
        args: Sequence[str] = (),
        *,
        label: str,
        credentials: Sequence[str] = CANARY_CREDENTIALS,
        stdin: bytes | None = None,
        budget: LegBudget | None = None,
    ) -> ContainerRun:
        """Run ``proving/cases/engine/<program>.py`` in the engine as ``python -c <source>``.

        ``stdin`` (in-memory bytes, ``run -T``) carries input the source reads from its stdin --
        the S-56 fetch's structural pinned-request specs (``prog_pin_evidence``), never member
        text and never a credential. A ``budget`` sizes the one-off's timeout from the work
        (``LegBudget``; amendment 4 § 2); without one the launcher default applies."""
        if _PROGRAM.fullmatch(program) is None:
            raise RunnerRefused("engine_program_invalid")
        source = (ENGINE_PROGRAMS / f"{program}.py").read_text(encoding="utf-8")
        run = self.run_engine(
            launcher,
            ["python", "-c", source, *args],
            label=label,
            credentials=credentials,
            budget=budget,
            stdin=stdin,
        )
        failure = program_failure(program, run)
        if failure is not None:
            self.diagnostics.append(failure)
        return run

    def run_leg(
        self,
        launcher: ComposeLauncher,
        leg: str,
        *,
        label: str,
        args: Mapping[str, str] | None = None,
        layer: Path | None = None,
        budget: LegBudget | None = None,
    ) -> LegRun:
        """Run the registered leg ``<module>.<function>`` in a one-off test-runner container.

        The container always receives the whole canary set (T2): the leg's
        ``ProvingSession.inside`` builds the session's canary set from every
        ``CANARY_CREDENTIALS`` name, so a partial set is refused (``canary_values_not_distinct``)
        before the leg starts. The secrets-file names never reach it (the launcher drops them)."""
        report_host = self.staging / "legs" / f"{label}-{self._counter + 1}.json"
        report_host.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        command = [
            "python",
            "-c",
            LEG_BOOTSTRAP,
            leg,
            "--step",
            self.step_id,
            "--run-id",
            self.run_id,
            "--out",
            self.container_path(report_host),
        ]
        if layer is not None:
            command += ["--layer", self.container_path(layer)]
        for key, value in (args or {}).items():
            command += ["--arg", f"{key}={value}"]
        run = self._one_off(
            launcher,
            "test-runner",
            command,
            label=label,
            profiles=("proving",),
            credentials=CANARY_CREDENTIALS,
            budget=budget,
        )
        report: Mapping[str, Any] | None = None
        if report_host.is_file():
            report = json.loads(report_host.read_text(encoding="utf-8"))
        failure = leg_failure(leg, report, run)
        if failure is not None:
            self.diagnostics.append(failure)
            report = None
        return LegRun(container=run, report=report, report_path=report_host, failure=failure)

    def execute(self, launcher: ComposeLauncher, argv: Sequence[str]) -> CommandResult:
        """A compose subcommand for a long-running service: ``up``, ``down``, ``logs``, ``stop``
        or ``rm``.

        No case builds an image: ``build`` is refused here (the only build entry is
        ``python -m proving.runner build --step S-14p``), a one-off goes through ``run_*``, and
        ``up`` always carries ``--no-build`` so a missing image is an error, never a build.
        """
        if not argv or argv[0] not in SERVICE_VERBS:
            raise RunnerRefused("harness_subcommand_refused", argv[0] if argv else None)
        if argv[0] == "up" and "--no-build" not in argv:
            argv = ["up", "--no-build", *argv[1:]]
        invocation = launcher.compose(argv, profiles=("proving",))
        if argv[0] == "up" and self.stopped:
            return self._not_sent(invocation.argv)
        try:
            result = launcher.execute(invocation)
        except ImagePinBreach as breach:
            self._breached(breach)
            result = self._breach_result(breach, invocation.argv)
        self.streams.append(BytesSink(f"compose-{self._counter}-stdout", "stream", result.stdout))
        self.streams.append(BytesSink(f"compose-{self._counter}-stderr", "stream", result.stderr))
        self._counter += 1
        return result

    def require_ready(self, launcher: ComposeLauncher, service: str, *, label: str) -> str | None:
        """The runner's readiness probe for ``service`` (``otlp-receiver``: TCP connect to 4318;
        ``qdrant``: ``GET /readyz``, no key), run from a test-runner one-off after ``up`` and
        before the first leg that reaches the service (``proving.runner.receiver``). Recorded as
        ``<service>-ready``. Returns ``None`` when ready; otherwise the label the case must
        conclude with instead of sending -- ``<reason>:<why>``, e.g.
        ``qdrant_not_ready:not_reachable`` -- also added to ``diagnostics``. Never raised, so
        the case concludes, not passed, by that reason (V14-22)."""
        probe = READINESS_PROBES.get(service)
        if probe is None:
            raise RunnerRefused("readiness_service_unknown", service)
        observation = f"{_word(service).replace('otlp-', '')}-ready"
        if self.stopped:
            label_text = f"{service.replace('otlp-', '')}_not_ready:{STOPPED_REASON}"
            self.diagnostics.append(label_text)
            return label_text
        name = self._name(label)
        try:
            readiness = probe(launcher, name=name)
        except RunnerRefused as refusal:
            self.record.observe(
                observation,
                {"ready": False, "refused": refusal.reason_code, "why": _word(refusal.name)},
            )
            failure = f"{_word(refusal.reason_code)}:{_word(refusal.name)}"
        except ImagePinBreach as breach:
            self._breached(breach)
            self.record.observe(observation, {"ready": False, "refused": BREACH_REASON})
            failure = f"{service.replace('otlp-', '')}_not_ready:{BREACH_REASON}"
        else:
            self.record.observe(observation, {"ready": True, **readiness.as_data()})
            return None
        self.diagnostics.append(failure)
        return failure

    def require_receiver(self, launcher: ComposeLauncher, *, label: str) -> str | None:
        """``require_ready(launcher, "otlp-receiver", label=label)``."""
        return self.require_ready(launcher, "otlp-receiver", label=label)

    def observe_receiver(self, launcher: ComposeLauncher) -> ReceiverObservation:
        """S28-02 (R1-02): whether an ``otlp-receiver`` container is running, through the
        runner's ``service_state`` listing (ids and states only; never ``inspect``, never
        ``config``). A refused or unreadable listing is ``unobservable``, never assumed absent."""
        try:
            listing = launcher.service_state(RECEIVER_SERVICE)
        except RunnerRefused as refusal:
            return observation_from(refused=refusal.reason_code)
        return observation_from(listing)

    def count_real_key(self, launcher: ComposeLauncher, *, receiver_ran: bool) -> RealKeyCount:
        """S28-02: count the real key's forms over every stream this harness captured and every
        file under the run's staging tree, inside an engine one-off on ``launcher`` (which must
        carry the secrets file and be entered). Call it after the real-key legs and before
        ``conclude`` (which writes the run record). Counts only come back; see
        ``proving.runner.real_key``."""
        return real_key_count(
            launcher,
            name=self._name("real-key-count"),
            streams=[sink.data for sink in self.streams],
            staging=self.staging,
            receiver_ran=receiver_ran,
        )

    # ------------------------------------------------------------------ outcomes and logs

    def conclude(self, spec: CaseSpec, outcome: CaseOutcome, *, image: str | None) -> CaseOutcome:
        """Record ``outcome``; a pass on a superseded image becomes a failure (CP-D1 item 10)."""
        if outcome.case_id != spec.case_id:
            raise RunnerRefused("outcome_case_mismatch", spec.case_id)
        if self.diagnostics and outcome.status == "fails":
            outcome = CaseOutcome.judged(
                spec.case_id,
                calls=outcome.calls,
                failures=_merged(outcome.failures, self.diagnostics),
                measures=outcome.measures,
            )
        kinds = self._breach_kinds()
        if kinds:
            outcome = CaseOutcome.judged(
                spec.case_id,
                calls=outcome.calls,
                failures=_merged(outcome.failures, (BREACH_REASON,)),
                measures={**outcome.measures, "pin_breach": list(kinds)},
            )
        halt = self.session.halt
        if halt.reason is not None:
            outcome = CaseOutcome.judged(
                spec.case_id,
                calls=outcome.calls,
                failures=_merged(outcome.failures, (halt.reason,)),
                measures={**outcome.measures, "session_halt": halt.reason},
            )
        data = outcome.as_data()
        if image is None:
            self.record.observe(spec.record_name, data)
            return outcome
        credited = self.record.add_result(spec.record_name, image=image, data=data)
        if credited or not outcome.passed:
            return outcome
        return CaseOutcome.judged(
            spec.case_id,
            calls=outcome.calls,
            failures=("result_on_superseded_digest",),
            measures=outcome.measures,
        )

    def save_logs(self, directory: Path) -> tuple[Path, ...]:
        """Write every captured stream to ``directory`` (M-2), after the real-credential check.

        A stream holding any real credential value of the host environment is not written; the
        refusal names the variable, never the value.
        """
        directory.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        for sink in self.streams:
            hits = credential_hits(sink.data, self._environ)
            if hits:
                raise RunnerRefused("stream_holds_credential", hits[0])
            path = directory / f"{sink.name}.log"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(sink.data)
            written.append(path)
        return tuple(written)

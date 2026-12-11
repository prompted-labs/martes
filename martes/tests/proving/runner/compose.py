"""Compose launches for proving runs, on a canary-only environment (plan S-12b; C5; N3-6).

The runner never executes anything live by itself: ``ComposeLauncher`` builds each command line
and environment, and a ``CommandRunner`` executes it (``subprocess_runner`` for live use by the
verifier; offline tests pass a recording runner). Every invocation holds to these rules:

**No read of the real secrets file.** Compose reaches ``martes/deploy/.env`` two ways: the
engine's optional ``env_file`` (``${MARTES_SECRETS_FILE:-/dev/null}``) and the project-directory
``.env`` that Compose loads for ``${...}`` interpolation. Both are closed:

* the child environment is built from an allowlist (``INHERITED_VARIABLES``) and never holds
  ``MARTES_SECRETS_FILE``, ``COMPOSE_ENV_FILES``, ``COMPOSE_FILE`` or any other ``COMPOSE_*``
  variable from the caller, so the engine's ``env_file`` resolves to ``/dev/null``;
* ``--env-file <empty file>`` is the first global option, before the subcommand: an explicit
  env file replaces the project-directory ``.env`` (compose-go ``cli/options.go``; Docker docs
  "overrides the default file path"). The file is a regular, empty, mode-0600 file in a private
  temporary directory, checked empty before every launch;
* ``COMPOSE_DISABLE_ENV_FILE=1`` is set as well ("Compose ignores the ``.env`` file").

**Canary values only.** Every credential reaches a container as ``-e NAME`` (the value comes from
the child environment, never from the command line), and the whole child environment must pass
``require_canary_environment`` (N3-6). The two ephemeral keys are canary values too (A10).

**An audit key file for the engine (S-41m; NQ-7).** The engine service bind-mounts
``${MARTES_AUDIT_KEY_FILE}`` at the container profile's ``audit.key_file`` and martes generates
the key into it at first use, so no key is passed as a credential and the retired
``MARTES_AUDIT_KEY`` variable is not the key. A session names one empty, owner-only (mode 0600)
file for all its launchers (``audit_key_file=``; ``ProvingSession.audit_key_file``), so every
engine run of the session signs and verifies the one chain under the one key. A launcher built
without one makes its own in its private temporary directory and removes it on exit.
``child_environment`` names the file as ``MARTES_AUDIT_KEY_FILE`` (a path, never a key). The key
martes writes there is per session and throwaway, and this process never reads it.

**No environment-rendering command.** ``config`` and ``inspect`` are refused, and so is any
subcommand outside ``ALLOWED_SUBCOMMANDS`` (C5: never capture ``docker compose config`` or
``docker inspect``). Image digests are read with ``docker image ls``; container logs with
``docker logs``.

**The secrets-file legs (S-20 PT-3, S-26 doctor; S-13 handoff H-1).** ``secrets_file=<path>``
is accepted only when ``step_id`` is in ``SECRETS_FILE_STEPS``; every other step, PT-0 above all,
is refused and keeps the closure above unchanged. For those two steps exactly one more variable
enters the child environment: ``MARTES_SECRETS_FILE=<path>``, which the compose file
interpolates into the engine's optional ``env_file``. Compose (on the Docker side of this
process) then loads that file into the engine container. This process never opens, reads,
stats or hashes the file: it handles the path as a string only. The default ``.env`` auto-read
stays disabled (the empty ``--env-file`` and ``COMPOSE_DISABLE_ENV_FILE=1`` are unchanged).
Because a ``-e NAME`` value overrides an ``env_file`` value, the credentials the secrets file
supplies (``SECRETS_FILE_CREDENTIALS``) are left out of the child environment and are never
passed with ``-e``; only the ``engine`` service may be ``run`` (the test-runner never receives
the file, N3-6). A secrets-file launcher also refuses ``up`` (``up_with_secrets_file``, C-3
Route A precondition P1): the key must never sit in a long-lived service container's
environment; a keyed launcher issues ``run`` one-offs only.

**Run and build go through their own entries (S28-05).** ``compose(["run", ...])`` is refused:
a one-off goes through ``run()`` (its engine-only and ``-e`` rules). ``build()`` is the image build
entry for S-14p (``python -m proving.runner build``): the same three-way closure, never with a
secrets file. ``stdin=True`` on ``run`` adds ``-T`` (no pseudo-TTY) so ``execute_with_input``
can pipe bytes in memory to the container (the PT-3 real-key count, S28-02). A
``MARTES_SITE_CONFIG`` with an env-style or key-material file name is refused.

**No build, no pull, and the pins hold (S28-05; D4).** compose.yaml has no ``build:`` section and
the local images carry ``pull_policy: never`` (S-10 fixL1). ``up`` also always carries
``--no-build --pull never``. With a ``PinGuard`` (``proving.runner.pins``; a session launcher
gets one from ``MARTES_PROVING_PINS``), every ``run`` and ``up`` is checked before and after:
the image id behind each pinned tag must equal its pin before (else ``image_pin_mismatch``,
nothing starts), and must be unchanged after (else ``ImagePinBreach``: the session stops and its
run is not credited). Without a guard, each local image the command needs must at least be
present (``image_absent``).

**A failed timeout clean-up stops the session (fixL6b).** A timed-out one-off container that
may still exist could keep calling the daemon, so it would break the no-concurrent-load rule for
every case after it. When the clean-up of a timed-out command is not known to have worked
(``cleanup_ok`` false: a step failed or timed out, or the clean-up was skipped, ambiguous,
unparsed or refused), the launcher halts its ``SessionHalt`` and raises ``ContainerCleanupFailed``
(``container_cleanup_failed``, a ``CommandTimeout``). From then on every ``run`` and ``up`` of
every launcher sharing that halt is refused with ``session_stopped``; clean-up commands (``ps``,
``logs``, ``rm``, ``stop``, ``down``) still run. A session launcher shares the session's halt,
and the session records the stop in its run record (``RunRecord.stop``).

**Image builds are ``docker build``, never Compose (S-14p).** ``docker_build(kind)`` builds one
image from ``martes/`` with the Dockerfile and tag of compose.yaml's header; the test-runner
is built from the engine image through the named build context ``engine_image``
(``docker-image://martes-engine:m0``). The order, the id checks and the pins file are the build
entry's (``python -m proving.runner build``).

**Preflight (``preflight_command``).** ``docker run --rm --pull never --network none`` of a
pinned image id, with the compose service's hardening (read-only root, tmpfs ``/tmp``, all
capabilities dropped, no new privileges, uid 10001), so a program can be started in its real
image with no network at all.

**Service state without rendering (R1-02).** ``service_state(service)`` lists the containers of
one Compose service with ``docker ps --all --filter label=... --format {{.ID}}\t{{.State}}``.
It returns ids and states only, with no ``inspect``, no ``config`` and no environment.

**Per-run receiver output (L2b, deploy e71dfc6).** Every ``up`` carries
``MARTES_RUN_ID=<the launcher's run id>`` in its child environment (set by the launcher, never
inherited; validated against ``^[a-z0-9][a-z0-9-]{0,62}$``, else ``receiver_run_id_invalid``).
The receiver therefore writes ``/data/<run id>/{spans,logs}.jsonl``. An ``up`` that would start
``otlp-receiver`` without a run id is refused (``receiver_run_id_missing``). Readiness is
``proving.runner.receiver.require_receiver_ready``: ``up --wait`` means only "running".

**Image tags.** Nobody builds the ``:m0`` tags outside ``python -m proving.runner build``. A
build elsewhere moves a tag off its pin, and every guarded command then refuses
(``image_pin_mismatch``) until the next re-pin.

**Quiet progress (L2, T3).** Every compose command carries the global ``--progress quiet``
(``docker compose --help``, Compose v5.4.0: "Set type of progress output (auto, tty, plain,
json, quiet)"), so Compose's own "Container ... Creating" lines do not mix into a container's
attached stderr.

**Per-command evidence (L2).** With a ``CommandLog`` (``proving.runner.evidence``; a session
launcher gets one from ``MARTES_PROVING_EVIDENCE``), every executed or refused command is
recorded: shaped argv, env names, closure booleans.

**Container logs stay readable.** ``run`` never passes ``--rm``: each one-off container has a
name, so its log-driver output can be read (``logs_command``) before it is removed
(``remove_command``). Compose's own ``logs`` is for the long-running services.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, ClassVar, Final, Protocol, cast

from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    SECRETS_FILE_VARIABLE,
    CanaryEnvironment,
    require_canary_environment,
)
from proving.runner.errors import RunnerRefused
from proving.runner.pins import (
    IMAGE_REFERENCES,
    ImageContent,
    ImagePinBreach,
    PinGuard,
    content_of,
)
from scans.code.product_scans import is_sensitive_name

if TYPE_CHECKING:
    from proving.runner.budget import LegBudget
    from proving.runner.evidence import CommandLog

__all__ = [
    "ALLOWED_SUBCOMMANDS",
    "AUDIT_KEY_FILE_VARIABLE",
    "BUILD_ORDER",
    "BUILT_IMAGES",
    "MARTES_ROOT",
    "COMPOSE_FILE",
    "DEFAULT_SECRETS_FILE",
    "FORBIDDEN_SUBCOMMANDS",
    "INHERITED_VARIABLES",
    "PROVING_PROFILE",
    "SECRETS_FILE_CREDENTIALS",
    "SECRETS_FILE_STEPS",
    "SCIENTIST_CONTAINER_PATH",
    "SCIENTIST_FILE_STEPS",
    "CommandResult",
    "CommandRunner",
    "InputCommandRunner",
    "ComposeInvocation",
    "ComposeLauncher",
    "SessionHalt",
    "CLEANUP_FAILED",
    "CLEANUP_NO_RUN_ID",
    "COMMAND_TIMEOUT",
    "CommandTimeout",
    "ContainerCleanupFailed",
    "PublishedPorts",
    "ServiceState",
    "subprocess_runner",
]

TESTS_ROOT: Final = Path(__file__).resolve().parents[2]
COMPOSE_FILE: Final = TESTS_ROOT.parent / "deploy" / "compose.yaml"
PROVING_PROFILE: Final = "proving"
DEFAULT_SECRETS_FILE: Final = COMPOSE_FILE.parent / ".env"
"""The documented location (plan amendment 1). Named here as a path only; never opened."""
SECRETS_FILE_STEPS: Final = frozenset({"S-20", "S-26", "S-56", "S-67", "S-73", "S-74", "S-75"})
"""Pinned by exact equality in ``test_testinfra_secrets_file`` and ``selftest.test_cases_core``:
the widening to ``S-56`` is the C-3 Route A amendment, one id, countable."""
SECRETS_FILE_CREDENTIALS: Final = ("MARTES_MP_KEY",)
SCIENTIST_FILE_STEPS: Final = frozenset({"S-74"})
"""The steps whose cases run the DoD 7 scientist-layer limbs (S-53b adjudication): test
infrastructure only -- the product already supports the scientist layer at C-01, and the
production engine reads its scientist file at the same configured home-relative path."""
SCIENTIST_CONTAINER_PATH: Final = "/home/martes/.config/martes/scientist.toml"
"""Where the read-only bind lands in the one-off container: ``HOME=/home/martes`` is pinned by
``deploy/engine/Dockerfile`` and the product's ``ConfigSources.scientist_file()`` default is the
home-relative ``.config/martes/scientist.toml`` (no env var exists for it in the product), so
the mounted file IS the configured path -- no product change and no new product env var."""
"""What the secrets file supplies (CP-U2): never overridden by a ``-e`` canary value."""
ALLOWED_SUBCOMMANDS: Final = frozenset({"run", "up", "down", "logs", "stop", "rm"})
FORBIDDEN_SUBCOMMANDS: Final = frozenset({"config", "inspect"})
# What a docker CLI needs from the caller's environment; nothing else is inherited.
INHERITED_VARIABLES: Final = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
)
PASSTHROUGH_VARIABLES: Final = ("MARTES_SITE_CONFIG", "MARTES_OLLAMA_URL", "MARTES_PROVING_STEP")
RUN_ID_VARIABLE: Final = "MARTES_RUN_ID"
"""Set by the launcher, never inherited: the receiver's per-run output directory (e71dfc6)."""
RECEIVER_RUN_ID: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}", re.ASCII)
RECEIVER_SERVICE: Final = "otlp-receiver"
DISABLE_ENV_FILE: Final = ("COMPOSE_DISABLE_ENV_FILE", "1")
_CONTAINER_NAME: Final = re.compile(r"martes-[a-z0-9]+(-[a-z0-9]+)*", re.ASCII)
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_EMPTY_FILE_NAME: Final = "compose-interpolation-empty"
_AUDIT_KEY_FILE_NAME: Final = "audit.key"
AUDIT_KEY_FILE_VARIABLE: Final = "MARTES_AUDIT_KEY_FILE"
"""Names the audit key file the engine service bind-mounts (``deploy/compose.yaml``)."""
BUILT_IMAGES: Final = {
    "engine": "martes-engine:m0",
    "parser": "martes-parser:m0",
    "qdrant": "martes-qdrant:m0",
    "otlp-receiver": "martes-otlp-receiver:m0",
    "test-runner": "martes-test-runner:m0",
}
"""The locally built images (``pull_policy: never`` in compose.yaml), by service."""
MARTES_ROOT: Final = COMPOSE_FILE.parent.parent
BUILD_ORDER: Final = ("engine", "test_runner", "otlp_receiver", "parser", "qdrant")
DOCKERFILES: Final = {
    "engine": "deploy/engine/Dockerfile",
    "test_runner": "deploy/test-runner/Dockerfile",
    "otlp_receiver": "deploy/otlp-receiver/Dockerfile",
    "parser": "deploy/parser/Dockerfile",
    "qdrant": "deploy/qdrant/Dockerfile",
}
ENGINE_BUILD_CONTEXT: Final = "engine_image"
GUARDED_VERBS: Final = frozenset({"run", "up"})
PROGRESS: Final = ("--progress", "quiet")
COMMAND_TIMEOUT: Final = "command_timed_out"
CLEANUP_FAILED: Final = "container_cleanup_failed"
CLEANUP_NO_RUN_ID: Final = "no_run_id"
CLEANUP_TIMEOUT: Final = 60.0
STOP_GRACE_SECONDS: Final = 10
NO_ATTESTATIONS: Final = ("--provenance=false", "--sbom=false")
_OWN_REPOS: Final = frozenset(ref.rsplit(":", 1)[0] for ref in IMAGE_REFERENCES.values())
_OWN_TAG: Final = re.compile(r"(?P<repo>[a-z0-9-]+):(?P<tag>m0|pin-[1-9][0-9]{0,3}(-rebuilt)?)")
PREFLIGHT_HARDENING: Final = (
    "--read-only",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,size=64m,mode=1777",  # noqa: S108 - the container's tmpfs, as compose
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--user",
    "10001:10001",
)
SERVICE_PROFILES: Final = {
    "engine": None,
    "parser": None,
    "qdrant": None,
    "otlp-receiver": PROVING_PROFILE,
    "test-runner": PROVING_PROFILE,
}
_UP_VALUE_OPTIONS: Final = frozenset({"--wait-timeout", "--timeout", "-t", "--scale", "--pull"})
_CONTAINER_STATES: Final = frozenset(
    {"created", "running", "paused", "restarting", "removing", "exited", "dead"}
)
_PROJECT: Final = "martes"


@dataclasses.dataclass(frozen=True)
class CommandResult:
    """One executed command: its argv, exit status, captured bytes and UTC epoch times."""

    argv: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    started_at: float
    ended_at: float


class CommandRunner(Protocol):
    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str], timeout: float
    ) -> CommandResult: ...


class InputCommandRunner(Protocol):
    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        *,
        input: bytes | None = None,  # noqa: A002 - subprocess.run's own name
    ) -> CommandResult: ...


def subprocess_runner(
    argv: Sequence[str],
    env: Mapping[str, str],
    timeout: float,
    *,
    input: bytes | None = None,  # noqa: A002 - subprocess.run's own name
) -> CommandResult:
    """Run ``argv`` with exactly ``env``, no shell; capture both streams. stdin is closed, or
    carries ``input`` (held in memory, never written to disk)."""
    exe = shutil.which(argv[0], path=env.get("PATH"))
    if exe is None:
        raise RunnerRefused("executable_not_found", argv[0])
    started = time.time()
    if input is None:
        proc = subprocess.run(  # noqa: S603 - fixed argv built by ComposeLauncher, no shell
            [exe, *argv[1:]],
            env=dict(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    else:
        proc = subprocess.run(  # noqa: S603 - fixed argv built by ComposeLauncher, no shell
            [exe, *argv[1:]],
            env=dict(env),
            input=input,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    return CommandResult(
        argv=tuple(argv),
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        started_at=started,
        ended_at=time.time(),
    )


@dataclasses.dataclass(frozen=True)
class ComposeInvocation:
    """A built command: argv (no credential value in it) and the exact child environment."""

    argv: tuple[str, ...]
    env: Mapping[str, str]
    timeout: float
    stdin: bool = False
    images: tuple[str, ...] = ()
    guarded: bool = False
    container: str | None = None
    """The one-off container this command starts (``run --name``): the only thing a timeout
    cleans up."""
    budget_basis: str = "launcher_default"
    """Where ``timeout`` came from: ``launcher_default``, or a ``LegBudget`` basis."""

    def __repr__(self) -> str:
        return f"ComposeInvocation(argv={self.argv!r}, env_names={sorted(self.env)!r})"


@dataclasses.dataclass(frozen=True)
class PublishedPorts:
    """The host ports martes' running containers publish (F-37), ports only.

    ``host_ports`` holds sorted unique ``(port, protocol)`` pairs; a range is expanded. The
    host address of a binding is not kept. ``exposed_only`` counts entries that expose a
    container port without publishing it. ``containers`` counts the listed containers."""

    host_ports: tuple[tuple[int, str], ...]
    exposed_only: int
    containers: int

    def as_data(self) -> dict[str, object]:
        return {
            "host_ports": [f"{port}/{proto}" for port, proto in self.host_ports],
            "exposed_only": self.exposed_only,
            "containers": self.containers,
        }


_PUBLISHED: Final = re.compile(
    r"(?:[0-9.]+|\[[0-9a-fA-F:]+\]|:*[0-9a-fA-F:]*):"
    r"(?P<host>[0-9]{1,5}(?:-[0-9]{1,5})?)->[0-9]{1,5}(?:-[0-9]{1,5})?/(?P<proto>tcp|udp|sctp)",
    re.ASCII,
)
_EXPOSED: Final = re.compile(r"[0-9]{1,5}(?:-[0-9]{1,5})?/(?:tcp|udp|sctp)", re.ASCII)


def _port_range(text: str) -> range:
    low, _, high = text.partition("-")
    first, last = int(low), int(high or low)
    if not 1 <= first <= last <= 65535:
        raise RunnerRefused("published_ports_unreadable", "port_range")
    return range(first, last + 1)


def parse_published_ports(stdout: bytes) -> PublishedPorts:
    """``docker ps --format {{.Ports}}`` output, one line per container; ``RunnerRefused`` on
    any entry that is neither a published binding nor an exposed port."""
    try:
        text = stdout.decode("ascii")
    except UnicodeDecodeError:
        raise RunnerRefused("published_ports_unreadable", "encoding") from None
    ports: set[tuple[int, str]] = set()
    exposed = 0
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for line in lines:
        for entry in filter(None, line.split(", ")):
            published = _PUBLISHED.fullmatch(entry)
            if published is not None:
                proto = published.group("proto")
                ports.update((p, proto) for p in _port_range(published.group("host")))
            elif _EXPOSED.fullmatch(entry) is not None:
                exposed += 1
            else:
                raise RunnerRefused("published_ports_unreadable", "entry")
    return PublishedPorts(tuple(sorted(ports)), exposed, len(lines))


@dataclasses.dataclass(frozen=True)
class ServiceState:
    """The containers of one Compose service: ids and states only."""

    service: str
    containers: tuple[tuple[str, str], ...]

    @property
    def running(self) -> bool:
        return any(state in {"running", "restarting", "paused"} for _, state in self.containers)


class CommandTimeout(RunnerRefused):
    """A command outlived its budget (fixL5, fixL6).

    ``cleanup`` records each step taken on the command's one-off container (argv and return
    code). ``cleanup_ok`` is false when that container may still exist: the cleanup was skipped,
    the listing failed, the listing was ambiguous, or a ``stop`` or ``rm`` failed.
    ``pins_changed`` holds the image kinds whose id changed under a guarded command, as found
    by the after-run pin check; it is ``None`` for an unguarded command."""

    REASON: ClassVar[str] = COMMAND_TIMEOUT

    def __init__(
        self,
        invocation: ComposeInvocation,
        cleanup: Sequence[Mapping[str, object]],
        *,
        cleanup_ok: bool,
        pins_changed: Sequence[str] | None,
    ) -> None:
        super().__init__(self.REASON, invocation.container or invocation.argv[1])
        self.budget_s = invocation.timeout
        self.budget_basis = invocation.budget_basis
        self.container = invocation.container
        self.cleanup = tuple(dict(step) for step in cleanup)
        self.cleanup_ok = cleanup_ok
        self.pins_changed = None if pins_changed is None else tuple(pins_changed)

    def summary(self) -> dict[str, object]:
        """The session-level summary of this timeout (the run record's ``timeouts``)."""
        return {
            "reason": self.reason_code,
            "container": self.container,
            "budget_s": self.budget_s,
            "budget_basis": self.budget_basis,
            "cleanup_ok": self.cleanup_ok,
            "pins_changed": None if self.pins_changed is None else list(self.pins_changed),
        }


class ContainerCleanupFailed(CommandTimeout):
    """A command timed out and its one-off container may still exist (``cleanup_ok`` false).
    The launcher's ``SessionHalt`` is halted: the session stops (fixL6b)."""

    REASON: ClassVar[str] = CLEANUP_FAILED


class SessionHalt:
    """Whether a session has been stopped by a failed timeout clean-up (fixL6b). Shared by every
    launcher of a session; once halted it stays halted, and the first reason is kept."""

    def __init__(self) -> None:
        self.reason: str | None = None
        self.container: str | None = None
        self._callbacks: list[Callable[[str, str | None], None]] = []

    @property
    def stopped(self) -> bool:
        return self.reason is not None

    def on_halt(self, callback: Callable[[str, str | None], None]) -> None:
        self._callbacks.append(callback)

    def halt(self, reason: str, container: str | None) -> None:
        if self.reason is None:
            self.reason, self.container = reason, container
        for callback in self._callbacks:
            callback(reason, container)

    def require_running(self) -> None:
        if self.reason is not None:
            raise RunnerRefused("session_stopped", self.reason)


class _GuardedTimeout(Exception):
    """Internal: a guarded command timed out; ``kinds`` are the pins the after-check reads."""

    def __init__(self, kinds: tuple[str, ...]) -> None:
        super().__init__("guarded_command_timed_out")
        self.kinds = kinds


class ComposeLauncher:
    """Builds and executes canary-only Compose commands. Use as a context manager: entering
    creates the empty interpolation file, leaving removes it."""

    def __init__(
        self,
        canary: CanaryEnvironment,
        *,
        runner: CommandRunner = subprocess_runner,
        compose_file: Path = COMPOSE_FILE,
        base_environ: Mapping[str, str] | None = None,
        passthrough: Mapping[str, str] | None = None,
        docker: str = "docker",
        timeout: float = 600.0,
        step_id: str | None = None,
        secrets_file: Path | None = None,
        scientist_file: Path | None = None,
        pin_guard: PinGuard | None = None,
        command_log: CommandLog | None = None,
        run_id: str | None = None,
        audit_key_file: Path | None = None,
        timeout_listener: Callable[[Mapping[str, object]], None] | None = None,
        halt: SessionHalt | None = None,
    ) -> None:
        if run_id is not None and (
            not isinstance(run_id, str) or RECEIVER_RUN_ID.fullmatch(run_id) is None
        ):
            raise RunnerRefused("receiver_run_id_invalid", RUN_ID_VARIABLE)
        self._run_id = run_id
        if audit_key_file is not None:
            key_text = str(audit_key_file)
            if not audit_key_file.is_absolute() or any(c in key_text for c in "\n\r\x00"):
                raise RunnerRefused("audit_key_file_path_invalid", AUDIT_KEY_FILE_VARIABLE)
        self._audit_key_file = audit_key_file
        if secrets_file is not None:
            if step_id not in SECRETS_FILE_STEPS:
                raise RunnerRefused("secrets_file_not_authorised", step_id or "no_step")
            text = str(secrets_file)
            if not secrets_file.is_absolute() or any(c in text for c in "\n\r\x00"):
                raise RunnerRefused("secrets_file_path_invalid")
        if scientist_file is not None:
            if step_id not in SCIENTIST_FILE_STEPS:
                raise RunnerRefused("scientist_file_not_authorised", step_id or "no_step")
            text = str(scientist_file)
            if not scientist_file.is_absolute() or any(c in text for c in "\n\r\x00"):
                raise RunnerRefused("scientist_file_path_invalid")
        self._step_id = step_id
        self._secrets_file = secrets_file
        self._scientist_file = scientist_file
        self._canary = canary
        self._runner = runner
        self._compose_file = compose_file
        self._base = dict(os.environ if base_environ is None else base_environ)
        extra = dict(passthrough or {})
        unknown = set(extra) - set(PASSTHROUGH_VARIABLES)
        if unknown:
            raise RunnerRefused("passthrough_not_allowed", sorted(unknown)[0])
        site = extra.get("MARTES_SITE_CONFIG")
        if site is not None and is_sensitive_name(Path(site).name):
            raise RunnerRefused("site_config_name_refused", "MARTES_SITE_CONFIG")
        self._passthrough = extra
        self._docker = docker
        self._timeout = timeout
        self._scratch: Path | None = None
        self._present: set[str] = set()
        self._guard = pin_guard
        self._log = command_log
        self._timeout_listener = timeout_listener
        self.halt = halt if halt is not None else SessionHalt()

    # ------------------------------------------------------------------ the empty env file

    def __enter__(self) -> ComposeLauncher:
        scratch = Path(tempfile.mkdtemp(prefix="martes-compose-"))
        empty = scratch / _EMPTY_FILE_NAME
        fd = os.open(empty, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if self._audit_key_file is None:
            # No session file: this launcher's own, empty and owner-only; martes fills it.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            os.close(os.open(scratch / _AUDIT_KEY_FILE_NAME, flags, 0o600))
        self._scratch = scratch
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        scratch, self._scratch = self._scratch, None
        if scratch is not None:
            (scratch / _EMPTY_FILE_NAME).unlink(missing_ok=True)
            (scratch / _AUDIT_KEY_FILE_NAME).unlink(missing_ok=True)
            scratch.rmdir()

    @property
    def interpolation_file(self) -> Path:
        """The empty file passed as ``--env-file``; refused unless it is empty and regular."""
        if self._scratch is None:
            raise RunnerRefused("launcher_not_entered")
        path = self._scratch / _EMPTY_FILE_NAME
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size != 0:
            raise RunnerRefused("interpolation_file_not_empty")
        return path

    # ------------------------------------------------------------------ environment

    def child_environment(self) -> dict[str, str]:
        """The exact environment of every docker command: allowlisted, canary-only."""
        env: dict[str, str] = {n: self._base[n] for n in INHERITED_VARIABLES if n in self._base}
        env.update(self._passthrough)
        env[DISABLE_ENV_FILE[0]] = DISABLE_ENV_FILE[1]
        env.update(self._canary.as_environment())
        if SECRETS_FILE_VARIABLE in env or any(
            k.startswith("COMPOSE_") and k != DISABLE_ENV_FILE[0] for k in env
        ):
            raise RunnerRefused("compose_environment_unsafe")
        if self._secrets_file is not None:
            for name in SECRETS_FILE_CREDENTIALS:
                env.pop(name, None)
        require_canary_environment(env)
        if self._secrets_file is not None:
            env[SECRETS_FILE_VARIABLE] = str(self._secrets_file)
        if self._audit_key_file is not None:
            env[AUDIT_KEY_FILE_VARIABLE] = str(self._audit_key_file)
        elif self._scratch is not None:
            env[AUDIT_KEY_FILE_VARIABLE] = str(self._scratch / _AUDIT_KEY_FILE_NAME)
        return env

    @property
    def secrets_file(self) -> Path | None:
        return self._secrets_file

    @property
    def scientist_file(self) -> Path | None:
        return self._scientist_file

    @property
    def pin_guard(self) -> PinGuard | None:
        return self._guard

    @property
    def command_log(self) -> CommandLog | None:
        return self._log

    @property
    def run_id(self) -> str | None:
        return self._run_id

    # ------------------------------------------------------------------ commands

    def compose(
        self, subcommand: Sequence[str], *, profiles: Sequence[str] = ()
    ) -> ComposeInvocation:
        """``docker compose --env-file <empty> -f <compose.yaml> [--profile P] <subcommand>``.

        ``run`` is refused here: a one-off goes through ``run()``."""
        if subcommand and subcommand[0] == "run":
            raise RunnerRefused("subcommand_refused", "run_outside_run_entry")
        if subcommand and subcommand[0] == "up":
            return self._up(subcommand, profiles)
        return self._compose(subcommand, profiles=profiles)

    def _up(self, subcommand: Sequence[str], profiles: Sequence[str]) -> ComposeInvocation:
        """``up --no-build ...``; the built images of the named services (or of every service
        the active profiles start, when none is named) must already be present.

        Refused on a secrets-file launcher (``up_with_secrets_file``): a keyed ``up`` would put
        the real key in a long-lived service container's environment. A keyed launcher may only
        ``run`` one-offs, engine-only."""
        if self._secrets_file is not None:
            raise RunnerRefused("up_with_secrets_file")
        words = list(subcommand[1:])
        if "--build" in words:
            raise RunnerRefused("subcommand_refused", "up_build")
        if "--pull" in words:
            at = words.index("--pull")
            if words[at + 1 : at + 2] != ["never"]:
                raise RunnerRefused("subcommand_refused", "up_pull")
        else:
            words[0:0] = ["--pull", "never"]
        if "--no-build" not in words:
            words.insert(0, "--no-build")
        services: list[str] = []
        skip = False
        for word in words:
            if skip:
                skip = False
            elif word in _UP_VALUE_OPTIONS:
                skip = True
            elif not word.startswith("-"):
                services.append(word)
        if not services:
            services = [
                name
                for name, profile in SERVICE_PROFILES.items()
                if profile is None or profile in profiles
            ]
        if RECEIVER_SERVICE in services and self._run_id is None:
            raise RunnerRefused("receiver_run_id_missing", RUN_ID_VARIABLE)
        images = tuple(BUILT_IMAGES[s] for s in services if s in BUILT_IMAGES)
        invocation = self._compose(["up", *words], profiles=profiles)
        env = dict(invocation.env)
        if self._run_id is not None:
            env[RUN_ID_VARIABLE] = self._run_id
        return dataclasses.replace(invocation, env=env, images=images, guarded=True)

    def _compose(
        self, subcommand: Sequence[str], *, profiles: Sequence[str] = ()
    ) -> ComposeInvocation:
        if not subcommand:
            raise RunnerRefused("subcommand_missing")
        verb = subcommand[0]
        if verb in FORBIDDEN_SUBCOMMANDS or verb not in ALLOWED_SUBCOMMANDS:
            raise RunnerRefused("subcommand_refused", verb)
        if any(part in FORBIDDEN_SUBCOMMANDS for part in subcommand[1:2]):
            raise RunnerRefused("subcommand_refused", subcommand[1])
        argv: list[str] = [
            self._docker,
            "compose",
            "--env-file",
            str(self.interpolation_file),
            "-f",
            str(self._compose_file),
            *PROGRESS,
        ]
        for profile in profiles:
            argv += ["--profile", profile]
        argv += list(subcommand)
        return ComposeInvocation(tuple(argv), self.child_environment(), self._timeout)

    def run(
        self,
        service: str,
        command: Sequence[str],
        *,
        name: str,
        profiles: Sequence[str] = (),
        credentials: Sequence[str] = CANARY_CREDENTIALS,
        extra_env_names: Sequence[str] = (),
        stdin: bool = False,
        budget: LegBudget | None = None,
    ) -> ComposeInvocation:
        """A one-off ``run`` of ``service``, named ``name`` and kept until ``remove_command``.

        ``budget`` sizes the command's timeout from the work (``LegBudget``); without one the
        launcher's default timeout applies, recorded as ``launcher_default``. On a timeout the
        container ``name`` is stopped and removed when it is this run's and the only match, the
        after-run pin check still runs, and ``CommandTimeout`` says whether the clean-up worked
        (``cleanup_ok``).

        Each credential in ``credentials`` is passed as ``-e NAME``: the value stays in the child
        environment, out of the command line. ``stdin=True`` adds ``-T`` (stdin piped, no TTY).
        With ``scientist_file`` set (the S-74 grid only), the one-off ``engine`` run carries a
        read-only bind of that file to the product's configured scientist path in the container
        (``SCIENTIST_CONTAINER_PATH``; read-only, engine runs only).
        """
        self._check_name(name)
        if self._secrets_file is not None:
            if service != "engine":
                raise RunnerRefused("secrets_file_service_refused", service)
            credentials = [c for c in credentials if c not in SECRETS_FILE_CREDENTIALS]
        names = list(credentials) + list(extra_env_names)
        missing = [n for n in extra_env_names if n not in self._passthrough]
        if missing or not set(credentials) <= set(CANARY_CREDENTIALS):
            raise RunnerRefused("run_environment_unknown")
        sub: list[str] = ["run", "--name", name]
        if stdin:
            sub.append("-T")
        if self._scientist_file is not None:
            if service != "engine":
                raise RunnerRefused("scientist_file_service_refused", service)
            sub += [
                "--mount",
                f"type=bind,src={self._scientist_file},dst={SCIENTIST_CONTAINER_PATH},readonly",
            ]
        for env_name in names:
            sub += ["-e", env_name]
        sub += [service, *command]
        invocation = self._compose(sub, profiles=profiles)
        image = BUILT_IMAGES.get(service)
        return dataclasses.replace(
            invocation,
            stdin=stdin,
            images=(image,) if image is not None else (),
            guarded=True,
            container=name,
            timeout=invocation.timeout if budget is None else budget.seconds,
            budget_basis="launcher_default" if budget is None else budget.basis,
        )

    def docker_build(
        self, kind: str, *, no_cache: bool = False, pull: bool = False
    ) -> ComposeInvocation:
        """``docker build -f <martes>/<Dockerfile> -t <tag> --provenance=false --sbom=false
        [--build-context engine_image=...] [--no-cache] [--pull] <martes>``: one image of the
        build entry. Attestations are off (L4): a provenance or SBOM attestation is a per-build
        manifest inside the image index, so it changes the image id of a fully cached rebuild.
        Refused on a secrets-file launcher."""
        if self._secrets_file is not None:
            raise RunnerRefused("build_with_secrets_file")
        if kind not in DOCKERFILES:
            raise RunnerRefused("build_kind_unknown", kind)
        argv: list[str] = [
            self._docker,
            "build",
            "-f",
            str(MARTES_ROOT / DOCKERFILES[kind]),
            "-t",
            IMAGE_REFERENCES[kind],
            *NO_ATTESTATIONS,
        ]
        if kind == "test_runner":
            engine = IMAGE_REFERENCES["engine"]
            argv += ["--build-context", f"{ENGINE_BUILD_CONTEXT}=docker-image://{engine}"]
        if no_cache:
            argv.append("--no-cache")
        if pull:
            argv.append("--pull")
        argv.append(str(MARTES_ROOT))
        return ComposeInvocation(tuple(argv), self.child_environment(), 3600.0)

    def preflight_command(
        self, image_id: str, command: Sequence[str], *, workdir: str | None = None
    ) -> ComposeInvocation:
        """``docker run --rm --pull never --network none <hardening> [-w DIR] -e NAME...
        <image id> <command>``: the image by its pinned id, no network, canary values only."""
        if _IMAGE_ID.fullmatch(image_id) is None:
            raise RunnerRefused("image_id_invalid")
        if self._secrets_file is not None:
            raise RunnerRefused("preflight_with_secrets_file")
        argv: list[str] = [
            self._docker,
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            "none",
            *PREFLIGHT_HARDENING,
        ]
        if workdir is not None:
            argv += ["--workdir", workdir]
        for name in CANARY_CREDENTIALS:
            argv += ["-e", name]
        argv += [image_id, *command]
        return ComposeInvocation(tuple(argv), self.child_environment(), 300.0)

    def logs_command(self, name: str) -> ComposeInvocation:
        """``docker logs --timestamps <name>``: a one-off container's log-driver output."""
        self._check_name(name)
        argv = (self._docker, "logs", "--timestamps", name)
        return ComposeInvocation(argv, self.child_environment(), self._timeout)

    def remove_command(self, name: str) -> ComposeInvocation:
        self._check_name(name)
        return ComposeInvocation((self._docker, "rm", name), self.child_environment(), 120.0)

    def image_id_command(self, reference: str) -> ComposeInvocation:
        """``docker image ls --no-trunc --format {{.ID}} <reference>``: the local image id."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?", reference):
            raise RunnerRefused("image_reference_invalid")
        argv = (self._docker, "image", "ls", "--no-trunc", "--format", "{{.ID}}", reference)
        return ComposeInvocation(argv, self.child_environment(), 120.0)

    def require_images(self, references: Sequence[str]) -> None:
        """Refuse ``image_absent`` unless each built image is present locally (checked once per
        launcher): Compose would otherwise build it on ``run``."""
        for reference in references:
            if reference in self._present:
                continue
            try:
                self.image_id(reference)
            except RunnerRefused:
                raise RunnerRefused("image_absent", reference) from None
            self._present.add(reference)

    def observed_pins(self, kinds: Sequence[str]) -> dict[str, str | None]:
        """The id behind each kind's tag now (``None``: absent or unreadable)."""
        observed: dict[str, str | None] = {}
        for kind in kinds:
            try:
                observed[kind] = self.image_id(IMAGE_REFERENCES[kind])
            except RunnerRefused:
                observed[kind] = None
        return observed

    def _guarded(
        self, invocation: ComposeInvocation, call: Callable[[], CommandResult]
    ) -> CommandResult:
        guard = self._guard
        if invocation.guarded:
            # a ``run`` or ``up``: nothing starts once a clean-up has failed (fixL6b)
            self.halt.require_running()
        if not invocation.guarded or guard is None:
            self.require_images(invocation.images)
            return call()
        guard.require_running()
        for reference in invocation.images:
            kind = next(k for k, ref in IMAGE_REFERENCES.items() if ref == reference)
            if kind not in guard.pins:
                raise RunnerRefused("image_pin_missing", kind)
        kinds = sorted(guard.pins)
        before = self.observed_pins(kinds)
        for kind in kinds:
            if before[kind] != guard.pins[kind]:
                raise RunnerRefused("image_pin_mismatch", kind)
        try:
            result = call()
        except subprocess.TimeoutExpired:
            # the after-check runs once the container is cleaned up (``_logged``; R9-6)
            raise _GuardedTimeout(tuple(kinds)) from None
        changed = self._pins_changed(kinds)
        if changed:
            raise ImagePinBreach(changed, result)
        return result

    def _pins_changed(self, kinds: Sequence[str]) -> tuple[str, ...]:
        """The after-run pin check: the kinds whose id is no longer the pinned one (an
        unreadable id counts as changed). A change breaches the guard (the session stops)."""
        guard = self._guard
        if guard is None:
            raise RunnerRefused("image_pin_missing", "guard")
        after = self.observed_pins(kinds)
        changed = tuple(kind for kind in kinds if after[kind] != guard.pins[kind])
        if changed:
            guard.breach(changed)
        return changed

    def _logged(
        self,
        invocation: ComposeInvocation,
        call: Callable[[], CommandResult],
        stdin_bytes: int | None = None,
    ) -> CommandResult:
        log = self._log
        try:
            result = self._guarded(invocation, call)
        except (subprocess.TimeoutExpired, _GuardedTimeout) as timed_out:
            cleanup, cleanup_ok = self._cleanup_after_timeout(invocation)
            pins_changed = (
                list(self._pins_changed(timed_out.kinds))
                if isinstance(timed_out, _GuardedTimeout)
                else None
            )
            kind = CommandTimeout if cleanup_ok else ContainerCleanupFailed
            error = kind(invocation, cleanup, cleanup_ok=cleanup_ok, pins_changed=pins_changed)
            if log is not None:
                log.record(
                    invocation,
                    None,
                    error.reason_code,
                    stdin_bytes=stdin_bytes,
                    cleanup=cleanup,
                    cleanup_ok=cleanup_ok,
                    pins_changed=pins_changed,
                )
            if self._timeout_listener is not None:
                self._timeout_listener(error.summary())
            if not cleanup_ok:
                # the container may still be calling the daemon: fail closed (fixL6b)
                self.halt.halt(CLEANUP_FAILED, invocation.container)
            raise error from None
        except ImagePinBreach as breach:
            if log is None:
                raise
            log.record(
                invocation,
                cast(CommandResult, breach.result),
                breach.reason_code,
                stdin_bytes=stdin_bytes,
            )
            raise
        except RunnerRefused as refused:
            if log is not None:
                log.record(invocation, None, refused.reason_code, stdin_bytes=stdin_bytes)
            raise
        if log is not None:
            log.record(invocation, result, stdin_bytes=stdin_bytes)
        return result

    def container_listing_command(self, name: str) -> ComposeInvocation:
        """``docker ps --all --no-trunc --filter label=com.docker.compose.project=martes
        --filter name=^<name>$ --format {{.ID}}\t{{.Names}}``: martes' container ``name``."""
        self._check_name(name)
        argv = (
            self._docker,
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={_PROJECT}",
            "--filter",
            f"name=^{name}$",
            "--format",
            "{{.ID}}\t{{.Names}}",
        )
        return ComposeInvocation(argv, self.child_environment(), CLEANUP_TIMEOUT)

    def _cleanup_step(
        self, argv: tuple[str, ...]
    ) -> tuple[dict[str, object], CommandResult | None]:
        invocation = ComposeInvocation(argv, self.child_environment(), CLEANUP_TIMEOUT)
        try:
            result = self.execute(invocation)
        except CommandTimeout:
            return {"argv": list(argv), "returncode": None, "timed_out": True}, None
        except RunnerRefused as refused:
            return {"argv": list(argv), "returncode": None, "refused": refused.reason_code}, None
        return {"argv": list(argv), "returncode": result.returncode}, result

    def _cleanup_after_timeout(
        self, invocation: ComposeInvocation
    ) -> tuple[list[dict[str, object]], bool]:
        """Stop and remove exactly the timed-out command's own container, and say whether it is
        gone. Fail closed (fixL6): the container must carry this launcher's run id (a launcher
        with no run id touches nothing, R9-7), and the project-and-name listing must name
        exactly one container (two or more: nothing is touched, R9-4; non-blank output naming
        none exactly: ``unparsed_listing``, R10-1). ``ok`` is false whenever
        the container may still exist (R9-5). A command with no container needs no clean-up."""
        name = invocation.container
        if name is None:
            return [], True
        if self._run_id is None:
            return [{"skipped": CLEANUP_NO_RUN_ID}], False
        if f"-{self._run_id}-" not in name:
            return [{"skipped": "container_not_run_scoped"}], False
        step, listed = self._cleanup_step(self.container_listing_command(name).argv)
        steps: list[dict[str, object]] = [step]
        if listed is None or listed.returncode != 0:
            return steps, False
        named: list[str] = []
        for line in listed.stdout.decode("ascii", "replace").splitlines():
            ident, sep, names = line.partition("\t")
            if sep and names == name:
                named.append(ident)
        if not named:
            unparsed = sum(1 for line in listed.stdout.splitlines() if line.strip())
            if unparsed:
                # output that names no container exactly is not "none found" (R10-1)
                steps.append({"unparsed_listing": unparsed})
                return steps, False
            steps.append({"found": 0})
            return steps, True
        if len(named) > 1:
            steps.append({"ambiguous": len(named)})
            return steps, False
        ident = named[0]
        if re.fullmatch(r"[0-9a-f]{64}", ident, re.ASCII) is None:
            steps.append({"id_unreadable": 1})
            return steps, False
        ok = True
        for argv in (
            (self._docker, "stop", "--time", str(STOP_GRACE_SECONDS), ident),
            (self._docker, "rm", "--force", ident),
        ):
            step, done = self._cleanup_step(argv)
            steps.append(step)
            ok = ok and done is not None and done.returncode == 0
        return steps, ok

    def execute(self, invocation: ComposeInvocation) -> CommandResult:
        return self._logged(
            invocation,
            lambda: self._runner(invocation.argv, invocation.env, invocation.timeout),
        )

    def execute_with_input(self, invocation: ComposeInvocation, data: bytes) -> CommandResult:
        """Execute with ``data`` on the child's stdin (in memory). Needs a ``run(stdin=True)``
        invocation and a runner that accepts ``input`` (``InputCommandRunner``)."""
        if not invocation.stdin:
            raise RunnerRefused("stdin_not_requested")
        try:
            accepts = "input" in inspect.signature(self._runner).parameters
        except (TypeError, ValueError):
            accepts = False
        if not accepts:
            raise RunnerRefused("runner_lacks_stdin")
        runner = cast(InputCommandRunner, self._runner)
        return self._logged(
            invocation,
            lambda: runner(invocation.argv, invocation.env, invocation.timeout, input=data),
            stdin_bytes=len(data),
        )

    def _own_reference(self, reference: str) -> str:
        """An image id, or one of martes' own tags (``:m0``, ``:pin-<n>``, ``:pin-<n>-rebuilt``)."""
        if _IMAGE_ID.fullmatch(reference) is not None:
            return reference
        tag = _OWN_TAG.fullmatch(reference)
        if tag is None or tag.group("repo") not in _OWN_REPOS:
            raise RunnerRefused("image_reference_invalid")
        return reference

    def image_inspect_command(self, reference: str) -> ComposeInvocation:
        """``docker image inspect --format {{json .}} <reference>``: an IMAGE's own document
        (never a container's), for its ``content/1`` identity. Read by the runner and never
        logged; the evidence line holds the argv only."""
        argv = (
            self._docker,
            "image",
            "inspect",
            "--format",
            "{{json .}}",
            self._own_reference(reference),
        )
        return ComposeInvocation(argv, self.child_environment(), 120.0)

    def image_content(self, reference: str) -> tuple[str, ImageContent] | None:
        """``(image id, content)`` of ``reference``, or ``None`` when no such image is
        present. ``RunnerRefused`` (``image_inspect_invalid``) on an unparsed document."""
        result = self.execute(self.image_inspect_command(reference))
        if result.returncode != 0:
            return None
        try:
            documents = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise RunnerRefused("image_inspect_invalid", "json") from None
        if isinstance(documents, list):
            if len(documents) != 1:
                raise RunnerRefused("image_inspect_invalid", "count")
            documents = documents[0]
        if not isinstance(documents, dict):
            raise RunnerRefused("image_inspect_invalid", "shape")
        ident = documents.get("Id")
        if not isinstance(ident, str) or _IMAGE_ID.fullmatch(ident) is None:
            raise RunnerRefused("image_inspect_invalid", "id")
        return ident, content_of(documents)

    def tag_command(self, image_id: str, target: str) -> ComposeInvocation:
        """``docker tag <image id> <own tag>``: adds or moves one of martes' own tags (``:m0``
        or ``:pin-<n>[-rebuilt]``). Nothing is ever deleted. Refused on a secrets-file
        launcher."""
        if self._secrets_file is not None:
            raise RunnerRefused("build_with_secrets_file")
        if _IMAGE_ID.fullmatch(image_id) is None:
            raise RunnerRefused("image_id_invalid")
        if _IMAGE_ID.fullmatch(target) is not None:
            raise RunnerRefused("image_reference_invalid")
        argv = (self._docker, "tag", image_id, self._own_reference(target))
        return ComposeInvocation(argv, self.child_environment(), 120.0)

    def image_id(self, reference: str) -> str:
        """The one local image id of ``reference`` (``sha256:<64 hex>``); refuses otherwise."""
        result = self.execute(self.image_id_command(reference))
        lines = [ln for ln in result.stdout.decode("ascii", "replace").splitlines() if ln]
        if result.returncode != 0 or len(lines) != 1 or _IMAGE_ID.fullmatch(lines[0]) is None:
            raise RunnerRefused("image_id_unreadable", reference)
        return lines[0]

    def service_state_command(self, service: str) -> ComposeInvocation:
        """``docker ps --all --no-trunc --filter label=com.docker.compose.project=martes --filter
        label=com.docker.compose.service=<service> --format {{.ID}}\t{{.State}}``."""
        if service not in SERVICE_PROFILES:
            raise RunnerRefused("service_unknown", service)
        argv = (
            self._docker,
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={_PROJECT}",
            "--filter",
            f"label=com.docker.compose.service={service}",
            "--format",
            "{{.ID}}\t{{.State}}",
        )
        return ComposeInvocation(argv, self.child_environment(), 120.0)

    def published_ports_command(self) -> ComposeInvocation:
        """``docker ps --no-trunc --filter label=com.docker.compose.project=martes --format
        {{.Ports}}``: running containers of martes' project only, ports only."""
        argv = (
            self._docker,
            "ps",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={_PROJECT}",
            "--format",
            "{{.Ports}}",
        )
        return ComposeInvocation(argv, self.child_environment(), 120.0)

    def published_ports(self) -> PublishedPorts:
        """The host ports martes' running containers publish (F-37); executed through
        ``execute``, so a session launcher writes its evidence line. ``RunnerRefused``
        (``published_ports_unreadable``) on a failed listing or an unparsed entry."""
        result = self.execute(self.published_ports_command())
        if result.returncode != 0:
            raise RunnerRefused("published_ports_unreadable", "exit_status")
        return parse_published_ports(result.stdout)

    def service_state(self, service: str) -> ServiceState:
        """The containers of ``service`` as (id, state) pairs; ``RunnerRefused`` on a failed
        listing or any line that is not ``<64 hex>\t<state>``."""
        result = self.execute(self.service_state_command(service))
        if result.returncode != 0:
            raise RunnerRefused("service_state_unreadable", service)
        containers: list[tuple[str, str]] = []
        for line in result.stdout.decode("ascii", "replace").splitlines():
            if not line:
                continue
            ident, sep, state = line.partition("\t")
            if (
                not sep
                or re.fullmatch(r"[0-9a-f]{64}", ident, re.ASCII) is None
                or state not in _CONTAINER_STATES
            ):
                raise RunnerRefused("service_state_unreadable", service)
            containers.append((ident, state))
        return ServiceState(service, tuple(containers))

    @staticmethod
    def _check_name(name: str) -> None:
        if not isinstance(name, str) or _CONTAINER_NAME.fullmatch(name) is None:
            raise RunnerRefused("container_name_invalid")

"""A docker fake that runs each one-off container's real command on the host, network-blocked.

``ContainerFake`` is a ``CommandRunner`` for ``LiveHarness``. ``docker compose ... run --name N
-e NAME... <service> python -c <source> <args>`` (a leg through ``LEG_BOOTSTRAP``, or an engine
program) is executed as a fresh interpreter on this host, so the case's real leg or program runs
its real code up to its first network contact:

* every socket connect to a non-loopback address or to port 11434, every name lookup and every
  ``docker``/``ollama`` subprocess raises (``cases_selftest_netguard``, installed before the
  command's own code runs): nothing leaves the host and no daemon is reached;
* the environment holds only what the container would get: each ``-e NAME``'s value from the
  launcher's child environment (the canaries), the compose ``environment:`` value
  (``MARTES_OLLAMA_URL``), ``PATH`` and ``PYTHONPATH``; the working directory and ``HOME`` are
  read-only directories (the engine's root file system is read-only);
* container paths under ``/opt/martes/tests/staging/`` are mapped onto the host staging root,
  so a leg writes its report where the harness reads it.

The attached stderr carries Compose's own progress lines ahead of the command's stderr (the
shapes the S-17 control run recorded); ``docker logs --timestamps N`` answers the command's
streams with a timestamp per line. ``prog_site_tags`` (the base layer's one model-list read) is
answered with a realistic ``site_tags`` line instead of running; the runner's receiver readiness
and Qdrant readiness probes run for real with one attempt. Every other docker command
answers as ``RecordingRunner`` does.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from cases_selftest_support import RecordingRunner

from martes.obs import emit_result
from proving.runner.compose import CommandResult
from proving.runner.receiver import probe_source, qdrant_probe_source

SELFTEST: Final = Path(__file__).resolve().parent
MARTES: Final = SELFTEST.parents[3]
CONTAINER_STAGING: Final = "/opt/martes/tests/staging/"
STAMP: Final = b"2026-11-27T10:15:00.000000000Z "
CONTAINER_TIMEOUT: Final = 90.0
BOOT: Final = (
    "import os, sys\n"
    "sys.path.insert(0, os.environ.pop('MARTES_FAKE_GUARD_DIR'))\n"
    "import cases_selftest_netguard as guard\n"
    "guard.pytest_configure(None)\n"
    "with open(os.environ.pop('MARTES_FAKE_SOURCE'), encoding='utf-8') as handle:\n"
    "    source = handle.read()\n"
    "sys.argv = ['-c', *sys.argv[1:]]\n"
    "exec(compile(source, '<container -c>', 'exec'), {'__name__': '__main__'})\n"
)
BOOT_MODULE: Final = (
    "import os, runpy, sys\n"
    "sys.path.insert(0, os.environ.pop('MARTES_FAKE_GUARD_DIR'))\n"
    "import cases_selftest_netguard as guard\n"
    "guard.pytest_configure(None)\n"
    "module = sys.argv[1]\n"
    "sys.argv = [module, *sys.argv[2:]]\n"
    "runpy.run_module(module, run_name='__main__', alter_sys=True)\n"
)
COMPOSE_ENVIRONMENT: Final = ("MARTES_OLLAMA_URL",)


def result_line(command: str, **fields: Any) -> bytes:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        emit_result(command, fields)
    return buffer.getvalue().encode()


def site_tags_line(digest: str = "2" * 64) -> bytes:
    """What ``prog_site_tags`` prints when the daemon lists the embedding tag locally."""
    return result_line(
        "site_tags",
        status=200,
        listed=3,
        embedding_tag="embeddinggemma-2:latest",
        embedding_present=True,
        embedding_digest=digest,
        embedding_remote=False,
    )


@dataclass(frozen=True)
class OneOff:
    """What a parsed ``compose run`` asks for."""

    name: str
    service: str
    env_names: tuple[str, ...]
    command: tuple[str, ...]


def parse_run(argv: Sequence[str]) -> OneOff | None:
    if len(argv) < 2 or argv[1] != "compose":
        return None
    try:
        at = next(i for i in range(len(argv) - 1) if argv[i] == "run" and argv[i + 1] == "--name")
    except StopIteration:
        return None
    name = argv[at + 2]
    rest = list(argv[at + 3 :])
    if rest and rest[0] == "-T":
        rest = rest[1:]
    names: list[str] = []
    while len(rest) >= 2 and rest[0] == "-e":
        names.append(rest[1])
        rest = rest[2:]
    return OneOff(name, rest[0], tuple(names), tuple(rest[1:]))


@dataclass
class ContainerFake(RecordingRunner):
    """See the module docstring. ``executed`` keeps ``(name, service, exit code)`` per run."""

    staging_root: Path = Path()
    scratch: Path = Path()
    executed: list[tuple[str, str, int]] = field(default_factory=list)
    _streams: dict[str, tuple[bytes, bytes]] = field(default_factory=dict)

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        input: bytes | None = None,  # noqa: A002 - the runner protocol's own name
    ) -> CommandResult:
        one_off = parse_run(tuple(argv))
        if one_off is not None:
            self.calls.append((tuple(argv), dict(env)))
            code, out, err = self._run(one_off, env)
            self._streams[one_off.name] = (out, err)
            self.executed.append((one_off.name, one_off.service, code))
            progress = (
                f" Container {one_off.name} Creating \n Container {one_off.name} Created \n"
            ).encode()
            return CommandResult(tuple(argv), code, out, progress + err, 1.0, 2.0)
        if len(argv) >= 4 and argv[1] == "logs" and argv[2] == "--timestamps":
            self.calls.append((tuple(argv), dict(env)))
            out, err = self._streams.get(argv[3], (b"", b""))
            return CommandResult(tuple(argv), 0, _stamped(out), _stamped(err), 1.0, 2.0)
        return super().__call__(argv, env, timeout, input)

    def _run(self, one_off: OneOff, env: Mapping[str, str]) -> tuple[int, bytes, bytes]:
        command = one_off.command
        if "-site-tags-" in one_off.name:
            return 0, site_tags_line(), b""
        if command[:2] == ("python", "-c") and len(command) >= 3:
            source = self.scratch / f"{one_off.name}.py"
            source.write_text(command[2], encoding="utf-8")
            args = [_mapped(a, self.staging_root) for a in command[3:]]
            if command[2] in (probe_source(), qdrant_probe_source()):
                # the runner's real readiness probes, one attempt (offline they can only fail)
                args = ["1", "0.1", "0.1"]
            argv = [sys.executable, "-c", BOOT, *args]
            extra = {"MARTES_FAKE_SOURCE": str(source)}
        elif command[:2] == ("python", "-m") and len(command) >= 3:
            argv = [sys.executable, "-c", BOOT_MODULE, *command[2:]]
            extra = {}
        else:
            return 127, b"", b"container fake: unknown command\n"
        root = self.scratch / f"{one_off.name}-root"
        root.mkdir(parents=True, exist_ok=True)
        root.chmod(0o555)
        child_env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.pathsep.join(str(p) for p in (MARTES / "src", MARTES / "tests")),
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(root),
            "MARTES_FAKE_GUARD_DIR": str(SELFTEST),
            **{n: env[n] for n in (*one_off.env_names, *COMPOSE_ENVIRONMENT) if n in env},
            **extra,
        }
        try:
            done = subprocess.run(  # noqa: S603 - this interpreter, fixed bootstrap
                argv,
                env=child_env,
                cwd=root,
                capture_output=True,
                timeout=CONTAINER_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired as expired:
            return 124, expired.stdout or b"", (expired.stderr or b"") + b"\ncontainer timeout\n"
        finally:
            root.chmod(0o755)
        (self.scratch / f"{one_off.name}.stderr").write_bytes(done.stderr)  # for a failing test
        return done.returncode, done.stdout, done.stderr


def _mapped(arg: str, staging_root: Path) -> str:
    """A container staging path (alone or as an ``--arg key=<path>`` value) on the host."""
    return arg.replace(CONTAINER_STAGING, f"{staging_root}/")


def _stamped(data: bytes) -> bytes:
    if not data:
        return b""
    return b"".join(STAMP + line + b"\n" for line in data.rstrip(b"\n").split(b"\n"))

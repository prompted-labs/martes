"""Child-interpreter helpers for the C-23 runtime tests (S-03b).

Handler ownership, excepthooks, telemetry configure and the fd filter change process-global
state, so those tests run their subject in a fresh child interpreter (offline: the child
makes no network call) and assert on the bytes it wrote to fd 1 and fd 2.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import martes

SRC_DIR = Path(martes.__file__).resolve().parents[1]
# Variables a child must never inherit from the developer's shell: telemetry switches and
# martes credentials. Tests set exactly what they need.
_SCRUBBED_PREFIXES = ("LOGFIRE_", "OTEL_", "MARTES_")


@dataclass(frozen=True)
class ChildResult:
    returncode: int
    stdout: bytes
    stderr: bytes

    def stdout_lines(self) -> list[bytes]:
        return [line for line in self.stdout.split(b"\n") if line]

    def stderr_lines(self) -> list[bytes]:
        return [line for line in self.stderr.split(b"\n") if line]


def child_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(_SCRUBBED_PREFIXES)}
    env["PYTHONPATH"] = str(SRC_DIR)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("PYTHONWARNINGS", None)
    if extra:
        env.update(extra)
    return env


def run_python(
    code: str,
    *,
    env: Mapping[str, str] | None = None,
    args: Sequence[str] = (),
    timeout: float = 60.0,
) -> ChildResult:
    """Run ``code`` in a fresh interpreter with ``src`` importable; capture fd 1 and fd 2."""
    completed = subprocess.run(  # noqa: S603 (the test's own interpreter)
        [sys.executable, "-c", textwrap.dedent(code), *args],
        env=child_env(env),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return ChildResult(completed.returncode, completed.stdout, completed.stderr)


def run_filtered(
    child_code: str, *, env: Mapping[str, str] | None = None, timeout: float = 60.0
) -> ChildResult:
    """Run ``python -m martes.obs.fdfilter -- python -c child_code``."""
    completed = subprocess.run(  # noqa: S603 (the test's own interpreter)
        [
            sys.executable,
            "-m",
            "martes.obs.fdfilter",
            "--",
            sys.executable,
            "-c",
            textwrap.dedent(child_code),
        ],
        env=child_env(env),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return ChildResult(completed.returncode, completed.stdout, completed.stderr)

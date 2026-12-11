"""The one product launcher for the parser sidecar (design C-09 §B.2; V14x-S).

The parser is a separate process. On ``container`` a service starts it and the engine only writes
a request and waits; on ``bare_host`` nothing does, so admission and parse would wait on a worker
that was never started. This module is the single place the product starts one.

Three facts the launcher exists to hold, each a defect it prevents:

* **one spawn, topology-gated.** ``bare_host`` spawns exactly one worker; ``container`` and a
  caller with no config spawn none. A second starter is how two workers race ``status.json``.
* **a fixed child environment.** The parser consumes untrusted PDF bytes. The child gets the
  allowlist below and nothing else, so no credential, proxy, debug-sink path or ``DYLD_*`` /
  ``LD_PRELOAD`` variable reaches it. The canary test seeds a secret in the parent and asserts it
  is absent in the child.
* **a private working directory, never the repo.** ``-m`` puts ``cwd`` first on ``sys.path``, so a
  repo-root file could shadow an import. ``cwd`` is an empty 0700 run-scoped directory, and the
  worker's stdout/stderr go to a 0600 file, never the caller's stdout.

The caps a worker enforces are cooperative: they bound a buggy worker, not an attacker.
A ``bare_host`` worker is a same-user host process with the
host's network and filesystem; D1's isolation bullet is container-only.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import martes
from martes.parse import protocol as spool

__all__ = ["PARSER_PATH", "parser_launch"]

#: The fixed ``PATH`` a host worker receives; it is never inherited from the caller's shell.
PARSER_PATH: Final = "/usr/bin:/bin:/usr/sbin:/sbin"

#: The one locale pin; the worker opens files in binary or explicit UTF-8, so this is determinism
#: only.
_LOCALE: Final = "C.UTF-8"

#: Terminate grace before the launcher kills a worker that did not stop.
_REAP_GRACE_S: Final = 10.0


def _source_root() -> Path:
    """The directory that makes ``import martes`` resolve in the child.

    ``-m`` needs the package importable. Deriving it from the loaded package works for an editable
    install (``.../src``) and a wheel (``.../site-packages``) alike.
    """
    return Path(martes.__file__).resolve().parent.parent


def _child_environment(home: Path, tmp: Path) -> dict[str, str]:
    """The complete child environment: the allowlist, and nothing inherited."""
    return {
        "PYTHONPATH": str(_source_root()),
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
        "LC_ALL": _LOCALE,
        "LANG": _LOCALE,
        "PATH": PARSER_PATH,
    }


@contextmanager
def parser_launch(
    profile: str | None,
    *,
    admit_root: Path | None = None,
    out_root: Path | None = None,
) -> Iterator[None]:
    """Start one parser worker for the with-block on ``bare_host``; spawn nothing otherwise.

    ``profile`` is the resolved ``deployment.profile``; ``None`` is a caller with no config and
    spawns nothing. ``admit_root`` and ``out_root`` are the spool roots the caller's request and
    status use; they default to the worker's own defaults. The worker is reaped on every terminal
    path: normal exit, an exception, and a refusal.
    """
    if profile != "bare_host":
        yield
        return

    work = Path(tempfile.mkdtemp(prefix="martes-parser-"))
    home = work / "home"
    tmp = work / "tmp"
    home.mkdir(mode=0o700)
    tmp.mkdir(mode=0o700)
    log_path = work / "worker.log"
    descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        command = [
            sys.executable,
            "-m",
            "martes.parse.worker",
            "--admit-root",
            str(spool.SPOOL_ADMIT if admit_root is None else admit_root),
            "--out-root",
            str(spool.SPOOL_OUT if out_root is None else out_root),
        ]
        with os.fdopen(descriptor, "wb") as sink:
            child = subprocess.Popen(  # noqa: S603 (fixed argv, no shell, by design)
                command,
                cwd=work,
                env=_child_environment(home, tmp),
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=subprocess.STDOUT,
                close_fds=True,
            )
        try:
            yield
        finally:
            _reap(child)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _reap(child: subprocess.Popen[bytes]) -> None:
    """``terminate -> wait(grace) -> kill``; never leave a worker behind."""
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=_REAP_GRACE_S)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()

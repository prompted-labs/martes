"""Child-interpreter runner for the C-25 CLI tests (S-04).

A CLI start installs C-23 as the owner of every log path, which changes process-wide state, so
each test runs ``martes.cli.run`` in a fresh child interpreter and inspects the bytes it wrote
to fd 1 and fd 2. The child gets an explicit, minimal environment: nothing is inherited from the
developer's shell (no ``OLLAMA_*``, ``OPENAI_*``, ``LOGFIRE_*`` or credentials). Offline: the
child makes no network call.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import martes

SRC_DIR = Path(martes.__file__).resolve().parents[1]
_CONFIG_SUPPORT = Path(__file__).resolve().parents[1] / "config" / "config_support.py"

_CHILD = """
import json, os, sys
from pathlib import Path
from martes.cli import run
from martes.config import ConfigSources

spec = json.loads(sys.argv[1])
sources = ConfigSources(
    site_path=Path(spec["site"]),
    scientist_path=Path(spec["scientist"]),
    policy_root=Path(spec["policy"]),
)
sys.exit(run(spec["argv"], sources))
"""


def _load_config_support() -> ModuleType:
    spec = importlib.util.spec_from_file_location("s04_config_support", _CONFIG_SUPPORT)
    if spec is None or spec.loader is None:
        raise ImportError("config_support")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


config_support = _load_config_support()


@dataclass(frozen=True)
class CliResult:
    returncode: int
    stdout: bytes
    stderr: bytes

    def lines(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.stdout.split(b"\n") if line]

    def results(self) -> list[dict[str, Any]]:
        return [rec for rec in self.lines() if rec.get("schema") == "martes.result/1"]

    def logs(self) -> list[dict[str, Any]]:
        return [rec for rec in self.lines() if rec.get("schema") == "martes.log/1"]


def run_cli(
    tmp: Path,
    argv: list[str],
    *,
    environ: dict[str, str] | None = None,
    site: str | None = None,
    scientist: str | None = None,
    policy_root: Path | None = None,
) -> CliResult:
    home = tmp / "home"
    home.mkdir(parents=True, exist_ok=True)
    site_path = tmp / "site.toml"
    scientist_path = tmp / "scientist.toml"
    if site is not None:
        site_path.write_text(site, encoding="utf-8")
    if scientist is not None:
        scientist_path.write_text(scientist, encoding="utf-8")
    policy = policy_root if policy_root is not None else config_support.write_policy(tmp / "policy")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "PYTHONPATH": str(SRC_DIR),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
    }
    env.update(config_support.base_environ() if environ is None else environ)
    spec = {
        "argv": argv,
        "site": str(site_path),
        "scientist": str(scientist_path),
        "policy": str(policy),
    }
    done = subprocess.run(  # noqa: S603 (fixed interpreter, fixed child program)
        [sys.executable, "-c", _CHILD, json.dumps(spec)],
        env=env,
        cwd=tmp,
        capture_output=True,
        timeout=60,
        check=False,
    )
    return CliResult(done.returncode, done.stdout, done.stderr)

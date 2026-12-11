"""The offline ``world`` of the C-19 tests, for the C-25 command tests (plan S-48).

``world`` is the fixture of ``tests/unit/orchestrate/conftest.py`` (a real store, audit chain and
gate over the toy policy tree, the real evidence, dossier, rank, validate and render stages, and a
scripted C-06 daemon and source clients). The command tests run the real command over its services:
no daemon, network, port 11434 or credential is touched.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from martes.config import ConfigSources, LoadedConfig, load_config

_NAME = "s48_orchestrate_conftest"
_PATH = Path(__file__).resolve().parents[1] / "orchestrate" / "conftest.py"


def _orchestrate_conftest() -> ModuleType:
    cached = sys.modules.get(_NAME)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    if spec is None or spec.loader is None:
        raise ImportError(_NAME)
    module = importlib.util.module_from_spec(spec)
    sys.modules[_NAME] = module
    spec.loader.exec_module(module)
    return module


orchestrate = _orchestrate_conftest()
world = orchestrate.world


@pytest.fixture
def orch() -> ModuleType:
    """The orchestrate conftest module: its constants (``CANARY``, ``REQUEST``, ``PORT``...)."""
    return orchestrate


@pytest.fixture
def load_with(world: Any) -> Callable[..., LoadedConfig]:
    """``load_with(per_query, extra="")``: the world's site layer plus a per-query layer."""

    def make(per_query: Mapping[str, object], *, extra: str = "") -> LoadedConfig:
        world.configured(extra=extra)  # (re)writes the site layer file
        return load_config(
            ConfigSources(
                site_path=world.tmp / "site" / "site.toml",
                scientist_path=world.tmp / "home" / "scientist.toml",
                environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{orchestrate.PORT}"},
                per_query=per_query,
            )
        )

    return make

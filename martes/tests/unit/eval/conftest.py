"""Fixtures of the C-26 eval tests: the offline ``world`` and a set writer.

``world`` is the offline C-19 world of ``tests/unit/orchestrate/conftest.py`` (real store, audit
chain, gate over the toy policy tree, and the real stages; a scripted daemon and sources). Member
texts are synthetic and benign (a recorded decision); see ``eval_support``.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from types import ModuleType

import pytest
from eval_support import Member
from eval_support import write_classifier_set as _write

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
    return orchestrate


@pytest.fixture
def write_classifier_set(tmp_path: Path) -> Callable[..., Path]:
    """``write(members, split="gate", name="sets/synthetic")`` -> the evals root it wrote under."""
    root = tmp_path / "evals"

    def write(
        members: Sequence[Member], *, split: str = "gate", name: str = "sets/synthetic"
    ) -> Path:
        written: Path = _write(root, members, split=split, name=name)
        return written

    return write

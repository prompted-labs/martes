"""Fixtures for the C-23 runtime tests (S-03b)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    """A martes data directory as S-06a creates it: an existing directory, mode 0700."""
    path = tmp_path / "data"
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path

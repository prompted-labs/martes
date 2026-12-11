"""Fixtures for the C-01 tests (S-04)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from config_support import clear_registry


@pytest.fixture(autouse=True)
def _clean_secret_registry() -> Iterator[None]:
    """Each test starts and ends with an empty process-wide exact-value registry."""
    clear_registry()
    yield
    clear_registry()

"""Fixtures for the C-04 egress tests (S-05). Helpers live in ``egress_support``."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from egress_support import RUN_ID, audit_writer

from martes.audit import AuditWriter
from martes.egress import EgressPolicy, load_package_policy
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory


@pytest.fixture
def policy() -> EgressPolicy:
    return load_package_policy()


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def audit(database: Database, tmp_path: Path) -> AuditWriter:
    return audit_writer(database, tmp_path / "keys" / "audit.key", tmp_path / "data")


@pytest.fixture
def run() -> Iterator[str]:
    with run_scope(RUN_ID) as run_id:
        yield run_id

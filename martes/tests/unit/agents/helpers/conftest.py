"""Shared fixtures for the C-08 helper tests (plan S-94). Offline throughout: the templates
come from the package's own prompt registry, the vocabulary from the package registry's
shipped data, and every brief row goes to a temporary data directory."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.agents.helpers.limits import ChildLimits
from martes.agents.helpers.templates import RegisteredTemplate, registered_templates
from martes.audit.key import AuditKey
from martes.state import Database, RunStart, ensure_brief_schema, prepare_data_directory, start_run

KEY = AuditKey("audit-key-for-helper-unit-tests-0123456789")
TS = "2026-12-03T10:00:00.000Z"


@pytest.fixture(scope="session")
def templates() -> tuple[RegisteredTemplate, ...]:
    return registered_templates()


@pytest.fixture
def limits() -> ChildLimits:
    return ChildLimits.the_design_shape(max_queries=8, max_pages=5)


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_brief_schema(db)
    start_run(
        db,
        RunStart(
            run_id="run1",
            mode="triage",
            started_at=TS,
            request_byte_length=42,
            request_keyed_hash=KEY.keyed_hash(b"a request the row never keeps"),
            key_id=KEY.key_id,
        ),
    )
    try:
        yield db
    finally:
        db.close()

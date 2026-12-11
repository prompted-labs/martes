"""Fixtures for the C-06 tests (S-06). Helpers live in ``llm_support``."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from llm_support import (
    RUN_ID,
    Engine,
    audit_writer,
    clean_registry,
    registry_with_classifier,
)

from martes.audit import AuditWriter
from martes.egress import EgressPolicy, load_package_policy
from martes.llm import client as client_module
from martes.llm import prompts as prompts_module
from martes.llm.prompts import PromptRegistry
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory
from martes.state.datadir import DataDirectory


@pytest.fixture(autouse=True)
def _clean_secret_registry() -> Iterator[None]:
    with clean_registry():
        yield


@pytest.fixture
def policy() -> EgressPolicy:
    return load_package_policy()


@pytest.fixture
def data_dir(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(data_dir: DataDirectory) -> Iterator[Database]:
    db = Database.open(data_dir)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def audit(database: Database, data_dir: DataDirectory, tmp_path: Path) -> AuditWriter:
    return audit_writer(database, tmp_path / "keys" / "audit.key", data_dir.root)


@pytest.fixture
def run() -> Iterator[str]:
    with run_scope(RUN_ID) as run_id:
        yield run_id


@pytest.fixture
def llm_log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="martes")
    return caplog


@pytest.fixture
def engine(tmp_path: Path, policy: EgressPolicy, audit: AuditWriter, database: Database) -> Engine:
    return Engine(tmp_path, policy, audit, database)


@pytest.fixture
def with_classifier(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> PromptRegistry:
    """The shipped package prompt registry, which lists the classifier template (S-35m).

    The classifier path is exercised over a package-flagged copy of the shipped prompts, so each
    test gets its own registry object. Product code is unchanged: only the package registry
    getter is replaced, for this test.
    """
    registry = registry_with_classifier(tmp_path)
    monkeypatch.setattr(prompts_module, "package_prompt_registry", lambda: registry)
    monkeypatch.setattr(client_module, "package_prompt_registry", lambda: registry)
    return registry

"""The live proving and control cases (plan S-13): collection rules and the authorisation gate.

Every test module here is a case the verifier runs in S-15 to S-26. Two layers keep them from
running anywhere else:

1. **Markers.** Every case carries ``live``; the temporary-tag cases also carry
   ``daemon_mutating``. The offline lanes run ``-m "not live"`` (and the test-runner image's
   default command adds ``and not daemon_mutating``), so they never collect a case here.
2. **Authorisation.** The ``live_case`` fixture authorises the case for the step named in
   ``MARTES_PROVING_STEP`` (``proving.cases.authorise``). Without it the case is reported
   ``NOT RUN`` (a pytest skip whose reason starts ``NOT RUN:``) before any call is made.

**Collection is checked against the catalog** (``proving.cases.catalog``): every test function
in this directory must be a catalog case, carry ``live``, and carry ``daemon_mutating`` exactly
when the catalog says so; every catalog case must be collected when its file is. A mismatch is a
usage error, so a mis-marked case can never be collected quietly.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from proving.cases.authorise import Authorisation, NotAuthorised, authorise
from proving.cases.catalog import CATALOG, CaseSpec
from proving.cases.outcome import NOT_RUN_PREFIX

LIVE_DIR: Final = Path(__file__).resolve().parent
MARTES_ROOT: Final = LIVE_DIR.parents[1]
_BY_NODE: Final = {spec.test: spec for spec in CATALOG.values()}
SESSION_STARTED: Final = datetime.now(UTC)


def spec_of(item: pytest.Item) -> CaseSpec | None:
    if not isinstance(item, pytest.Function):
        return None
    relative = Path(item.path).resolve().relative_to(MARTES_ROOT).as_posix()
    return _BY_NODE.get(f"{relative}::{item.originalname}")


def _in_live_dir(item: pytest.Item) -> bool:
    return LIVE_DIR in Path(item.path).resolve().parents


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    problems: list[str] = []
    seen_files: set[str] = set()
    seen_nodes: set[str] = set()
    for item in items:
        if not _in_live_dir(item):
            continue
        spec = spec_of(item)
        if spec is None:
            problems.append(f"{item.nodeid}: not a catalog case")
            continue
        seen_files.add(spec.test_file)
        seen_nodes.add(spec.test)
        if item.get_closest_marker("live") is None:
            problems.append(f"{item.nodeid}: missing the live marker")
        mutating = item.get_closest_marker("daemon_mutating") is not None
        if mutating != spec.daemon_mutating:
            problems.append(f"{item.nodeid}: daemon_mutating marker disagrees with the catalog")
    for spec in CATALOG.values():
        if spec.test_file in seen_files and spec.test not in seen_nodes:
            deselected = config.getoption("markexpr") or config.getoption("keyword")
            if not deselected:
                problems.append(f"{spec.test}: catalog case not collected")
    if problems:
        raise pytest.UsageError("live case collection: " + "; ".join(problems))


@pytest.fixture
def live_case(request: pytest.FixtureRequest) -> Authorisation:
    """The case's live authorisation, or ``NOT RUN`` before any call."""
    spec = spec_of(request.node)
    if spec is None:
        raise pytest.UsageError(f"{request.node.nodeid}: not a catalog case")
    try:
        return authorise(spec)
    except NotAuthorised as refusal:
        pytest.skip(f"{NOT_RUN_PREFIX}{spec.case_id}: {refusal.reason}")


@pytest.fixture(scope="session")
def live_session_started() -> datetime:
    """When this pytest session started (PT-0 credits only N3 outcomes recorded since)."""
    return SESSION_STARTED

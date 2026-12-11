"""Collection rules, the offline guard and the ``live_case`` fixture of the S-53b cases.

The rules are ``proving.cases.prep.m1live``'s; this conftest applies them to this directory.
No case here mutates the daemon (the S-70 drill is the one M1 mutation, on the M0 ``CATALOG``),
so the rule's non-mutation check holds for every module here unchanged.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.prep.m1live import check_collection, install_offline_guard, live_case_for

HERE = Path(__file__).resolve().parent


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    check_collection(config, items, HERE)


@pytest.fixture(autouse=True)
def offline_guard(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    install_offline_guard(request, monkeypatch)


@pytest.fixture
def live_case(request: pytest.FixtureRequest) -> Authorisation:
    return live_case_for(request)

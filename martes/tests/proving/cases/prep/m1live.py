"""Collection and authorisation for the M1 live cases (plan S-53a). Test code only.

The M0 cases live in ``tests/live`` and are checked by that directory's conftest against
``CATALOG``. The M1 cases (``proving.cases.pt10`` and ``proving.cases.prep``) sit beside their own
code and are checked here against ``m1_catalog()``, by the same two rules:

1. **Markers.** Every live test carries ``live`` (never ``daemon_mutating``: no M1 preparation or
   PT-10 case changes the daemon). The offline lanes run ``-m "not live"``, so they never collect
   one.
2. **Authorisation.** The ``live_case`` fixture authorises the case for the step named in
   ``MARTES_PROVING_STEP`` (``proving.cases.authorise``): a case runs only in its own step, and
   without it is reported ``NOT RUN`` before any call.

A live test is a function of a ``test_live_*.py`` module in the case directory; the offline tests
that share the directory are not catalog cases. A live function that is not in the catalog, lacks
``live``, or whose catalog case is not collected is a usage error (a mis-marked case can never be
collected quietly).
"""

from __future__ import annotations

import ast
import ipaddress
import re
import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from proving.cases.authorise import Authorisation, NotAuthorised, authorise
from proving.cases.catalog import CaseSpec, m1_catalog
from proving.cases.outcome import NOT_RUN_PREFIX

__all__ = [
    "check_collection",
    "conformance_problems",
    "install_offline_guard",
    "live_case_for",
    "spec_of",
]

MARTES_ROOT: Final = Path(__file__).resolve().parents[4]
SESSION_STARTED: Final = datetime.now(UTC)


def _normalised(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _marks(node: ast.FunctionDef) -> set[str]:
    marks: set[str] = set()
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Attribute)
            and target.value.attr == "mark"
        ):
            marks.add(target.attr)
    return marks


def conformance_problems(spec: CaseSpec) -> list[str]:
    """What is wrong with one M1 case, read from its source: an empty list when it conforms.

    The catalog-against-docstring check (plan S-53a): the test function exists at the node the
    entry names, its docstring carries the entry's criterion verbatim (whitespace folded), it is
    marked ``live`` and never ``daemon_mutating``, and it takes the ``live_case`` fixture."""
    path = MARTES_ROOT / spec.test_file
    if not path.is_file():
        return [f"{spec.case_id}: test file missing"]
    tree = ast.parse(path.read_text(encoding="utf-8"))
    node = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == spec.test_name), None
    )
    if node is None:
        return [f"{spec.case_id}: test function missing"]
    problems: list[str] = []
    docstring = ast.get_docstring(node) or ""
    if _normalised(spec.criterion) not in _normalised(docstring):
        problems.append(f"{spec.case_id}: criterion not in docstring")
    marks = _marks(node)
    if "live" not in marks:
        problems.append(f"{spec.case_id}: not marked live")
    if "daemon_mutating" in marks or spec.daemon_mutating:
        problems.append(f"{spec.case_id}: marked daemon_mutating")
    if "live_case" not in [a.arg for a in node.args.args]:
        problems.append(f"{spec.case_id}: no live_case fixture")
    return problems


def spec_of(item: pytest.Item) -> CaseSpec | None:
    if not isinstance(item, pytest.Function):
        return None
    relative = Path(item.path).resolve().relative_to(MARTES_ROOT).as_posix()
    node = f"{relative}::{item.originalname}"
    return next((s for s in m1_catalog().values() if s.test == node), None)


def _is_live_module(item: pytest.Item, directory: Path) -> bool:
    path = Path(item.path).resolve()
    return path.parent == directory and path.name.startswith("test_live_")


def check_collection(config: pytest.Config, items: list[pytest.Item], directory: Path) -> None:
    problems: list[str] = []
    seen_files: set[str] = set()
    seen_nodes: set[str] = set()
    for item in items:
        if not _is_live_module(item, directory):
            continue
        spec = spec_of(item)
        if spec is None:
            problems.append(f"{item.nodeid}: not a catalog case")
            continue
        seen_files.add(spec.test_file)
        seen_nodes.add(spec.test)
        if item.get_closest_marker("live") is None:
            problems.append(f"{item.nodeid}: missing the live marker")
        if item.get_closest_marker("daemon_mutating") is not None or spec.daemon_mutating:
            problems.append(f"{item.nodeid}: an M1 preparation or PT-10 case never mutates")
    for spec in m1_catalog().values():
        if spec.test_file in seen_files and spec.test not in seen_nodes:
            if not (config.getoption("markexpr") or config.getoption("keyword")):
                problems.append(f"{spec.test}: catalog case not collected")
    if problems:
        raise pytest.UsageError("M1 live case collection: " + "; ".join(problems))


DAEMON_PORT: Final = 11434


def install_offline_guard(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """For a test that is not ``live``: any connect to port 11434, or to a non-loopback address,
    and any name lookup, raises. An offline test of these cases therefore cannot reach the daemon
    (or a cloud service), and none ever binds 11434 (no offline test binds or contacts it)."""
    if request.node.get_closest_marker("live") is not None:
        return
    real_connect = socket.socket.connect

    def guarded_connect(self: socket.socket, address: Any) -> None:
        host, port = (address[0], address[1]) if isinstance(address, tuple) else (address, 0)
        try:
            loopback = ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
        except ValueError:
            loopback = False
        if port == DAEMON_PORT or not loopback:
            raise OSError("offline test: connection refused by the S-53a network guard")
        real_connect(self, address)

    def guarded_lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        raise OSError("offline test: name lookup refused by the S-53a network guard")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_lookup)


def live_case_for(request: pytest.FixtureRequest) -> Authorisation:
    """The case's live authorisation, or ``NOT RUN`` before any call."""
    spec = spec_of(request.node)
    if spec is None:
        raise pytest.UsageError(f"{request.node.nodeid}: not a catalog case")
    try:
        return authorise(spec)
    except NotAuthorised as refusal:
        pytest.skip(f"{NOT_RUN_PREFIX}{spec.case_id}: {refusal.reason}")

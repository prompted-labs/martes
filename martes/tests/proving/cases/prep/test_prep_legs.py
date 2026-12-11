"""The S-54/S-56 leg registrations (plan S-53a follow-up): offline checks on ``legs_prep``.

The dispatcher resolves a leg only as ``proving.cases.runner.legs_<module>.<name>`` with
``LEG_PACKAGE`` fixed, and the runner's ``preflight`` enumerates exactly the ``legs_*.py``
modules of that directory. These tests hold the registration shape the live runs depend on:
both legs registered and resolvable, preflight enumerating exactly them, the wrappers delegating
to the prep bodies unchanged (so S-56's refusal behaviour is kept), and no layer rewrite
declared. The preflight body itself, in process and as the container command, is exercised for
every ``legs_*.py`` module by ``selftest/test_cases_entry_points.py``, which picks this module
up by glob (D2). No network is used: the directory's autouse offline guard is active.
"""

from __future__ import annotations

import importlib
import json
import logging
import sys
import threading
import warnings
from collections.abc import Iterator
from typing import Any

import pytest

import proving.cases.__main__ as dispatcher
from martes.llm import DaemonClient
from martes.obs import handlers as obs_handlers
from martes.obs.schema import validate_result_line
from proving.cases.__main__ import resolve_leg
from proving.cases.legs import LEG_ATTRIBUTE
from proving.cases.prep import pin_evidence, preread
from proving.runner.canary_env import CanaryEnvironment
from proving.runner.errors import RunnerRefused

MODULE = "proving.cases.runner.legs_prep"
LEGS: Any = importlib.import_module(MODULE)


@pytest.fixture
def logging_state() -> Iterator[None]:
    """``install_logging`` takes over the process's log paths; give them back afterwards."""
    root = logging.getLogger()
    saved = (
        list(root.handlers),
        root.level,
        sys.excepthook,
        threading.excepthook,
        sys.unraisablehook,
        warnings.showwarning,
        obs_handlers._installed_handler,
    )
    try:
        yield
    finally:
        for handler in list(root.handlers):
            if handler not in saved[0]:
                root.removeHandler(handler)
                handler.close()
        for handler in saved[0]:
            if handler not in root.handlers:
                root.addHandler(handler)
        root.setLevel(saved[1])
        sys.excepthook, threading.excepthook, sys.unraisablehook = saved[2], saved[3], saved[4]
        warnings.showwarning = saved[5]
        obs_handlers._installed_handler = saved[6]


def test_both_legs_are_registered_and_resolvable() -> None:
    registered = sorted(
        name for name, value in vars(LEGS).items() if getattr(value, LEG_ATTRIBUTE, False)
    )
    assert registered == ["pin_evidence", "preread"]
    for function in registered:
        assert resolve_leg(f"legs_prep.{function}") is getattr(LEGS, function)


def test_preflight_enumerates_exactly_the_two_legs(
    logging_state: None,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    assert dispatcher.main(["--preflight", MODULE]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert validate_result_line(lines[0]) == []
    record = json.loads(lines[0])
    fields = record["fields"]
    assert record["command"] == "preflight" and fields["ok"] is True
    assert fields["program"] == MODULE and fields["legs"] == 2
    assert fields["layer_variants"] == 0, "neither leg rewrites the host-written layer"


def test_the_module_declares_no_layer_variants() -> None:
    """The host writes the site layer and passes it with ``--layer``; neither leg rewrites it."""
    assert getattr(LEGS, "LAYER_VARIANTS", None) is None


@pytest.mark.parametrize(
    "name", ["preread", "pin_evidence"], ids=["s54_preread", "s56_pin_evidence"]
)
def test_the_wrappers_delegate_to_the_prep_bodies_unchanged(name: str) -> None:
    """The refusals and the judges live in the prep body modules; a wrapper that re-implemented
    or re-wrapped them could drop S-56's refusal behaviour. It must call the body directly. For
    S-56 the registered body is the relay (C-3 Route A): the fetch itself runs in the keyed
    engine one-off."""
    body_module = preread if name == "preread" else pin_evidence
    body_name = "leg_body" if name == "preread" else "relay_body"
    assert getattr(LEGS, f"{name}_body") is getattr(body_module, body_name)


def test_preread_leg_delegates(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = object()
    sentinel: dict[str, Any] = {"schema": "sentinel"}
    seen: list[Any] = []

    def body(ctx: Any) -> dict[str, Any]:
        seen.append(ctx)
        return sentinel

    monkeypatch.setattr(LEGS, "preread_body", body)
    assert LEGS.preread(stub) is sentinel and seen == [stub]


def test_pin_evidence_leg_delegates(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = object()
    sentinel: dict[str, Any] = {"schema": "sentinel"}
    seen: list[Any] = []

    def body(ctx: Any) -> dict[str, Any]:
        seen.append(ctx)
        return sentinel

    monkeypatch.setattr(LEGS, "pin_evidence_body", body)
    assert LEGS.pin_evidence(stub) is sentinel and seen == [stub]


def test_s56_refusal_is_kept_where_the_body_holds_it() -> None:
    """The S-56 leg keeps its refusal behaviour: the wrapper calls the unchanged body (the
    relay) of ``prep.pin_evidence``, the module that holds the guard and the judges, and the
    module's first guard still refuses a daemon transport (offline; the instance is
    unconstructed and the guard fixture holds the socket still)."""
    assert preread is not None  # both body modules imported in this test session
    with pytest.raises(RunnerRefused) as caught:
        pin_evidence.refuse_daemon_objects(object(), object.__new__(DaemonClient))
    assert caught.value.reason_code == "daemon_transport_refused"

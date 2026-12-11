"""The admin client's session gate ("refuses to run unless invoked by a
``daemon_mutating`` case inside an S-18 session"; widened for the M1 mismatch drill,
a recorded decision: the S-70 session, and ``S-70`` alone with it).

Both must hold when the client is constructed:

* the caller passes its pytest ``request`` and the test item carries the ``daemon_mutating``
  marker (registered in ``pyproject.toml``);
* the process environment names a proving step that owns a ``daemon_mutating`` case:
  ``MARTES_PROVING_STEP=S-18`` (the M0 temporary-tag cases, set by the proving runner for the
  S-18 session only) or ``S-70`` (the M1 mismatch drill, and nothing else).

This gate decides only *whether the client may run at all*. It is not part of the delete
guard and cannot widen it: the guard and the transport take no option from the gate or from the
caller. The gate is pattern-dependent (test code can construct anything it likes); the
property that matters, that nothing but a recorded temporary tag is ever deleted, is held by
``admin.guard`` and ``admin.transport`` whatever the gate says.
"""

from __future__ import annotations

import os
from typing import Final

import pytest

from admin.errors import AdminRefused

__all__ = [
    "DAEMON_MUTATING_MARKER",
    "DAEMON_MUTATING_STEPS",
    "PROVING_STEP",
    "PROVING_STEP_ENV",
    "require_daemon_mutating_session",
]

DAEMON_MUTATING_MARKER: Final = "daemon_mutating"
PROVING_STEP_ENV: Final = "MARTES_PROVING_STEP"
PROVING_STEP: Final = "S-18"
DAEMON_MUTATING_STEPS: Final = (PROVING_STEP, "S-70")


def require_daemon_mutating_session(request: object) -> None:
    """Refuse unless ``request`` is a ``daemon_mutating`` test's request in one of the owning
    mutating steps' sessions (``S-18`` or, since S-53b, the drill's own ``S-70``)."""
    if not isinstance(request, pytest.FixtureRequest):
        raise AdminRefused("session_not_pytest")
    node = request.node
    if (
        not isinstance(node, pytest.Function)
        or node.get_closest_marker(DAEMON_MUTATING_MARKER) is None
    ):
        raise AdminRefused("session_not_daemon_mutating")
    if os.environ.get(PROVING_STEP_ENV) not in DAEMON_MUTATING_STEPS:
        raise AdminRefused("session_not_own_step")

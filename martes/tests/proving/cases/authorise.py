"""The live authorisation of a case (S-12a session gate; A11; A13; S-53b).

A case makes live calls only when the proving runner has explicitly authorised its step:

* ``MARTES_PROVING_STEP`` must be set, and must name one of the case's ``steps``. The runner
  sets it per session (``ComposeLauncher`` passes it to the test-runner container by name;
  compose sets it nowhere else, and the engine service never receives it);
* a ``daemon_mutating`` case is authorised only by a session step **of its own**, named as its
  one and only step: the M0 temporary-tag cases by ``S-18`` (the same value the admin client's
  own gate requires, ``admin.session``, which this check does not replace) and, since S-53b,
  the M1 mismatch drill by ``S-70`` and ``S-70`` alone (a recorded decision; A7: the only M1
  step that may change the model list). It refuses everywhere else, including next to every
  other step.

Without authorisation a case is **not run**: it reports ``NOT RUN`` with the reason, makes no
call, and is never reported as passed. Selection by marker (``-m live``) is a second, separate
layer: the offline lanes deselect every live case before this check is reached.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from admin.session import PROVING_STEP as S18_STEP
from admin.session import PROVING_STEP_ENV
from proving.cases.catalog import CaseSpec
from proving.runner.ids import STEP_ID

__all__ = [
    "LIVE_STEP_ENV",
    "Authorisation",
    "NotAuthorised",
    "authorise",
]

LIVE_STEP_ENV: Final = PROVING_STEP_ENV


class NotAuthorised(Exception):
    """The case may not run live now. ``reason`` is a fixed phrase, never a value."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class Authorisation:
    case_id: str
    step_id: str


def authorise(spec: CaseSpec, environ: Mapping[str, str] | None = None) -> Authorisation:
    """Return the authorisation for ``spec`` under ``environ``; raise ``NotAuthorised``."""
    env = os.environ if environ is None else environ
    step = env.get(LIVE_STEP_ENV)
    if step is None or step == "":
        raise NotAuthorised(f"no live authorisation ({LIVE_STEP_ENV} is not set)")
    if STEP_ID.fullmatch(step) is None:
        raise NotAuthorised(f"{LIVE_STEP_ENV} is not a step id")
    if spec.daemon_mutating and (len(spec.steps) != 1 or step not in spec.steps):
        raise NotAuthorised(
            f"a daemon_mutating case runs only inside its own session "
            f"({S18_STEP} for the M0 temporary-tag cases, S-70 for the M1 drill)"
        )
    if step not in spec.steps:
        raise NotAuthorised(f"{spec.case_id} belongs to {', '.join(spec.steps)}, not {step}")
    return Authorisation(case_id=spec.case_id, step_id=step)

"""The lanes' shared run-row failure support (``S-99u``; ``S-99p`` F1).

``triage``, ``ingest`` and ``research`` each close a failed run's row, read the package
version and name the policy-refused gap the same way. Those rules lived in three copies of
each: a change to the failure-closing rule was a three-file edit that no test forced, and the
copies had already drifted (``ingest``'s had no docstring, ``research``'s no comment). They
live here once and the lanes import them; nothing in the lanes holds a private copy.

This module imports no lane, and ``orchestrate/__init__.py`` does not re-export it: the public
surface of the package is unchanged.
"""

from __future__ import annotations

import re
from importlib import metadata
from typing import Final, cast

from martes.contracts.result_v2 import TerminalState, gap_state
from martes.obs import get_logger
from martes.orchestrate.failure import failure_of, status_for_exit
from martes.state import Database, finish_run

__all__ = ["POLICY_REFUSED_GAP", "finish_failed", "package_version"]

_SEMVER: Final = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
_log = get_logger("martes.orchestrate")


def package_version() -> str:
    try:
        found = metadata.version("martes")
    except metadata.PackageNotFoundError:
        return "0.0.0"
    return found if _SEMVER.fullmatch(found) else "0.0.0"


def finish_failed(database: Database, run_id: str, exc: BaseException) -> None:
    """Close the run row for a failure. An exit outside the T-4 table leaves it ``running``."""
    failure = failure_of(exc)
    status = status_for_exit(failure.exit_code)
    if status is None:
        _log.error(
            "run_left_running", reason_code=failure.reason_code, error_type=failure.error_type
        )
        return
    try:
        finish_run(database, run_id, status=status, exit_code=failure.exit_code)
    except Exception:
        # Never mask the run's own failure with a failure to record it.
        _log.warning("run_row_finish_failed", reason_code="run_row_finish_failed")


POLICY_REFUSED_GAP: Final[TerminalState] = cast(
    TerminalState, gap_state("acquire_refused_by_policy")
)

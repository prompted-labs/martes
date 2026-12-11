"""Run and step identifiers for proving runs (plan A8; C-23 run ids)."""

from __future__ import annotations

import re
import secrets
import string
from typing import Final

from martes.obs.context import RUN_ID_PATTERN
from proving.runner.errors import RunnerRefused

__all__ = ["STEP_ID", "check_run_id", "check_step_id", "new_run_id"]

STEP_ID: Final = re.compile(r"S-[0-9]{2}[a-z]?(-[a-z0-9]+)?", re.ASCII)
_RUN_ID_ALPHABET: Final = string.ascii_lowercase + string.digits


def new_run_id(step_id: str) -> str:
    """A fresh C-23 run id: ``p`` + the step digits and letter + 12 random ``[0-9a-z]``.

    It is tag-safe (no hyphen), so a temporary tag ``martes-test-<run_id>-<hex>`` splits
    unambiguously (S-12a ``admin.names``).
    """
    step = check_step_id(step_id)
    stem = "p" + step[2:].split("-", 1)[0]
    run_id = stem + "".join(secrets.choice(_RUN_ID_ALPHABET) for _ in range(12))
    return check_run_id(run_id)


def check_run_id(run_id: object) -> str:
    if not isinstance(run_id, str) or RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise RunnerRefused("run_id_invalid")
    return run_id


def check_step_id(step_id: object) -> str:
    if not isinstance(step_id, str) or STEP_ID.fullmatch(step_id) is None:
        raise RunnerRefused("step_id_invalid")
    return step_id

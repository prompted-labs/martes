"""The operator variables ``live`` passes through to pytest (fixL8; S-18 PT-1 (a) defect).

``plan_live`` builds pytest's environment from an allowlist, so a case that reads an operator
note from its environment could never see it: PT-1 (a) failed ``deepseek_method_unrecorded``.
This module is the one explicit exception. It passes **exactly** these variables, each only
when the operator set it, only when a selected case reads it, and only after its value is
checked:

* ``MARTES_PROVING_DEEPSEEK_METHOD`` (read by ``PT-1.a``): the operator's one-line note of the
  method that made the deepseek tag present (CP-U1). The value must be 1 to 200 printable
  ASCII characters on one line. It must not hold a key-shaped token (32 or more key
  characters in a row), a ``CANARY-`` token, or any form of a credential value present in the
  operator's environment. A credential value too short to check refuses the note.
* ``MARTES_PROVING_RECORDS`` (read by ``PT-8``, and since S-53b by the doctor limb ``S-76.doctor``,
  FU-M0-41): the directory of run records to read. The value must be an absolute, existing
  directory with no ``..``, no control character, no env-style or key-material component name,
  and **not a symbolic link** (FU-M0-41). It is checked with an ``lstat`` and a ``stat`` only,
  never read.

A bad value refuses the whole run before anything starts (``live_passthrough_invalid``, naming
the variable and the rule, never the value). Any other variable, and either variable when no
selected case reads it, is not passed. Neither ever reaches a container: the launcher builds a
child's environment from its own allowlist (``INHERITED_VARIABLES``, ``PASSTHROUGH_VARIABLES``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from proving.runner.canary_env import credential_values
from proving.runner.errors import RunnerRefused

__all__ = [
    "DEEPSEEK_METHOD_VARIABLE",
    "LIVE_PASSTHROUGH",
    "MAX_METHOD",
    "RECORDS_VARIABLE",
    "LivePassthrough",
    "check_method",
    "check_records",
    "live_passthrough",
]

DEEPSEEK_METHOD_VARIABLE: Final = "MARTES_PROVING_DEEPSEEK_METHOD"
RECORDS_VARIABLE: Final = "MARTES_PROVING_RECORDS"
MAX_METHOD: Final = 200
MAX_PATH: Final = 4096
_KEY_SHAPED: Final = re.compile(r"[A-Za-z0-9+/=_-]{32,}", re.ASCII)
_CANARY: Final = re.compile(r"CANARY-", re.ASCII)
_MIN_CHECKABLE: Final = 8
REFUSED: Final = "live_passthrough_invalid"


def _refuse(variable: str, rule: str) -> RunnerRefused:
    return RunnerRefused(REFUSED, f"{variable}:{rule}")


def check_method(value: str, environ: Mapping[str, str]) -> str:
    """The deepseek method note, unchanged, or ``live_passthrough_invalid``."""
    from capture.scrub import forms_of  # noqa: PLC0415 - import cycle (D2)

    name = DEEPSEEK_METHOD_VARIABLE
    if not 1 <= len(value) <= MAX_METHOD:
        raise _refuse(name, "length")
    if any(not 0x20 <= ord(ch) <= 0x7E for ch in value):
        raise _refuse(name, "not_printable_ascii")
    if not value.strip():
        raise _refuse(name, "blank")
    if _KEY_SHAPED.search(value) is not None:
        raise _refuse(name, "key_shaped")
    if _CANARY.search(value) is not None:
        raise _refuse(name, "canary")
    raw = value.encode("ascii")
    for secret in credential_values(environ).values():
        if len(secret.strip()) < _MIN_CHECKABLE:
            raise _refuse(name, "credential_uncheckable")
        if any(form in raw for form in forms_of(secret)):
            raise _refuse(name, "credential_value")
    return value


def check_records(value: str, environ: Mapping[str, str]) -> str:
    """The records directory, as given, or ``live_passthrough_invalid``."""
    from scans.code.product_scans import is_sensitive_name  # noqa: PLC0415

    name = RECORDS_VARIABLE
    if not 1 <= len(value) <= MAX_PATH or any(c in value for c in "\n\r\x00"):
        raise _refuse(name, "path_invalid")
    path = Path(value)
    if not path.is_absolute():
        raise _refuse(name, "not_absolute")
    if ".." in path.parts:
        raise _refuse(name, "parent_segment")
    if any(is_sensitive_name(part) for part in path.parts):
        raise _refuse(name, "sensitive_name")
    if path.is_symlink():
        # FU-M0-41 (R13-5): a link could point the scan at any directory the operator can read.
        raise _refuse(name, "symlink")
    if not path.is_dir():
        raise _refuse(name, "not_a_directory")
    return value


@dataclass(frozen=True)
class LivePassthrough:
    """One passed-through variable: the cases that read it, and its value check."""

    variable: str
    cases: frozenset[str]
    check: Callable[[str, Mapping[str, str]], str]


LIVE_PASSTHROUGH: Final = (
    LivePassthrough(DEEPSEEK_METHOD_VARIABLE, frozenset({"PT-1.a"}), check_method),
    LivePassthrough(RECORDS_VARIABLE, frozenset({"PT-8", "S-76.doctor"}), check_records),
)
"""``RECORDS_VARIABLE`` widened to the doctor limb at S-53b (FU-M0-41, recorded): the S-26/S-76
credit floor reads the operator records directory the same way PT-8 does, through the same
``check_records`` (absolute, existing, no symlink; never read)."""


def live_passthrough(environ: Mapping[str, str], cases: Collection[str]) -> dict[str, str]:
    """The checked passthrough variables for a run of ``cases``, from ``environ``."""
    selected = set(cases)
    passed: dict[str, str] = {}
    for entry in LIVE_PASSTHROUGH:
        value = environ.get(entry.variable)
        if value is None or not entry.cases & selected:
            continue
        passed[entry.variable] = entry.check(value, environ)
    return passed

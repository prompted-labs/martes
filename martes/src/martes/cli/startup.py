"""CLI start helpers: the data directory, run ids, and the protected-key-violation audit row.

* ``prepare_data_dir`` -- the data directory through C-22's ``prepare_data_directory`` (created
  0700 when missing; an unsafe existing one is still refused, ``DataDirectoryUnsafe``).
* ``record_violation`` -- one ``protected_key_violation`` row (C-22; design T-3 C-22, A4) for a
  ``ConfigLocked``: the key, the layer and the reason code, never a value. ``EnvironmentRefused``
  writes one row per refused variable. If the row cannot be written (no known data directory,
  an unsafe one, an unusable audit key, a busy engine, an unavailable store, a refused row),
  the outcome says so and an ``audit_row_unwritten`` error event is logged where a log sink
  exists: the refusal stands with its own exit code, and nothing is skipped silently.
"""

from __future__ import annotations

import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from martes.audit import AuditError, AuditWriter, provision_key
from martes.config import (
    ConfigLocked,
    Credentials,
    EnvironmentRefused,
    StartupFacts,
)
from martes.config.environment import Profile
from martes.config.keys import default_audit_key_file
from martes.obs import MartesLogger, current_run_id, run_scope
from martes.state import (
    Database,
    DataDirectory,
    DataDirectoryUnsafe,
    StateError,
    acquire_engine_lock,
    prepare_data_directory,
)

__all__ = [
    "VIOLATION_KIND",
    "AuditOutcome",
    "AuditRowUnwritten",
    "deployment_of",
    "new_run_id",
    "prepare_data_dir",
    "record_violation",
    "violation_rows",
]

VIOLATION_KIND: Final = "protected_key_violation"
LOCK_WAIT_SECONDS: Final = 2.0
PARENT_MODE: Final = 0o700
ENV_MEMBER: Final = "environment.refused"
_AUDIT_ENV_NAME: Final = re.compile(r"[A-Z][A-Z0-9_]{0,63}")  # audit config_key's env.<NAME>
_CROCKFORD: Final = "0123456789abcdefghjkmnpqrstvwxyz"


def new_run_id() -> str:
    """A lowercase ULID (26 characters of ``[0-9a-z]``: 48-bit milliseconds, 80 random bits)."""
    value = (int(time.time() * 1000) << 80) | secrets.randbits(80)
    chars = []
    for _ in range(26):
        value, digit = divmod(value, 32)
        chars.append(_CROCKFORD[digit])
    return "".join(reversed(chars))


def prepare_data_dir(path: Path, *, home_default: bool = False) -> DataDirectory:
    """The data directory, prepared by C-22's rule (raises ``DataDirectoryUnsafe``).

    ``home_default`` is true only for the bare-host package default (``~/.local/share/martes``):
    its missing parents are created first, as a fresh home may lack ``~/.local/share``. A data
    directory the site layer names keeps C-22's rule that its parent must already exist.
    """
    if home_default and not path.parent.exists():
        try:
            os.makedirs(path.parent, mode=PARENT_MODE, exist_ok=True)
        except OSError:
            raise DataDirectoryUnsafe("data_dir_parent_missing") from None
    return prepare_data_directory(path)


@dataclass(frozen=True)
class AuditOutcome:
    """Whether the violation rows were written, and the run id they carry."""

    written: bool
    reason_code: str | None
    run_id: str
    rows: int = 0


def _env_key(name: str) -> str:
    """``env.<NAME>`` in the audit row's shape; the refused member itself if it cannot fit."""
    upper = name.upper()  # refusal matches the upper-cased name (C-01 environment rule)
    return f"env.{upper}" if _AUDIT_ENV_NAME.fullmatch(upper) else ENV_MEMBER


def violation_rows(error: ConfigLocked) -> list[dict[str, str]]:
    """The kind fields of the rows for one refusal (one per variable for an env refusal)."""
    keys = (
        sorted({_env_key(name) for name in error.names})
        if isinstance(error, EnvironmentRefused)
        else [error.key]
    )
    return [
        {"config_key": key, "layer": error.layer, "reason_code": error.reason_code} for key in keys
    ]


class AuditRowUnwritten(Exception):
    """Why a violation row could not be written: the ``error_type`` of its error event.

    Logged, never raised: the refusal it accompanies keeps its own exit code.
    """

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def _unwritten(log: MartesLogger | None, run_id: str, reason_code: str) -> AuditOutcome:
    if log is not None:
        log.exception_event(
            "audit_row_unwritten", AuditRowUnwritten(reason_code), reason_code=reason_code
        )
    return AuditOutcome(False, reason_code, run_id)


def record_violation(
    error: ConfigLocked,
    *,
    credentials: Credentials | None,
    directory: DataDirectory | None,
    log: MartesLogger | None,
    key_file: Path | None = None,
) -> AuditOutcome:
    """Append the violation rows, or report (and log) exactly why they could not be written.

    The rows carry the active C-23 run, or a new run id bound for this call when none is active.
    ``credentials`` is kept for the callers' signature: the audit key is no longer a credential.
    ``key_file`` is the configured ``audit.key_file``; without it the key file is the package
    default of the refused start's profile, and a start whose profile is unknown writes no row.
    """
    del credentials
    if key_file is None:
        facts = error.startup
        if facts is not None and facts.profile is not None:
            key_file = default_audit_key_file(facts.profile)
    active = current_run_id()
    if active is not None:
        return _record(error, directory, log, key_file, active)
    run_id = new_run_id()
    with run_scope(run_id):
        return _record(error, directory, log, key_file, run_id)


def _record(
    error: ConfigLocked,
    directory: DataDirectory | None,
    log: MartesLogger | None,
    key_file: Path | None,
    run_id: str,
) -> AuditOutcome:
    if directory is None:
        return _unwritten(log, run_id, "data_dir_unavailable")
    if key_file is None:
        return _unwritten(log, run_id, "audit_key_unusable")
    try:
        key = provision_key(key_file, data_dir=directory.root)
    except AuditError:
        return _unwritten(log, run_id, "audit_key_unusable")
    rows = violation_rows(error)
    try:
        with acquire_engine_lock(directory, wait_seconds=LOCK_WAIT_SECONDS):
            database = Database.open(directory)
            try:
                writer = AuditWriter(database, key)
                for fields in rows:
                    writer.append(VIOLATION_KIND, **fields)
            finally:
                database.close()
    except AuditError:
        return _unwritten(log, run_id, "audit_row_refused")
    except (StateError, OSError):
        return _unwritten(log, run_id, "audit_store_unavailable")
    if log is not None:
        log.warning("protected_key_violation_recorded", reason_code=error.reason_code)
    return AuditOutcome(True, None, run_id, len(rows))


def deployment_of(facts: StartupFacts | None) -> tuple[Profile, Path, bool] | None:
    """Profile, data directory and whether it is the bare-host default; ``None`` if unknown."""
    if facts is None or facts.profile is None or facts.data_dir is None:
        return None
    return facts.profile, facts.data_dir, facts.data_dir_default and facts.profile == "bare_host"

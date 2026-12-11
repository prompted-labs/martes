"""The CLI result channel: ``emit_result`` writes one ``martes.result/1`` line on stdout.

A recorded change; an operational ruling, section 2.
This is the only product code that writes a result. A result is a closed record: a snake_case
``command`` and a flat map of snake_case keys to short single-line scalars. Before writing:

* every string value goes through the exact-value registry and the credential patterns;
* a value that is not exactly a builtin scalar (``str``, ``int``, ``float``, ``bool``,
  ``None``) is refused, so a ``RequestDerived`` wrapper (or any ``str`` subclass carrying
  request text) never reaches the line;
* any value under a credential key is refused, whatever it is: ``config show`` reports
  credential presence as ``<name>_present`` booleans only (plan A14);
* the record is validated against ``martes.result/1``; an invalid record is refused.

A refusal raises ``ResultRefused`` naming the field, never the value, and writes nothing.
The line goes to stdout on the bare host and in the container alike; the fd filter admits it.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Mapping
from functools import lru_cache
from typing import Final

from martes.obs.context import current_run_id
from martes.obs.records import format_ts, to_line
from martes.obs.redaction import default_redactor
from martes.obs.schema import RESULT_SCHEMA_NAME, load_decision, validate_result_record

__all__ = ["RESULT_COMPONENT", "ResultRefused", "ResultValue", "emit_result", "is_credential_key"]

ResultValue = str | int | float | bool | None

RESULT_COMPONENT: Final = "martes.cli"
_SCALAR_TYPES: Final = (str, int, float, bool, type(None))
# Trailing key words that name a credential. ``mp_key_present`` or ``key_id`` are not
# credential keys; ``mp_key`` or ``logfire_token`` are.
_CREDENTIAL_WORDS: Final = frozenset(
    {"key", "token", "secret", "password", "passwd", "credential", "credentials"}
)

_write_lock = threading.Lock()


class ResultRefused(ValueError):
    """A result was refused before anything was written (the message names no value)."""


@lru_cache(maxsize=1)
def _credential_names() -> frozenset[str]:
    rules = load_decision("redaction")
    names = {v.lower() for v in rules["values"]["exact_values"]["variables"]}
    for rule in rules["headers"]:
        names.update(n.lower().replace("-", "_") for n in rule.get("names", ()))
    return frozenset(names)


def is_credential_key(key: str) -> bool:
    """True if a result key names a credential (its value is refused, whatever it is)."""
    lowered = key.lower()
    if lowered in _credential_names():
        return True
    return lowered.rsplit("_", 1)[-1] in _CREDENTIAL_WORDS


def emit_result(
    command: str, fields: Mapping[str, ResultValue], *, run_id: str | None = None
) -> None:
    """Write one redacted, validated ``martes.result/1`` line on stdout."""
    redactor = default_redactor()
    clean: dict[str, ResultValue] = {}
    for key, value in fields.items():
        if not isinstance(key, str):
            raise ResultRefused("a result field name must be a string")
        if type(value) not in _SCALAR_TYPES:
            raise ResultRefused(f"field {key!r}: only plain scalars are written; value refused")
        if is_credential_key(key):
            raise ResultRefused(f"field {key!r}: a credential key; report presence only")
        clean[key] = redactor.text(value) if isinstance(value, str) else value
    record: dict[str, object] = {
        "schema": RESULT_SCHEMA_NAME,
        "ts": format_ts(time.time()),
        "component": RESULT_COMPONENT,
        "command": command,
    }
    bound_run = run_id if run_id is not None else current_run_id()
    if bound_run is not None:
        record["run_id"] = bound_run
    record["fields"] = clean
    issues = validate_result_record(record)
    if issues:
        where = sorted({issue.path or "/" for issue in issues})
        raise ResultRefused(f"the result does not validate as {RESULT_SCHEMA_NAME} at {where}")
    line = to_line(record) + "\n"
    with _write_lock:
        stream = sys.stdout
        stream.write(line)
        stream.flush()

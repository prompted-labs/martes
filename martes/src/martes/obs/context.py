"""Run correlation context for C-23 (design T-8 "Correlation"; plan A8).

``run_id`` is the trace: ``run_scope`` binds it for every log line and span emitted inside the
run, and runs the end-of-run hooks (for example the SDK data-directory clear, T-5 retention)
in a ``finally`` path, so they run on success and on failure.

``job_id`` is the second anchor (design T-8 L920, "for ingestion"): ``job_scope`` binds the
publication id of the ingest a line belongs to, so the lines of one publication are joined
across processes without carrying the publication's content. It is a third context field
beside ``run_id`` and ``stage``, and it rides every line of the scope it is bound in.
"""

from __future__ import annotations

import contextvars
import re
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Final

__all__ = [
    "JOB_ID_PATTERN",
    "RUN_ID_PATTERN",
    "SNAKE_CASE_PATTERN",
    "RunAlreadyActive",
    "current_context_fields",
    "current_job_id",
    "current_run_id",
    "current_stage",
    "is_snake_case",
    "job_scope",
    "register_end_of_run_hook",
    "run_scope",
    "stage_context",
]

# The same shapes as martes.log/1 ($defs run_id and snake_case).
RUN_ID_PATTERN: Final = re.compile(r"[0-9a-z]{1,64}")
SNAKE_CASE_PATTERN: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_SNAKE_CASE_MAX: Final = 96

# The job_id shape of martes.log/1 (log_record.schema.json, "job_id"). A publication id
# (``pub_`` plus 32 lowercase hex characters) is one of these.
JOB_ID_PATTERN: Final = re.compile(r"[0-9a-z][0-9a-z_-]{0,63}")

_run_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("martes_run_id", default=None)
_stage: contextvars.ContextVar[str | None] = contextvars.ContextVar("martes_stage", default=None)
_job_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("martes_job_id", default=None)

_hooks_lock = threading.Lock()
_end_of_run_hooks: list[Callable[[], None]] = []


class RunAlreadyActive(RuntimeError):
    """A run scope was opened inside another run scope."""


def is_snake_case(value: object) -> bool:
    """True if ``value`` is a stable snake_case name as ``martes.log/1`` defines it."""
    return (
        isinstance(value, str)
        and len(value) <= _SNAKE_CASE_MAX
        and SNAKE_CASE_PATTERN.fullmatch(value) is not None
    )


def current_run_id() -> str | None:
    return _run_id.get()


def current_stage() -> str | None:
    return _stage.get()


def current_job_id() -> str | None:
    """The publication id of the ingest the current lines belong to, if any."""
    return _job_id.get()


def current_context_fields() -> dict[str, str]:
    """The correlation fields of the current context, for a log line."""
    fields: dict[str, str] = {}
    run_id = _run_id.get()
    if run_id is not None:
        fields["run_id"] = run_id
    stage = _stage.get()
    if stage is not None:
        fields["stage"] = stage
    job_id = _job_id.get()
    if job_id is not None:
        fields["job_id"] = job_id
    return fields


def register_end_of_run_hook(hook: Callable[[], None]) -> None:
    """Register a callable that runs at the end of every run (success or failure)."""
    with _hooks_lock:
        if hook not in _end_of_run_hooks:
            _end_of_run_hooks.append(hook)


def _run_end_of_run_hooks() -> list[BaseException]:
    with _hooks_lock:
        hooks = list(_end_of_run_hooks)
    failures: list[BaseException] = []
    for hook in hooks:
        try:
            hook()
        except Exception as exc:  # each hook runs even if an earlier one fails
            failures.append(exc)
    return failures


@contextmanager
def run_scope(run_id: str) -> Iterator[str]:
    """Bind ``run_id`` for the duration of a run; run the end-of-run hooks on exit."""
    if RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise ValueError("run_id must be 1-64 characters of lowercase [0-9a-z] (plan A8)")
    if _run_id.get() is not None:
        raise RunAlreadyActive("a run scope is already active in this context")
    token = _run_id.set(run_id)
    try:
        yield run_id
    finally:
        failures = _run_end_of_run_hooks()
        _run_id.reset(token)
        if failures:
            # Imported here: martes.obs.log imports this module.
            from martes.obs.log import get_logger

            log = get_logger("martes.obs")
            for exc in failures:
                log.error(
                    "end_of_run_hook_failed",
                    run_id=run_id,
                    error_type=type(exc).__name__,
                    reason_code="end_of_run_hook_failed",
                )


@contextmanager
def stage_context(name: str) -> Iterator[str]:
    """Bind the current stage name (snake_case)."""
    if not is_snake_case(name):
        raise ValueError("a stage name must be snake_case")
    token = _stage.set(name)
    try:
        yield name
    finally:
        _stage.reset(token)


@contextmanager
def job_scope(publication_id: str) -> Iterator[str]:
    """Bind the publication id (the ``job_id``) for the lines of one ingest."""
    if JOB_ID_PATTERN.fullmatch(publication_id) is None:
        raise ValueError(
            "a job id is 1-64 characters of lowercase [0-9a-z] then [0-9a-z_-] "
            "(martes.log/1 job_id)"
        )
    token = _job_id.set(publication_id)
    try:
        yield publication_id
    finally:
        _job_id.reset(token)

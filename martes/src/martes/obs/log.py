"""The martes logger helper (C-23; design § "Cross-cutting rule": loggers come from C-23 only).

A martes logger emits events, never messages::

    log = get_logger("martes.egress")
    log.info("egress_denied", reason_code="refused_address")

The event name is a stable snake_case name; the keyword fields are ``martes.log/1`` fields.
The root handler (``martes.obs.handlers``) turns the call into one validated, redacted line.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Final

from martes.obs.records import error_type_name, reason_code_for

__all__ = ["MARTES_FIELDS_ATTR", "MartesLogger", "get_logger"]

# The LogRecord attribute that carries a martes event's fields to the formatter.
MARTES_FIELDS_ATTR: Final = "martes_fields"

_COMPONENT: Final = re.compile(r"martes(\.[a-z][a-z0-9_]*)*")


class MartesLogger:
    """Emits ``martes.log/1`` events through the stdlib logger of one martes component."""

    def __init__(self, logger: logging.Logger) -> None:
        self._logger = logger

    @property
    def component(self) -> str:
        return self._logger.name

    def is_enabled_for(self, level: int) -> bool:
        return self._logger.isEnabledFor(level)

    def debug(self, event: str, **fields: Any) -> None:
        self._emit(logging.DEBUG, event, fields)

    def info(self, event: str, **fields: Any) -> None:
        self._emit(logging.INFO, event, fields)

    def warning(self, event: str, **fields: Any) -> None:
        self._emit(logging.WARNING, event, fields)

    def error(self, event: str, **fields: Any) -> None:
        self._emit(logging.ERROR, event, fields)

    def exception_event(
        self, event: str, exc: BaseException, *, reason_code: str, **fields: Any
    ) -> None:
        """An error event for ``exc``, reduced to ``error_type`` and ``reason_code``.

        The exception's own snake_case ``reason_code`` attribute wins over the argument; its
        message and arguments are never serialised (T-8 "Exceptions").
        """
        self._emit(
            logging.ERROR,
            event,
            {
                **fields,
                "error_type": error_type_name(type(exc)),
                "reason_code": reason_code_for(exc, reason_code),
            },
        )

    def _emit(self, level: int, event: str, fields: dict[str, Any]) -> None:
        if not self._logger.isEnabledFor(level):
            return
        self._logger.log(level, event, extra={MARTES_FIELDS_ATTR: fields}, stacklevel=3)


def get_logger(component: str) -> MartesLogger:
    """The event logger for a martes component (a dotted name under ``martes``)."""
    if _COMPONENT.fullmatch(component) is None or len(component) > 128:
        raise ValueError("a martes component is 'martes' or a dotted lowercase name under it")
    return MartesLogger(logging.getLogger(component))

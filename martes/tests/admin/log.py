"""The admin package's own event logger, outside the ``martes.`` namespace (FU-M0-64; N-2).

Test code must not emit through a ``martes.*`` logger: a ``martes.`` name promises ``martes.log/1``
lines (the product's root handler validates and redacts them), and the admin client's events are
test output, rendered by pytest's formatter. ``get_logger`` refuses any component outside
``martes``, so the admin package uses this small emitter on the stdlib logger ``testinfra.admin``
instead. It keeps the same call shape (an event name and keyword fields), so the call sites read
as before. An event name and a closed ``reason_code`` are the only fields the admin code passes:
never a tag name, digest or body.
"""

from __future__ import annotations

import logging
from typing import Any, Final

__all__ = ["ADMIN_LOGGER_NAME", "AdminEventLog", "admin_log"]

ADMIN_LOGGER_NAME: Final = "testinfra.admin"
ADMIN_FIELDS_ATTR: Final = "admin_fields"


class AdminEventLog:
    """Emits one event per call through the stdlib logger ``testinfra.admin``."""

    def __init__(self, name: str = ADMIN_LOGGER_NAME) -> None:
        self._logger = logging.getLogger(name)

    @property
    def component(self) -> str:
        return self._logger.name

    def warning(self, event: str, **fields: Any) -> None:
        self._logger.warning(event, extra={ADMIN_FIELDS_ATTR: fields}, stacklevel=2)


def admin_log() -> AdminEventLog:
    return AdminEventLog()

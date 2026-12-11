"""C-23 ``obs``: the only module that configures logging and tracing (design T-8; K-31).

Runtime (plan step S-03b), built on the decision artifacts in ``martes.obs.schema`` (S-03a):

* ``get_logger`` -- event loggers that emit ``martes.log/1`` lines (``martes.obs.log``);
* ``install_logging`` -- the root handler, the excepthooks and the sinks (``martes.obs.handlers``);
* ``span``, ``stage``, ``record_exception`` -- the span helper (``martes.obs.spans``);
* ``counter`` -- the counter helper (``martes.obs.counters``);
* ``emit_result`` -- the CLI result channel, ``martes.result/1`` (``martes.obs.results``);
* ``secret_registry`` / ``Redactor`` -- three-layer redaction (``martes.obs.redaction``);
* ``run_scope`` -- run correlation and end-of-run hooks (``martes.obs.context``).

``martes.obs.spans`` imports the OpenTelemetry SDK, so the four span names below (and the
``spans`` submodule itself) are resolved lazily through a module ``__getattr__``: importing
this package -- and therefore ``import martes.obs.counters`` or ``import martes.obs.log`` --
never imports the telemetry SDK, and the parse lane runs with ``opentelemetry`` absent.
``martes.obs.telemetry`` (the one SDK configure call and the allowlist span processor) and
``martes.obs.fdfilter`` (the fd-level entrypoint filter) are imported explicitly, never by
this package.
"""

import importlib
from typing import TYPE_CHECKING, Any

from martes.obs.context import current_run_id, register_end_of_run_hook, run_scope
from martes.obs.counters import Counter, counter, counters_snapshot
from martes.obs.handlers import (
    install_asyncio_handler,
    install_logging,
    log_file_path,
    new_event_loop,
)
from martes.obs.log import MartesLogger, get_logger
from martes.obs.redaction import Redactor, SecretRegistry, secret_registry
from martes.obs.results import ResultRefused, emit_result

if TYPE_CHECKING:  # static types only; the runtime import is the lazy ``__getattr__`` below
    from martes.obs.spans import SpanHandle, record_exception, span, stage

# The names served from ``martes.obs.spans`` (which imports the OpenTelemetry SDK). Keeping them
# out of the module import graph is what makes importing this package SDK-free (design §7.6).
_LAZY_SPAN_NAMES = frozenset({"SpanHandle", "record_exception", "span", "spans", "stage"})


def __getattr__(name: str) -> Any:
    """Resolve the span helper on first use (PEP 562), never at package import."""
    if name in _LAZY_SPAN_NAMES:
        module = importlib.import_module("martes.obs.spans")
        value = module if name == "spans" else getattr(module, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "Counter",
    "MartesLogger",
    "Redactor",
    "ResultRefused",
    "SecretRegistry",
    "SpanHandle",
    "counter",
    "counters_snapshot",
    "current_run_id",
    "emit_result",
    "get_logger",
    "install_asyncio_handler",
    "install_logging",
    "log_file_path",
    "new_event_loop",
    "record_exception",
    "register_end_of_run_hook",
    "run_scope",
    "secret_registry",
    "span",
    "stage",
]

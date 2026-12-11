"""The CLI's one wiring of the C-23 alert monitor (design T-8 "Alerts"; plan S-48; DoD 8).

``start_monitor`` takes the counter baseline before a command's run; ``evaluate_run`` evaluates
the window ending at that run, emits any ``alert_threshold_crossed`` and stores the observation,
and is called **after** the run's scope has ended (so after the end-of-run hooks, the telemetry
flush among them). ``summary_rows`` is the window as stored, evaluated, for ``doctor``. Thresholds
are the site's ``alerts.*`` keys (``AlertThresholds.from_reader``).

Evaluating never fails a command: a failure of the window store is one ``alert_evaluation_failed``
error line (``AlertMonitor.finish``), or, for ``summary_rows``, ``None`` and its closed reason code.
"""

from __future__ import annotations

from martes.config import LoadedConfig
from martes.obs.alerts import (
    AlertMonitor,
    AlertStoreError,
    AlertThresholds,
    WindowStore,
    alert_summary_rows,
    evaluate_window,
)
from martes.obs.alerts import Scalar as AlertScalar

__all__ = ["evaluate_run", "start_monitor", "summary_rows", "thresholds_of"]


def thresholds_of(config: LoadedConfig) -> AlertThresholds:
    """The site's alert thresholds and window length, read from the effective configuration."""
    return AlertThresholds.from_reader(config.snapshot.real)


def start_monitor(config: LoadedConfig) -> AlertMonitor:
    """A monitor over the window store under the data directory, its baseline taken now."""
    monitor = AlertMonitor(WindowStore(config.data_dir), thresholds_of(config))
    monitor.start()
    return monitor


def evaluate_run(
    monitor: AlertMonitor, run_id: str, *, spend_fraction: float | None = None
) -> None:
    """Evaluate the window ending at ``run_id`` (never raises for a store fault)."""
    monitor.finish(run_id, spend_fraction=spend_fraction)


def summary_rows(config: LoadedConfig) -> tuple[list[dict[str, AlertScalar]], str | None]:
    """The alert summary rows for ``doctor`` and, if the store cannot be read, its reason code.

    Without a readable store the rows are the empty window's: every row ``not_evaluated`` or
    ``ok`` as ``evaluate_window`` gives it, never a claim about runs that were not read.
    """
    thresholds = thresholds_of(config)
    try:
        recent = WindowStore(config.data_dir).recent(thresholds.window_runs)
    except AlertStoreError as error:
        return alert_summary_rows(evaluate_window([], thresholds), thresholds), error.reason_code
    return alert_summary_rows(evaluate_window(recent, thresholds), thresholds), None

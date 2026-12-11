"""The S-98w leg entry (plan S-98w): F-49, F-24, F-25 and F-42 in one dispatch.

The four cases share one fixture lifetime and one scratch tree, so they run as **one** leg and
return one report with four named sub-reports. Each sub-report is what its judge reads; nothing
here judges — the judges are ``proving.cases.f49`` and ``proving.cases.m2_judges``, which this
module never imports.

**R3-1 (the D-11 ruling):** the F-49 sub-run reaches the product's own ``run_research`` scope and
the F-24 sub-run opens a ``run_scope`` directly, so the dispatcher must not open the harness's
ambient scope for this leg (the product refuses a nested scope, ``RunAlreadyActive``).

Nothing here connects beyond loopback: each sub-run installs the below-transport seam and the
suite's own connect recorder; the offline test guard refuses every other connect.
"""

from __future__ import annotations

from typing import Any, Final

from proving.cases.f49_legs import f24_report, f25_report, f42_report, f49_report
from proving.cases.legs import LegContext, leg

__all__ = ["OWN_RUN_LEGS", "f49"]

# R3-1: this leg reaches the product's own run scope (F-49 via ``run_research``; F-24 via
# ``run_scope``), so the dispatcher must not open the ambient scope.
OWN_RUN_LEGS: Final = frozenset({"f49"})


class _Patches:
    """The minimal ``monkeypatch`` surface the fixture env installs, with undo."""

    def __init__(self) -> None:
        self._saved: list[tuple[Any, str, Any]] = []

    def setattr(self, target: Any, name: str, value: Any) -> None:
        self._saved.append((target, name, getattr(target, name)))
        setattr(target, name, value)

    def undo(self) -> None:
        for target, name, value in reversed(self._saved):
            setattr(target, name, value)
        self._saved.clear()


@leg
def f49(ctx: LegContext) -> dict[str, Any]:
    """Run the four S-98w cases over the loopback fixtures and return the combined report."""
    scratch = ctx.scratch
    patches = _Patches()
    try:
        report_f49 = f49_report(patches, scratch, run_id="f49")
        report_f24 = f24_report(patches, scratch, run_id="f24")
    finally:
        patches.undo()
    return {
        "f49": report_f49,
        "f24": report_f24,
        "f25": f25_report(scratch),
        "f42": f42_report(scratch),
    }

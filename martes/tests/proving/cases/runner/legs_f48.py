"""The F-48 leg entry (plan S-98v): the offline/loopback suite, registered as one leg.

The suite itself is ``proving.cases.f48_legs.run_limbs``; this module is only the dispatcher's
entry. It builds the loopback fixture in the leg's private scratch and restores the process
seams it installs. **It imports no judge** — the judge is ``proving.cases.f48``, which reads the
report this leg returns.

Nothing here opens a port on any address but ``127.0.0.1`` and nothing connects off loopback;
the suite's own connect recorder and the offline test guard are what make that observable.
"""

from __future__ import annotations

from typing import Any, Final

from proving.cases.f48_legs import fixture_env, run_limbs
from proving.cases.legs import LegContext, leg

__all__ = ["OWN_RUN_LEGS", "f48"]

# R3-1 (the D-11 ruling): ``f48`` reaches ``run_research``, which opens the product's own run
# scope, so the dispatcher must not also open the harness's ambient scope for it.
OWN_RUN_LEGS: Final = frozenset({"f48"})


class _Patches:
    """The minimal ``monkeypatch`` surface ``fixture_env``/``route_wire`` use, with undo."""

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
async def f48(ctx: LegContext) -> dict[str, Any]:
    """Run the nine F-48 limbs against the loopback fixture and return the report."""
    patches = _Patches()
    try:
        with fixture_env(patches, ctx.scratch) as env:
            return await run_limbs(env)
    finally:
        patches.undo()

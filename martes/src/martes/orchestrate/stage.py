"""The stage seam: the one protocol every ingest stage implements (the design record).

The design fixes the stage *rows* — ``martes.stage/1`` (one row per publication stage,
its terminal state out, the design record) and ``martes.publish/1`` (the publication
row) — but not the call signature (the change record). This module freezes
the signature before the parallel core lanes start, so every lane writes its adapter against one
seam and CP-SEAM can release the fan-out.

**No new contract type crosses the seam.** The input is the ``martes.publish/1`` row
(:class:`martes.contracts.publish.Publication`); the output is the ``martes.stage/1`` row
(:class:`martes.contracts.stage.Stage`, aliased here as ``StageRow`` so the protocol and the row
do not share a bare name). Both are contracts that already exist. A stage that needs another
concept expresses it inside its own package, never as a type here: the bounded condition on this
seam (the change record) makes any addition to the seam's shape a scope decision, not
an implementation choice.

A stage does its work and returns its terminal-state row. It neither advances the publication
row nor writes another stage's state: the wire pass commits the publication row and records
the row this method returns.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from martes.contracts.publish import Publication
from martes.contracts.stage import Stage as StageRow

__all__ = ["Stage"]


@runtime_checkable
class Stage(Protocol):
    """One stage of one publication: the publication context in, its stage row out.

    ``run`` is ``async`` to match the engine's async run path (``orchestrate.ingest.run_ingest``
    and the ``Acquisition`` seam both are) — the stage machine polls the parser spool and calls
    the model and stores from one event loop. A stage that breaches its bounds returns a row with
    ``state="failed"`` and a closed ``reason_code``; it does not raise across the seam. The row it
    returns is the ``martes.stage/1`` contract, so ``seq`` is derived from ``stage`` and a
    malformed row fails at construction.
    """

    async def run(self, context: Publication) -> StageRow: ...

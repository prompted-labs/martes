"""``martes.brief/1``: the helper child's typed brief (manifest C2; design:629; plan S-88).

``summary_text`` is synthesised from martes-fetched page content or from evidence ids —
never from provider snippet or title text (G1 amendment 2 §4). The helper treats search
results as pointers for selection only; it may not paraphrase, summarise or quote a snippet.
The verbatim case is F-49's S canary; the paraphrase case is a recorded residual (R1),
carried by the brief-synthesis prompt asset and its review — a disclosure, not a proof.

The DOI list is the brief's only actionable field. ``angle`` names the registered template
the child ran under; the persisted brief row (S-96, manifest C2) resolves it to
``{id, version, sha256}`` from martes's own registry — never from model output, so no model
can mint a template hash.

Provenance: ``nominated_dois`` entries are the denominator of D2's terminal-disposition
predicate and may carry no provider ``url``/``title``/``snippet`` field — the model is a
closed shape and cannot add one.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field

from ._base import ContractModel
from ._types import Identifier, Prose
from .provider import Doi

CONTRACT_ID: Final = "martes.brief/1"

_SUMMARY_TEXT_PROVENANCE: Final = (
    "synthesised from martes-fetched page content or from evidence ids — never from"
    " provider snippet or title text (G1 amendment 2 §4). Search results are pointers"
    " for selection only; no snippet is paraphrased, summarised or quoted; the"
    " paraphrase case is a recorded residual, not a proof."
)


class Brief(ContractModel):
    """One helper child's brief: its angle, a fetched-content summary, and the DOIs it
    nominates for acquisition."""

    contract_id: ClassVar[str] = CONTRACT_ID

    angle: Identifier
    summary_text: Annotated[Prose, Field(description=_SUMMARY_TEXT_PROVENANCE)]
    nominated_dois: Annotated[list[Doi], Field(max_length=64)]

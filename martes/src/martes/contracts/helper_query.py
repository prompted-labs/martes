"""``martes.helper_query/1``: the query martes builds for one outbound helper call
(manifest C3; design:641; plan S-88).

No free-text field, at all. Every term is a vocabulary token — a registry name or synonym,
an element symbol, one of the run's formulas, an angle keyword or a shipped-lexicon word —
that survived the vocabulary filter; off-vocabulary terms are dropped and an empty query is
refused before this value exists, so membership is enforced where the query is built (S-94)
and this contract pins the shape. There is no ``query``, ``text``, ``note`` or anything the
model could stuff prose into.

The audit row that accounts for this call carries only ``{provider, query_id, counts}``
(martes-minted ``query_id``) — never a term, URL, path or header (amendment 2 §3).
``CONTRACT_ID`` names the query value; manifest row C3 (kind ``helper_query``, shape v1)
names the audit row, a different surface.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field, StringConstraints

from ._base import ContractModel

CONTRACT_ID: Final = "martes.helper_query/1"

# A vocabulary term: no leading or trailing space, bounded length (an element symbol is one
# or two characters; a formula or a lexicon word fits the same bound).
Term = Annotated[
    str,
    StringConstraints(pattern=r"^\S(?:.*\S)?$", min_length=1, max_length=64),
]


class HelperQuery(ContractModel):
    """The filtered, capped query for one outbound helper call — its vocabulary terms."""

    contract_id: ClassVar[str] = CONTRACT_ID

    terms: Annotated[list[Term], Field(min_length=1, max_length=64)]

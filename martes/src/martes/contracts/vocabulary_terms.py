"""``martes.vocabulary_terms/1``: the ontology stage's terms-half generation reply (V14n).

V14n splits the ontology stage's single generation call into a **terms** call and an
**assertions** call, each bounded by its own reply contract so each call's output is bounded by
its section. This module is the terms half: one paper's proposed ``ReplyTerm`` list, on the
existing ``martes.prompt_input.ontology/0`` document (the spine and the passages).

**Neither half carries a cross-list validator.** The document-spanning checks — a repeated term
id, a ``domain_class`` that names no term, an assertion object or subject-term that names no
term, a ``type`` assertion on a non-class, a class with no ``type`` assertion — are properties of
the merged ``martes.vocabulary_reply/1`` document. They fire exactly once, on the merged
``VocabularyReply`` (see ``vocabulary_reply.py``), never per half. Duplicating them here would
reject a valid half for a fact only the other half supplies (an assertion references a term the
assertions half does not carry).

``ContractModel``'s ``extra="forbid"`` is the fail-closed edge: a reply carrying the other half's
list, or any code-owned field (a ``term_id`` inside a term), is refused, never repaired.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field

from ._base import ContractModel
from ._types import PublicationId
from .vocabulary_reply import ReplyTerm

__all__ = ["VocabularyTermsReply"]

CONTRACT_ID: Final = "martes.vocabulary_terms/1"

# The terms half reuses the existing ontology input document. The document's own constant lives in
# ``ontology/stage.py::ONTOLOGY_INPUT_FORMAT``; a contract module must not import the ontology lane
# (that direction is a cycle), so the two are pinned together by test. A literal, not a free
# string, so a model answering another document fails closed.
InputFormat = Literal["martes.prompt_input.ontology/0"]


class VocabularyTermsReply(ContractModel):
    """The ``martes.vocabulary_terms/1`` document: the terms half of one paper's vocabulary."""

    contract_id: ClassVar[str] = CONTRACT_ID

    input: InputFormat
    publication_id: PublicationId
    terms: Annotated[list[ReplyTerm], Field(min_length=1, max_length=512)]

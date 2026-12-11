"""``martes.vocabulary_assertions/1``: the ontology stage's assertions-half reply (V14n).

V14n splits the ontology stage's single generation call into a terms call and an **assertions**
call. This module is the assertions half: one paper's proposed ``ReplyAssertion`` list, on a
document that carries the spine, the passages and the terms half's reply (short ids verbatim), so
the model can reference ``t1..tN`` without re-emitting the terms.

**Neither half carries a cross-list validator.** The document-spanning checks — a repeated term
id, a ``domain_class`` that names no term, an assertion term or object that names no term, a
``type`` assertion on a non-class, a class with no ``type`` assertion — are properties of the
merged ``martes.vocabulary_reply/1`` document and fire exactly once, on the merged
``VocabularyReply``. This half is validated alone, so a reference the other half supplies does
not refuse it.

**Provenance (V14n, ruling §1 — documented, not extended).** The stored
``martes.paper_vocabulary/1`` record names a single prompt triple (``VocabularyProvenance``), and
``content_digest`` hashes ``terms`` plus that provenance. The stored triple names the **terms**
asset's, because the hash covers the terms the terms asset produced; the **assertions** asset's
triple is recorded per admitted attempt by the LLM ledger (``llm/ledger.py``;
``state/ledger.py`` writes ``prompt_id``/``prompt_version``/``prompt_sha256``). Extending
``VocabularyProvenance`` to two triples would move the stored contract and the digest, so it is
deliberately not done.

``ContractModel``'s ``extra="forbid"`` refuses the other half's list or any code-owned field
(a ``term_id`` or ``assertion_id`` inside an assertion), never repaired.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field

from ._base import ContractModel
from ._types import PublicationId
from .vocabulary_reply import ReplyAssertion

__all__ = ["ONTOLOGY_ASSERTIONS_INPUT_FORMAT", "VocabularyAssertionsReply"]

CONTRACT_ID: Final = "martes.vocabulary_assertions/1"

# The assertions half's input document: the ontology spine, the passages, and the terms half's
# reply. This is the document's own format id; the ontology lane (V14n) imports this constant to
# build the document, so there is one home, not a lane copy pinned by test.
ONTOLOGY_ASSERTIONS_INPUT_FORMAT: Final = "martes.prompt_input.ontology_assertions/0"

# The reply echoes that format id. A literal, not a free string, so a model answering another
# document fails closed.
InputFormat = Literal["martes.prompt_input.ontology_assertions/0"]


class VocabularyAssertionsReply(ContractModel):
    """The ``martes.vocabulary_assertions/1`` document: one paper's assertions half."""

    contract_id: ClassVar[str] = CONTRACT_ID

    input: InputFormat
    publication_id: PublicationId
    assertions: Annotated[list[ReplyAssertion], Field(max_length=4000)]

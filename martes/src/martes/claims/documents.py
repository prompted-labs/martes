"""The three Claimify prompt inputs, in exactly the shapes the shipped prompts document.

``prompts/claimify_select.md`` names ``martes.prompt_input.claimify_select/1`` and takes the
publication id, the candidate properties and one labelled sentence per input sentence.
``prompts/claimify_disambiguate.md`` names ``…claimify_disambiguate/1`` and takes the publication
id and the selected sentences. ``prompts/claim_set.md`` names ``…claim_set/0`` and takes the
publication id, the DOI or null, the properties and the disambiguated sentences with their
provenance.

The select and disambiguation documents carry each sentence's **stage-global short id** (``s1`` ..
``sN``) and its text — never a 64-hex hash: a model that copies hashes fabricates them, and an id
is a few characters. The ids are a slice of one stage list, never renumbered per window, so an id
from another window is still detectable. The decomposition document keeps hashes: it is not on the
short-id wire.

Every document is one JSON string with no pretty printing, and no paper text appears outside the
sentences the prompts are allowed to analyse. The property list is the profile's own
``{id, unit}`` view, so the model never invents a unit the registry does not hold.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile

__all__ = [
    "DECOMPOSITION_INPUT",
    "DISAMBIGUATION_INPUT",
    "SELECTION_INPUT",
    "LabelledSentence",
    "decomposition_document",
    "disambiguation_document",
    "label_sentences",
    "selection_document",
]

SELECTION_INPUT: Final = "martes.prompt_input.claimify_select/1"
DISAMBIGUATION_INPUT: Final = "martes.prompt_input.claimify_disambiguate/1"
DECOMPOSITION_INPUT: Final = "martes.prompt_input.claim_set/0"


@dataclass(frozen=True)
class LabelledSentence:
    """One sentence as a short-id document carries it: its stage-global id and its text."""

    id: str
    text: str


def label_sentences(sentences: Sequence[Sentence]) -> tuple[LabelledSentence, ...]:
    """Number the stage's sentences ``s1..sN`` in body order.

    A window carries a contiguous slice of this list (``s121..s180``), so a cross-window id
    bleed is detectable as an id outside the window's slice.
    """
    return tuple(
        LabelledSentence(id=f"s{index}", text=sentence.text)
        for index, sentence in enumerate(sentences, start=1)
    )


def selection_document(
    profile: M3Profile, *, publication_id: str, sentences: Sequence[LabelledSentence]
) -> str:
    """The ``claimify_select`` input: properties and every candidate sentence, by short id."""
    document = {
        "input": SELECTION_INPUT,
        "publication_id": publication_id,
        "properties": profile.properties(),
        "sentences": [{"id": labelled.id, "text": labelled.text} for labelled in sentences],
    }
    return json.dumps(document, separators=(",", ":"))


def disambiguation_document(
    *, publication_id: str, sentences: Sequence[LabelledSentence]
) -> str:
    """The ``claimify_disambiguate`` input: the sentences the selection stage kept, by short id."""
    document = {
        "input": DISAMBIGUATION_INPUT,
        "publication_id": publication_id,
        "sentences": [{"id": labelled.id, "text": labelled.text} for labelled in sentences],
    }
    return json.dumps(document, separators=(",", ":"))


def decomposition_document(
    profile: M3Profile,
    *,
    publication_id: str,
    doi: str | None,
    sentences: Sequence[Sentence],
) -> str:
    """The ``claim_set`` input: the disambiguated sentences with the provenance to copy.

    ``doi`` is null for a document-origin publication; the ``doi`` key stays present so the input
    shape a prompt documents does not change with the paper's origin.
    """
    document = {
        "input": DECOMPOSITION_INPUT,
        "publication_id": publication_id,
        "doi": doi,
        "properties": profile.properties(),
        "sentences": [
            {
                "sentence_hash": sentence.sentence_hash,
                "page": sentence.page,
                "section": sentence.section,
                "origin": sentence.origin,
                "text": sentence.text,
            }
            for sentence in sentences
        ],
    }
    return json.dumps(document, separators=(",", ":"))

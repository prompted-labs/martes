"""The three Claimify prompt inputs, in exactly the shapes their shipped prompts document.

Each document's keys are asserted as a set, so adding a key the prompt does not describe fails;
the property list is the profile's own ``{id, unit}`` view, and the sentence text appears only
inside ``sentences`` (the one place a prompt is allowed to analyse it).
"""

from __future__ import annotations

import json
from typing import Any, cast

from martes.claims.documents import (
    decomposition_document,
    disambiguation_document,
    label_sentences,
    selection_document,
)
from martes.claims.sentences import claim_candidates

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."


def _body(world: Any) -> bytes:
    assert world.publication.markdown_sha256 is not None
    return cast(bytes, world.store.get(world.publication.markdown_sha256))


def _candidates(world: Any) -> list[Any]:
    return list(claim_candidates(_body(world), world.sidecar))


def test_the_selection_document_has_exactly_the_documented_keys(world: Any) -> None:
    candidates = _candidates(world)
    labelled = label_sentences([candidate.sentence for candidate in candidates])
    document = json.loads(
        selection_document(world.profile, publication_id=PUBLICATION_ID, sentences=labelled)
    )
    assert set(document) == {"input", "publication_id", "properties", "sentences"}
    assert document["input"] == "martes.prompt_input.claimify_select/1"
    assert document["publication_id"] == PUBLICATION_ID
    assert document["properties"] == world.profile.properties()
    assert [item["id"] for item in document["sentences"]] == [
        f"s{index}" for index in range(1, len(labelled) + 1)
    ]
    assert [item["text"] for item in document["sentences"]] == [
        candidate.sentence.text for candidate in candidates
    ]
    assert all(set(item) == {"id", "text"} for item in document["sentences"])


def test_the_disambiguation_document_has_exactly_the_documented_keys(world: Any) -> None:
    labelled = label_sentences([candidate.sentence for candidate in _candidates(world)])
    document = json.loads(
        disambiguation_document(publication_id=PUBLICATION_ID, sentences=labelled)
    )
    assert set(document) == {"input", "publication_id", "sentences"}
    assert document["input"] == "martes.prompt_input.claimify_disambiguate/1"
    assert [item["text"] for item in document["sentences"]] == [item.text for item in labelled]
    assert all(set(item) == {"id", "text"} for item in document["sentences"])


def test_the_decomposition_document_carries_provenance_and_no_stray_text(world: Any) -> None:
    sentences = [candidate.sentence for candidate in _candidates(world)]
    document = json.loads(
        decomposition_document(
            world.profile, publication_id=PUBLICATION_ID, doi=DOI, sentences=sentences
        )
    )
    assert set(document) == {
        "input",
        "publication_id",
        "doi",
        "properties",
        "sentences",
    }
    assert document["input"] == "martes.prompt_input.claim_set/0"
    assert document["doi"] == DOI
    first = document["sentences"][0]
    assert set(first) == {"sentence_hash", "page", "section", "origin", "text"}
    for key, value in document.items():
        if key == "sentences":
            continue
        assert CAPACITY not in json.dumps(value)


def test_the_decomposition_document_accepts_a_null_doi(world: Any) -> None:
    """A document-origin paper has no DOI; the key stays present and reads null.

    The input shape a prompt documents does not change with the paper's origin, so a nullable
    ``doi`` carries null rather than dropping the key.
    """
    sentences = [candidate.sentence for candidate in _candidates(world)]
    document = json.loads(
        decomposition_document(
            world.profile, publication_id=PUBLICATION_ID, doi=None, sentences=sentences
        )
    )
    assert set(document) == {
        "input",
        "publication_id",
        "doi",
        "properties",
        "sentences",
    }
    assert document["doi"] is None
    assert document["input"] == "martes.prompt_input.claim_set/0"

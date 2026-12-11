"""The body + sidecar → prompt input document: the pairing, the grouping and the section scope."""

from __future__ import annotations

import json
from typing import Any

import pytest

from martes.contracts.parse import Parse
from martes.extraction.errors import ExtractionError
from martes.extraction.passages import (
    INPUT_FORMAT,
    Sentence,
    extraction_document,
    in_scope,
    passages,
    read_sentences,
    sentence_ids,
)
from martes.extraction.profile import M3Profile
from martes.markdown.canonical import body_sha256
from martes.parse.worker import sentence_hash


def _sentences(world: Any) -> list[Sentence]:
    body = world.store.get(world.publication.markdown_sha256)
    sidecar = Parse.from_untrusted_json(world.store.get(world.publication.parse_sha256))
    return read_sentences(body, sidecar)


def test_the_body_and_sidecar_pair_one_sentence_to_one_span(world: Any) -> None:
    sentences = _sentences(world)
    assert [sentence.sentence_hash for sentence in sentences] == [
        sentence_hash("The specific capacity is 150 mAh/g."),
        sentence_hash("LiFePO4 operates at an average voltage of 3.45 V versus Li/Li+."),
    ]
    assert [sentence.page for sentence in sentences] == [1, 2]
    assert all(sentence.span_id.startswith("spn_") for sentence in sentences)


def test_a_body_that_lost_a_sentence_is_refused(world: Any) -> None:
    body = world.store.get(world.publication.markdown_sha256)
    sidecar = Parse.from_untrusted_json(world.store.get(world.publication.parse_sha256))
    drifted = body.replace(b"The specific capacity is 150 mAh/g.\n", b"")
    assert body_sha256(drifted) != sidecar.markdown_sha256
    with pytest.raises(ExtractionError) as caught:
        read_sentences(drifted, sidecar)
    assert caught.value.reason_code == "markdown_not_canonical"


def test_read_sentences_refuses_a_page_whose_span_count_disagrees(world: Any) -> None:
    body = world.store.get(world.publication.markdown_sha256)
    sidecar = Parse.from_untrusted_json(world.store.get(world.publication.parse_sha256))
    moved = [
        span.model_copy(update={"page": 1}) if span.page == 2 else span for span in sidecar.spans
    ]
    tampered = Parse.model_validate(
        {**sidecar.model_dump(), "spans": [span.model_dump() for span in moved]}
    )
    with pytest.raises(ExtractionError) as caught:
        read_sentences(body, tampered)
    assert caught.value.reason_code == "markdown_sidecar_mismatch"


def test_read_sentences_refuses_a_span_hash_that_disagrees(world: Any) -> None:
    body = world.store.get(world.publication.markdown_sha256)
    sidecar = Parse.from_untrusted_json(world.store.get(world.publication.parse_sha256))
    first, second = sidecar.spans[0], sidecar.spans[1]
    swapped = [
        first.model_copy(update={"sentence_hash": second.sentence_hash}),
        second.model_copy(update={"sentence_hash": first.sentence_hash}),
        *sidecar.spans[2:],
    ]
    tampered = Parse.model_validate(
        {**sidecar.model_dump(), "spans": [span.model_dump() for span in swapped]}
    )
    with pytest.raises(ExtractionError) as caught:
        read_sentences(body, tampered)
    assert caught.value.reason_code == "markdown_sentence_hash_mismatch"


def test_passages_group_consecutive_sentences_by_page_section_and_origin() -> None:
    same = [
        _sentence(1, "a", section="results", origin="text"),
        _sentence(1, "b", section="results", origin="text"),
        _sentence(1, "c", section="results", origin="table"),
        _sentence(2, "d", section="results", origin="table"),
    ]
    grouped = passages(same)
    assert [(p.page, p.section, p.origin, len(p.sentences)) for p in grouped] == [
        (1, "results", "text", 2),
        (1, "results", "table", 1),
        (2, "results", "table", 1),
    ]


def test_the_profile_sections_scope_the_passages_and_unclassified_text_is_kept() -> None:
    profile = M3Profile.from_package()
    grouped = passages(
        (
            _sentence(1, "a", section="results"),
            _sentence(2, "b", section="references"),
            _sentence(3, "c", section=None),
            _sentence(4, "d", section="acknowledgements"),
        )
    )
    kept = in_scope(grouped, profile)
    assert [passage.sentences[0].text for passage in kept] == ["a", "c"]


def test_the_corrected_sidecar_other_section_is_kept_and_unlisted_sections_are_dropped() -> None:
    profile = M3Profile.from_package()
    grouped = passages(
        (
            _sentence(1, "other", section="other"),
            _sentence(2, "refs", section="references"),
            _sentence(3, "supp", section="supplementary"),
            _sentence(4, "concl", section="conclusion"),
        )
    )
    kept = in_scope(grouped, profile)
    assert [passage.sentences[0].text for passage in kept] == ["other"]
    assert [passage.sentences[0].text for passage in grouped if passage not in kept] == [
        "refs",
        "supp",
        "concl",
    ]


def test_the_document_is_the_prompt_input_shape(world: Any) -> None:
    profile = world.profile
    grouped = in_scope(passages(_sentences(world)), profile)
    document = json.loads(
        extraction_document(
            profile, publication_id=world.publication.publication_id, grouped=grouped
        )
    )
    assert document["input"] == INPUT_FORMAT
    assert document["publication_id"] == world.publication.publication_id
    assert document["profile"]["profile_id"] == profile.profile_id
    assert document["profile"]["surface_forms"]["density"]
    assert document["properties"] == profile.properties()
    hashes = [s["sentence_hash"] for p in document["passages"] for s in p["sentences"]]
    assert hashes == [
        sentence_hash("The specific capacity is 150 mAh/g."),
        sentence_hash("LiFePO4 operates at an average voltage of 3.45 V versus Li/Li+."),
    ]
    for passage in document["passages"]:
        for sentence in passage["sentences"]:
            assert sentence["sentence_hash"] == sentence_hash(sentence["text"])


def test_the_input_format_is_the_sentence_id_version() -> None:
    assert INPUT_FORMAT == "martes.prompt_input.extraction/1"


def test_the_document_carries_the_stage_global_short_ids_in_body_order(world: Any) -> None:
    profile = world.profile
    grouped = in_scope(passages(_sentences(world)), profile)
    document = json.loads(
        extraction_document(
            profile, publication_id=world.publication.publication_id, grouped=grouped
        )
    )
    ids = [s["sentence_id"] for p in document["passages"] for s in p["sentences"]]
    assert ids == ["s1", "s2"] == list(sentence_ids(grouped))
    assert [s.text for s in sentence_ids(grouped).values()] == [
        "The specific capacity is 150 mAh/g.",
        "LiFePO4 operates at an average voltage of 3.45 V versus Li/Li+.",
    ]


def test_the_labeller_numbers_across_passage_boundaries_and_is_deterministic() -> None:
    grouped = passages(
        (
            _sentence(1, "a", origin="text"),
            _sentence(1, "b", origin="text"),
            _sentence(1, "c", origin="table"),
            _sentence(2, "d", origin="text"),
        )
    )
    assert [(p.page, p.origin, len(p.sentences)) for p in grouped] == [
        (1, "text", 2),
        (1, "table", 1),
        (2, "text", 1),
    ]
    first = sentence_ids(grouped)
    assert list(first) == ["s1", "s2", "s3", "s4"]
    assert [s.text for s in first.values()] == ["a", "b", "c", "d"]
    assert sentence_ids(grouped) == first


def _sentence(
    page: int, text: str, *, section: str | None = "results", origin: Any = "text"
) -> Sentence:
    return Sentence(
        page=page,
        text=text,
        sentence_hash=sentence_hash(text),
        section=section,
        origin=origin,
        span_id="spn_" + "a" * 32,
    )

"""The provenance limbs, one test per failure and one per pass (design §B.4.1).

Each test is written so the limb it names is the *only* reason it can fail: a sentence that states
the value, the unit and the material, on the page the item names, with a declared surface form,
passes; every other case changes exactly one of those facts.
"""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.extraction.provenance import check_item, crossed_value_ids, sentences_index
from martes.parse.worker import sentence_hash, span_id

PUBLICATION = "pub_" + "a" * 32
BOX = [0.0, 0.0, 10.0, 10.0]
CAPACITY = "The specific capacity is 150 mAh/g."
VOLTAGE = "LiFePO4 operates at an average voltage of 3.45 V versus Li/Li+."
PROFILE = M3Profile.from_package()


def _sentence(page: int, text: str) -> Sentence:
    digest = sentence_hash(text)
    return Sentence(
        page=page,
        text=text,
        sentence_hash=digest,
        section="results",
        origin="text",
        span_id=span_id(PUBLICATION, page, BOX, digest),
    )


def _value(sentence: Sentence, **over: Any) -> ExtractedValue:
    values: dict[str, Any] = {
        "value_id": "val_" + "1" * 32,
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "quote": sentence.text,
        "confidence": "high",
        "material_mention": None,
        "material_key": None,
        "material_entity_id": None,
        "source": SourceSpan(
            page=sentence.page,
            section=sentence.section,
            sentence_hash=sentence.sentence_hash,
            origin=sentence.origin,
            span_id=sentence.span_id,
        ),
        "disposition": "asserted",
        "conflict_group_id": None,
        "prompt_id": "martes.prompt.extraction",
        "prompt_version": "0.3.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return ExtractedValue(**values)


def _check(item: ExtractedValue, sentences: list[Sentence]) -> Any:
    return check_item(item, sentences_by_hash=sentences_index(sentences), profile=PROFILE)


def test_a_stated_value_passes_and_resolves_its_span() -> None:
    sentence = _sentence(1, CAPACITY)
    verdict = _check(_value(sentence), [sentence])
    assert verdict.ok is True
    assert verdict.reason_code is None
    assert verdict.attestation_grade is False
    assert verdict.sentence is not None
    assert verdict.sentence.span_id == sentence.span_id


def test_an_unresolved_sentence_hash_is_dropped() -> None:
    sentence = _sentence(1, CAPACITY)
    verdict = _check(_value(sentence, source=_source(sentence, sentence_hash="0" * 64)), [sentence])
    assert (verdict.ok, verdict.reason_code) == (False, "sentence_hash_unresolved")


def test_the_quote_and_page_limbs_are_retired() -> None:
    """Code supplies ``quote`` and ``page`` from the resolved sentence.

    ``quote_not_in_sentence`` and ``page_mismatch`` were tautological once code owns the text and
    the page, so they are retired from the verdict set. A check that cannot
    fail must not be counted — this pins the retirement rather than the old behaviour.
    """
    sentence = _sentence(1, CAPACITY)
    verdict = _check(
        _value(
            sentence,
            quote="A sentence the paper never printed.",
            source=_source(sentence, page=4),
        ),
        [sentence],
    )
    assert verdict.ok is True
    assert verdict.reason_code is None


def test_a_property_the_profile_does_not_name_is_dropped() -> None:
    # The profile is registry-wide; only an id outside the registry is unnamed by it.
    sentence = _sentence(1, "The lattice constant is 4.2 A.")
    verdict = _check(
        _value(sentence, property_id="lattice_constant", value=4.2, unit="A"), [sentence]
    )
    assert (verdict.ok, verdict.reason_code) == (False, "property_not_in_profile")


def test_a_value_in_an_excluded_context_is_dropped_with_its_own_reason() -> None:
    sentence = _sentence(1, "The energy density is 500 Wh/kg.")
    verdict = _check(
        _value(sentence, property_id="density", value=500.0, unit="g/cm^3"), [sentence]
    )
    assert (verdict.ok, verdict.reason_code) == (False, "surface_form_excluded")


def test_a_value_with_no_declared_surface_form_in_the_line_is_dropped() -> None:
    sentence = _sentence(1, "The sample was heated overnight.")
    verdict = _check(
        _value(sentence, property_id="density", value=None, unit="g/cm^3"), [sentence]
    )
    assert (verdict.ok, verdict.reason_code) == (False, "surface_form_unmatched")


def test_a_property_without_declared_forms_is_kept_and_labelled_attestation_grade() -> None:
    sentence = _sentence(1, "The sample was heated overnight.")
    document = _shipped_document()
    surface_forms = dict(document["surface_forms"])
    del surface_forms["density"]
    document["surface_forms"] = surface_forms
    profile = M3Profile.from_mapping(document)
    verdict = check_item(
        _value(sentence, property_id="density", value=None, unit="g/cm^3"),
        sentences_by_hash=sentences_index([sentence]),
        profile=profile,
    )
    assert verdict.ok is True
    assert verdict.attestation_grade is True


def test_a_sentence_stated_only_in_words_has_no_value_to_check() -> None:
    sentence = _sentence(1, "The sample showed a high specific capacity.")
    verdict = _check(_value(sentence, value=None), [sentence])
    assert verdict.ok is True


def test_crossed_material_pairings_are_both_dropped() -> None:
    sentence = _sentence(
        1, "LiFePO4 delivers 160 mAh/g while Li4Ti5O12 delivers 175 mAh/g."
    )
    wrong = [
        _value(sentence, value_id="val_" + "1" * 32, value=175.0, material_mention="LiFePO4"),
        _value(sentence, value_id="val_" + "2" * 32, value=160.0, material_mention="Li4Ti5O12"),
    ]
    assert crossed_value_ids([(item, sentence) for item in wrong]) == (
        "val_" + "1" * 32,
        "val_" + "2" * 32,
    )


def test_an_ordered_two_material_pairing_is_not_crossed() -> None:
    sentence = _sentence(
        1, "LiFePO4 delivers 160 mAh/g while Li4Ti5O12 delivers 175 mAh/g."
    )
    right = [
        _value(sentence, value_id="val_" + "1" * 32, value=160.0, material_mention="LiFePO4"),
        _value(sentence, value_id="val_" + "2" * 32, value=175.0, material_mention="Li4Ti5O12"),
    ]
    assert crossed_value_ids([(item, sentence) for item in right]) == ()


def _source(sentence: Sentence, **over: Any) -> SourceSpan:
    values: dict[str, Any] = {
        "page": sentence.page,
        "section": sentence.section,
        "sentence_hash": sentence.sentence_hash,
        "origin": sentence.origin,
        "span_id": sentence.span_id,
    }
    values.update(over)
    return SourceSpan(**values)


def _shipped_document() -> dict[str, Any]:
    raw = files("martes.prompts").joinpath("m3_extraction_profile.json").read_text("utf-8")
    document: dict[str, Any] = json.loads(raw)
    return document

"""The design's value/property provenance fixtures, each asserted to fail the limb it names.

Round 3 §B.3 closes O-SEC2-1 with four negative fixtures that must be dropped, not repaired:
an invented value, an invented material mention, a two-material sentence with a value bound to
the wrong material, and an invented unit. Each assertion here turns red on an implementation that
only checked the quote and the hash (round 2's limb), which is what makes the file worth keeping.
"""

from __future__ import annotations

from typing import Any

from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.extraction.provenance import check_item, crossed_value_ids, sentences_index
from martes.parse.worker import sentence_hash, span_id

PUBLICATION = "pub_" + "a" * 32
BOX = [0.0, 0.0, 10.0, 10.0]
PROFILE = M3Profile.from_package()
TWO_MATERIALS = "LiFePO4 delivers 160 mAh/g while Li4Ti5O12 delivers 175 mAh/g."
CAPACITY = "The specific capacity is 150 mAh/g."
# O-SEC3-1(a): the design's named falsifier — ``Al`` is a substring of "also", not a token.
ALSO_OBSERVED = "The specific capacity was also observed to be 150 mAh/g."
FORMULA_SENTENCE = "The LiFePO4 cathode specific capacity was 150 mAh/g."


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


def _verdict(item: ExtractedValue, sentences: list[Sentence]) -> Any:
    return check_item(item, sentences_by_hash=sentences_index(sentences), profile=PROFILE)


def test_the_positive_control_passes_so_the_negatives_are_not_vacuous() -> None:
    sentence = _sentence(1, CAPACITY)
    verdict = _verdict(_value(sentence), [sentence])
    assert verdict.ok is True


def test_a_value_the_sentence_does_not_state_is_dropped() -> None:
    sentence = _sentence(1, CAPACITY)
    verdict = _verdict(_value(sentence, value=200.0), [sentence])
    assert (verdict.ok, verdict.reason_code) == (False, "value_not_in_sentence")


def test_an_invented_material_mention_is_dropped() -> None:
    sentence = _sentence(1, CAPACITY)
    verdict = _verdict(_value(sentence, material_mention="LiCoO2"), [sentence])
    assert (verdict.ok, verdict.reason_code) == (False, "material_not_in_sentence")


def test_material_token_boundary_drops_a_substring_coincidence() -> None:
    """O-SEC3-1(a): ``Al`` inside "also" is not the material the sentence names."""
    sentence = _sentence(1, ALSO_OBSERVED)
    verdict = _verdict(_value(sentence, material_mention="Al"), [sentence])
    assert (verdict.ok, verdict.reason_code) == (False, "material_not_in_sentence")


def test_material_token_boundary_admits_a_whole_token() -> None:
    """The token rule is not a blanket: a formula that is one token still passes."""
    sentence = _sentence(1, FORMULA_SENTENCE)
    verdict = _verdict(_value(sentence, material_mention="LiFePO4"), [sentence])
    assert verdict.ok is True


def test_an_invented_unit_is_dropped() -> None:
    sentence = _sentence(1, CAPACITY)
    verdict = _verdict(_value(sentence, unit="Wh/kg"), [sentence])
    assert (verdict.ok, verdict.reason_code) == (False, "unit_not_in_sentence")


def test_a_value_bound_to_the_wrong_material_is_dropped() -> None:
    sentence = _sentence(1, TWO_MATERIALS)
    wrong = [
        _value(sentence, value_id="val_" + "1" * 32, value=175.0, material_mention="LiFePO4"),
        _value(sentence, value_id="val_" + "2" * 32, value=160.0, material_mention="Li4Ti5O12"),
    ]
    crossed = crossed_value_ids([(item, sentence) for item in wrong])
    assert crossed == ("val_" + "1" * 32, "val_" + "2" * 32)
    # And the correct binding of the same sentence is not dropped, so the guard is not a blanket.
    right = [
        _value(sentence, value_id="val_" + "1" * 32, value=160.0, material_mention="LiFePO4"),
        _value(sentence, value_id="val_" + "2" * 32, value=175.0, material_mention="Li4Ti5O12"),
    ]
    assert crossed_value_ids([(item, sentence) for item in right]) == ()

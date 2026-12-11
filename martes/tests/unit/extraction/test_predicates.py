"""``asserted_items``: the one predicate the graph, the vocabulary and the row count read.

FU-M3-105 persists ``len(asserted_items(extraction))`` as the publication row's ``value_count``,
so the helper must select exactly the ``disposition == "asserted"`` values and drop the
``disputed`` and ``duplicate`` ones the conflict pass marked.
"""

from __future__ import annotations

from typing import Any

from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.extraction.predicates import asserted_items

PUBLICATION = "pub_" + "a" * 32


def _item(**over: Any) -> ExtractedValue:
    index = over.pop("index", 0)
    values: dict[str, Any] = {
        "value_id": "val_" + f"{index:032x}",
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "quote": "The specific capacity is 150 mAh/g.",
        "confidence": "high",
        "material_mention": None,
        "material_key": None,
        "material_entity_id": None,
        "source": SourceSpan(
            page=1,
            section="results",
            sentence_hash=f"{index:064x}",
            origin="text",
            span_id="spn_" + "a" * 32,
        ),
        "disposition": "asserted",
        "conflict_group_id": None,
        "prompt_id": "martes.prompt.extraction",
        "prompt_version": "0.3.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return ExtractedValue(**values)


def _extraction(items: list[ExtractedValue]) -> Extraction:
    return Extraction(profile_id="profile.m3.1", publication_id=PUBLICATION, items=items)


def test_asserted_items_selects_only_asserted_dispositions() -> None:
    items = [
        _item(index=0),
        _item(index=1, disposition="duplicate"),
        _item(index=2, disposition="disputed", conflict_group_id="cfg_" + "b" * 32),
    ]
    selected = asserted_items(_extraction(items))
    assert [item.value_id for item in selected] == ["val_" + f"{0:032x}"]
    assert len(selected) == 1


def test_asserted_items_keeps_every_asserted_value_in_record_order() -> None:
    items = [_item(index=0), _item(index=1), _item(index=2, disposition="duplicate")]
    assert asserted_items(_extraction(items)) == [items[0], items[1]]


def test_asserted_items_of_an_empty_record_is_empty() -> None:
    assert asserted_items(_extraction([])) == []

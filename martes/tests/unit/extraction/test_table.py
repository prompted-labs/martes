"""The one table-scope derivation and the two extraction readers (V14r-C).

The synthetic fixture uses invented generic labels only (never corpus text). It is red on the old
code and green on the new in each reader:

* limb 5d reads the union of the cited sentence and the cell's resolved column header;
* the conflict material key reads the row-label material as a union with the item's own identity.

Each reader has its own red-on-remove proof, plus the negative guards (a header that does not
declare still drops; a table-free sentence is unchanged; an unresolved row side stays fail-closed).
"""

from __future__ import annotations

import json
from typing import Any

from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.entity.key import material_entity_id, material_key
from martes.extraction.conflicts import label_material_identity, resolve_conflicts
from martes.extraction.normalise import normalise
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.extraction.provenance import check_item, sentences_index
from martes.extraction.stage import _material_check, _table_materials
from martes.extraction.table import (
    AMBIGUOUS_HEADER,
    AMBIGUOUS_ROW_LABEL,
    LEFT_TOLERANCE_POINTS,
    LINE_HEIGHT_FACTOR,
    MAX_HEADER_ROWS_ABOVE,
    NO_ROW_LABEL,
    X_COLUMN_TOLERANCE_POINTS,
    Y_BASELINE_TOLERANCE_POINTS,
    Y_ROW_TOLERANCE_POINTS,
    TableGeometry,
    TableScope,
    derive_table_geometry,
    resolve_table_scope,
    row_scope_text,
)
from martes.parse.worker import sentence_hash, span_id

PROFILE = M3Profile.from_package()
PUBLICATION = "pub_" + "b" * 32
BOX = [0.0, 0.0, 10.0, 10.0]


def _sentence(text: str, *, page: int = 1, bbox: list[float] | None = None) -> Sentence:
    box = BOX if bbox is None else bbox
    digest = sentence_hash(text)
    return Sentence(
        page=page,
        text=text,
        sentence_hash=digest,
        section="results",
        origin="text",
        span_id=span_id(PUBLICATION, page, box, digest),
    )


def _value(sentence: Sentence, **over: Any) -> ExtractedValue:
    values: dict[str, Any] = {
        "value_id": "val_" + "1" * 32,
        "property_id": "specific_capacity",
        "value": 42.0,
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


def _declares(text: str) -> bool:
    return PROFILE.surface_verdict("specific_capacity", text).matches


def _check(item: ExtractedValue, sentences: list[Sentence], table_geometry: Any) -> Any:
    return check_item(
        item,
        sentences_by_hash=sentences_index(sentences),
        profile=PROFILE,
        table_geometry=table_geometry,
    )


def _cell_geometry(table_fixture: Any, role: str) -> TableGeometry:
    geometry = derive_table_geometry(table_fixture.sentences, table_fixture.sidecar)
    return geometry[table_fixture.by_role[role].span_id]


def _labelled_geometry(cells: list[Sentence], labels: list[str]) -> dict[str, TableGeometry]:
    """A direct geometry map: one resolved nearest-left label per cell (no derivation needed)."""
    header = _sentence("Specific capacity (column header)")
    return {
        cell.span_id: TableGeometry(((header,),), _sentence(label), None)
        for cell, label in zip(cells, labels, strict=True)
    }


def test_the_pinned_constants_are_shipped() -> None:
    assert LINE_HEIGHT_FACTOR == 1.5
    assert Y_BASELINE_TOLERANCE_POINTS == 4.0
    assert X_COLUMN_TOLERANCE_POINTS == 1.0
    assert MAX_HEADER_ROWS_ABOVE == 3
    assert Y_ROW_TOLERANCE_POINTS == 1.0
    assert LEFT_TOLERANCE_POINTS == 1.0


def test_the_derivation_resolves_both_cells(table_fixture: Any) -> None:
    for role, label in (("cell_a", "row_a"), ("cell_b", "row_b")):
        geometry = _cell_geometry(table_fixture, role)
        scope = resolve_table_scope(geometry, declares=_declares, material_check=None)
        assert scope.column_header is not None
        assert scope.column_header.text == table_fixture.by_role["header"].text
        assert scope.row_label is table_fixture.by_role[label]
        assert (scope.header_code, scope.row_code) == (None, None)


def test_limb_5d_reads_the_header_so_both_cells_admit(table_fixture: Any) -> None:
    geometry = derive_table_geometry(table_fixture.sentences, table_fixture.sidecar)
    sentences = list(table_fixture.sentences)
    cell_a = _value(table_fixture.by_role["cell_a"], value_id="val_" + "a" * 32, value=42.0)
    cell_b = _value(table_fixture.by_role["cell_b"], value_id="val_" + "b" * 32, value=57.0)
    for item in (cell_a, cell_b):
        verdict = _check(item, sentences, geometry)
        assert verdict.ok is True, verdict.reason_code
        assert verdict.reason_code is None


def test_without_the_wiring_limb_5d_drops_both_cells(table_fixture: Any) -> None:
    """Red on the old code (``table_geometry=None``): the cell states no property, so it drops."""
    sentences = list(table_fixture.sentences)
    for role, value in (("cell_a", 42.0), ("cell_b", 57.0)):
        verdict = _check(_value(table_fixture.by_role[role], value=value), sentences, None)
        assert (verdict.ok, verdict.reason_code) == (False, "surface_form_unmatched")


def test_red_on_remove_for_the_conflict_key(table_fixture: Any) -> None:
    """Removing ``table_materials`` brings back the empty-material collision (disputed)."""
    cell_a = _value(table_fixture.by_role["cell_a"], value_id="val_" + "a" * 32, value=42.0)
    cell_b = _value(table_fixture.by_role["cell_b"], value_id="val_" + "b" * 32, value=57.0)
    key_a = material_key(table_fixture.by_role["row_a"].text)
    key_b = material_key(table_fixture.by_role["row_b"].text)
    assert key_a is not None and key_b is not None and key_a != key_b
    materials = {cell_a.value_id: key_a, cell_b.value_id: key_b}
    publication = table_fixture.sidecar.publication_id

    joined = resolve_conflicts(
        [cell_a, cell_b],
        publication_id=publication,
        profile=PROFILE,
        table_materials=materials,
    )
    assert [item.disposition for item in joined.items] == ["asserted", "asserted"]
    assert joined.review_rows == ()

    collided = resolve_conflicts([cell_a, cell_b], publication_id=publication, profile=PROFILE)
    assert [item.disposition for item in collided.items] == ["disputed", "disputed"]
    assert len(collided.review_rows) == 1


def test_a_header_that_does_not_declare_still_drops(
    non_declaring_table_fixture: Any,
) -> None:
    geometry = derive_table_geometry(
        non_declaring_table_fixture.sentences, non_declaring_table_fixture.sidecar
    )
    cell = _value(non_declaring_table_fixture.by_role["cell_a"])
    verdict = _check(cell, list(non_declaring_table_fixture.sentences), geometry)
    assert (verdict.ok, verdict.reason_code) == (False, "surface_form_unmatched")


def test_the_conflict_material_reads_the_row_label_without_a_declaring_header(
    non_declaring_table_fixture: Any,
) -> None:
    """The conflict reader keys on the resolved row label alone (the V14r union), not the header."""
    cell_a = _value(
        non_declaring_table_fixture.by_role["cell_a"],
        value_id="val_" + "a" * 32,
        value=42.0,
    )
    cell_b = _value(
        non_declaring_table_fixture.by_role["cell_b"],
        value_id="val_" + "b" * 32,
        value=57.0,
    )
    geometry = derive_table_geometry(
        non_declaring_table_fixture.sentences, non_declaring_table_fixture.sidecar
    )
    materials = _table_materials([cell_a, cell_b], geometry, PROFILE)
    key_a = material_key(non_declaring_table_fixture.by_role["row_a"].text)
    key_b = material_key(non_declaring_table_fixture.by_role["row_b"].text)
    assert materials == {cell_a.value_id: key_a, cell_b.value_id: key_b}
    assert key_a is not None and key_b is not None and key_a != key_b


def test_the_leaf_parses_then_falls_back_then_returns_none() -> None:
    """The shared leaf: composition key when it parses, else normalised text, else ``None``."""
    assert label_material_identity("Fe2O3") == material_key("Fe2O3")
    assert label_material_identity(" Sample  Alpha ") == "sample alpha"
    assert label_material_identity("   ") is None


def test_distinct_non_parsing_labels_get_distinct_identities() -> None:
    """Two row labels that do not parse no longer collide in the empty bucket."""
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    labels = ["sample alpha", "sample beta"]
    assert material_key(labels[0]) is None and material_key(labels[1]) is None
    items = [
        _value(cell_a, value_id="val_" + "a" * 32, value=42.0),
        _value(cell_b, value_id="val_" + "b" * 32, value=57.0),
    ]

    materials = _table_materials(items, _labelled_geometry([cell_a, cell_b], labels), PROFILE)
    assert materials == {
        items[0].value_id: normalise(labels[0]),
        items[1].value_id: normalise(labels[1]),
    }
    assert materials[items[0].value_id] != materials[items[1].value_id]
    assert all(identity != "" for identity in materials.values())

    joined = resolve_conflicts(
        items, publication_id=PUBLICATION, profile=PROFILE, table_materials=materials
    )
    assert [item.disposition for item in joined.items] == ["asserted", "asserted"]
    assert joined.review_rows == ()

    # Red-before / red-on-remove: without the label identity both components are "" and collide.
    collided = resolve_conflicts(items, publication_id=PUBLICATION, profile=PROFILE)
    assert [item.disposition for item in collided.items] == ["disputed", "disputed"]
    assert len(collided.review_rows) == 1
    assert collided.review_rows[0].member_count == 2


def test_one_non_empty_identity_keeps_a_real_dispute() -> None:
    """An identical label plus differing values is one non-empty 2-member dispute, not a clash."""
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    label = "sample alpha"
    items = [
        _value(cell_a, value_id="val_" + "a" * 32, value=42.0),
        _value(cell_b, value_id="val_" + "b" * 32, value=57.0),
    ]

    materials = _table_materials(
        items, _labelled_geometry([cell_a, cell_b], [label, label]), PROFILE
    )
    identity = normalise(label)
    assert identity != ""
    assert materials == {items[0].value_id: identity, items[1].value_id: identity}

    joined = resolve_conflicts(
        items, publication_id=PUBLICATION, profile=PROFILE, table_materials=materials
    )
    assert [item.disposition for item in joined.items] == ["disputed", "disputed"]
    assert len(joined.review_rows) == 1
    assert joined.review_rows[0].member_count == 2


def test_case_and_whitespace_only_differences_collapse_to_one_identity() -> None:
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    labels = ["Sample Alpha", "sample   alpha"]
    assert material_key(labels[0]) is None and material_key(labels[1]) is None
    assert (
        label_material_identity(labels[0]) == label_material_identity(labels[1]) == "sample alpha"
    )
    items = [
        _value(cell_a, value_id="val_" + "a" * 32, value=42.0),
        _value(cell_b, value_id="val_" + "b" * 32, value=57.0),
    ]

    materials = _table_materials(items, _labelled_geometry([cell_a, cell_b], labels), PROFILE)
    assert materials[items[0].value_id] == materials[items[1].value_id]


def test_an_empty_normalisation_stays_in_the_empty_bucket() -> None:
    """Residual case 1: an empty normalisation contributes ``""`` and never crashes."""
    assert label_material_identity("") is None
    assert label_material_identity("   ") is None
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    items = [
        _value(cell_a, value_id="val_" + "a" * 32, value=42.0),
        _value(cell_b, value_id="val_" + "b" * 32, value=57.0),
    ]

    materials = _table_materials(
        items, _labelled_geometry([cell_a, cell_b], ["   ", "\t "]), PROFILE
    )
    assert materials == {}

    collided = resolve_conflicts(
        items, publication_id=PUBLICATION, profile=PROFILE, table_materials=materials
    )
    assert [item.disposition for item in collided.items] == ["disputed", "disputed"]
    assert len(collided.review_rows) == 1


def test_an_items_own_identity_wins_over_the_row_label() -> None:
    """Residual case 3: an item carrying its own key/mention skips the label entirely."""
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    items = [
        _value(
            cell_a,
            value_id="val_" + "a" * 32,
            value=42.0,
            material_key="Fe2|O3",
            material_mention="Fe2O3",
            material_entity_id=material_entity_id("Fe2|O3"),
        ),
        _value(cell_b, value_id="val_" + "b" * 32, value=57.0, material_mention="rutile"),
    ]

    geometry = _labelled_geometry([cell_a, cell_b], ["sample alpha", "sample alpha"])
    assert _table_materials(items, geometry, PROFILE) == {}

    joined = resolve_conflicts(items, publication_id=PUBLICATION, profile=PROFILE)
    assert [item.disposition for item in joined.items] == ["asserted", "asserted"]
    assert joined.review_rows == ()


def test_the_label_fallback_fails_closed_without_a_row_side() -> None:
    """Residual case 2: no geometry or an unresolved row side leaves the component ``""``."""
    cell = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    item = _value(cell, value_id="val_" + "a" * 32, value=42.0)

    assert _table_materials([item], {}, PROFILE) == {}

    header = _sentence("Specific capacity (column header)")
    no_label = {cell.span_id: TableGeometry(((header,),), None, NO_ROW_LABEL)}
    assert _table_materials([item], no_label, PROFILE) == {}


def test_distinct_labels_that_normalise_apart_stay_distinct() -> None:
    """Must-stay-distinct: a normalise-preserved difference never over-merges two identities."""
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    labels = ["sample-a", "sample_a"]
    assert material_key(labels[0]) is None and material_key(labels[1]) is None
    items = [
        _value(cell_a, value_id="val_" + "a" * 32, value=42.0),
        _value(cell_b, value_id="val_" + "b" * 32, value=57.0),
    ]

    materials = _table_materials(items, _labelled_geometry([cell_a, cell_b], labels), PROFILE)
    assert materials == {items[0].value_id: "sample-a", items[1].value_id: "sample_a"}

    joined = resolve_conflicts(
        items, publication_id=PUBLICATION, profile=PROFILE, table_materials=materials
    )
    assert [item.disposition for item in joined.items] == ["asserted", "asserted"]
    assert joined.review_rows == ()


def test_limb_5c_reads_the_cells_own_row_label_and_drops_the_adjacent_rows() -> None:
    """F-6 (V14t): own-row material admits; a mention from the adjacent row stays dropped."""
    cell_a = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    cell_b = _sentence("57 mAh/g", bbox=[60.0, 160.0, 90.0, 170.0])
    geometry = _labelled_geometry([cell_a, cell_b], ["sample alpha", "sample beta"])

    own = _check(_value(cell_a, material_mention="sample alpha"), [cell_a, cell_b], geometry)
    assert (own.ok, own.reason_code) == (True, None)

    adjacent = _check(_value(cell_a, material_mention="sample beta"), [cell_a, cell_b], geometry)
    assert (adjacent.ok, adjacent.reason_code) == (False, "material_not_in_sentence")


def test_the_material_union_never_gates_on_the_header() -> None:
    """F-1 (V14t): no declaring header above, yet the cell's own row label still supplies it."""
    cell = _sentence("specific capacity 42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    row = _sentence("sample alpha")
    geometry = {cell.span_id: TableGeometry((), row, None)}

    verdict = _check(_value(cell, material_mention="sample alpha"), [cell], geometry)
    assert (verdict.ok, verdict.reason_code) == (True, None)


def test_the_material_union_keeps_the_contiguous_token_match() -> None:
    """F-2 (V14t): the row label widens the operand, never the contiguous-token rule."""
    cell = _sentence("42 mAh/g", bbox=[60.0, 130.0, 90.0, 140.0])
    geometry = _labelled_geometry([cell], ["sample alpha beta"])

    contiguous = _check(_value(cell, material_mention="alpha beta"), [cell], geometry)
    assert (contiguous.ok, contiguous.reason_code) == (True, None)

    scattered = _check(_value(cell, material_mention="sample beta"), [cell], geometry)
    assert (scattered.ok, scattered.reason_code) == (False, "material_not_in_sentence")


def test_row_scope_text_admits_only_the_own_label_route() -> None:
    """F-1 (V14t): the 3b sentence route and an unresolved row side supply no second text."""
    header = _sentence("Specific capacity (column header)")
    label = _sentence("sample alpha")
    assert row_scope_text(None) is None
    assert row_scope_text(TableScope(header, label, None, None)) == "sample alpha"
    assert row_scope_text(TableScope(header, None, None, None)) is None
    assert row_scope_text(TableScope(header, None, "no_header_above", NO_ROW_LABEL)) is None


def test_a_table_free_page_yields_no_geometry_and_does_not_admit(prose_fixture: Any) -> None:
    """A prose-only page yields no scope, so the consumer keeps today's cited-sentence path."""
    geometry = derive_table_geometry(prose_fixture.sentences, prose_fixture.sidecar)
    assert dict(geometry) == {}
    sentence = prose_fixture.by_role["prose"]
    verdict = _check(
        _value(sentence, property_id="density", value=None, unit="g/cm^3"), [sentence], geometry
    )
    assert (verdict.ok, verdict.reason_code) == (False, "surface_form_unmatched")


def test_the_row_side_is_item_aware_and_fails_closed(table_fixture: Any) -> None:
    header = table_fixture.by_role["header"]
    geometry = TableGeometry(header_rows=((header,),), row_label=None, row_code=NO_ROW_LABEL)
    no_mention = resolve_table_scope(geometry, declares=_declares, material_check=None)
    assert no_mention.row_code == NO_ROW_LABEL
    not_stated = resolve_table_scope(geometry, declares=_declares, material_check=lambda: False)
    assert not_stated.row_code == NO_ROW_LABEL
    stated = resolve_table_scope(geometry, declares=_declares, material_check=lambda: True)
    assert (stated.row_label, stated.row_code) == (None, None)


def test_an_empty_or_blank_mention_supplies_no_sentence_route() -> None:
    """The vacuity pin: no non-empty mention means no material check; the row side fails closed."""
    assert _material_check(None, "42 mAh/g") is None
    assert _material_check("", "42 mAh/g") is None
    assert _material_check("   ", "42 mAh/g") is None


def test_the_sentence_side_admits_without_a_left_label(table_fixture: Any) -> None:
    row_a = table_fixture.by_role["row_a"].text
    row_b = table_fixture.by_role["row_b"].text
    cell = _sentence(
        table_fixture.by_role["cell_a"].text + " " + row_a,
        bbox=[60.0, 130.0, 90.0, 140.0],
    )
    header = table_fixture.by_role["header"]
    geometry = {cell.span_id: TableGeometry(((header,),), None, NO_ROW_LABEL)}
    stated = _check(_value(cell, value=42.0, material_mention=row_a), [cell], geometry)
    assert stated.ok is True

    # The sentence does not state the item's material, so limb 5c refuses it first (fail-closed).
    missing = _check(_value(cell, value=42.0, material_mention=row_b), [cell], geometry)
    assert (missing.ok, missing.reason_code) == (False, "material_not_in_sentence")


def test_ambiguous_header_and_row_label_fail_closed(table_fixture: Any) -> None:
    header = table_fixture.by_role["header"]
    second_header = _sentence("Specific capacity (second column)")
    ambiguous_header = resolve_table_scope(
        TableGeometry(((header, second_header),), None, NO_ROW_LABEL),
        declares=_declares,
        material_check=None,
    )
    assert ambiguous_header.header_code == AMBIGUOUS_HEADER

    ambiguous_row = resolve_table_scope(
        TableGeometry(((header,),), None, AMBIGUOUS_ROW_LABEL),
        declares=_declares,
        material_check=None,
    )
    assert ambiguous_row.row_code == AMBIGUOUS_ROW_LABEL


def test_a_non_participating_span_is_absent_from_the_geometry(
    table_fixture: Any,
) -> None:
    geometry = derive_table_geometry(table_fixture.sentences, table_fixture.sidecar)
    assert set(geometry) == {
        by_role.span_id
        for role, by_role in table_fixture.by_role.items()
        if role != "header_sibling"
    }
    # The header's baseline sibling does not participate (no column sibling in another row).
    assert table_fixture.by_role["header_sibling"].span_id not in geometry


def test_the_geometry_is_json_serialisable_without_text(table_fixture: Any) -> None:
    """Sanity: the derivation itself is pure geometry; only Sentence objects carry text."""
    geometry = derive_table_geometry(table_fixture.sentences, table_fixture.sidecar)
    codes = {
        cell_span: (
            row.row_code,
            tuple(tuple(sentence.span_id for sentence in band) for band in row.header_rows),
        )
        for cell_span, row in geometry.items()
    }
    assert json.dumps(codes)  # ids and closed codes only

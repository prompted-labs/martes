"""Source records to evidence rows (plan S-43): normalised fields, no raw body, run-scoped ids."""

from __future__ import annotations

import json
from typing import Any

import pytest

from martes.evidence import (
    SKIP_REASONS,
    body_sha256,
    canonical_formula,
    content_hash_of,
    evidence_id_for,
    materials_project_rows,
    optimade_rows,
    space_groups_of,
)

NOW = "2026-11-29T10:00:00Z"
VERSION = "2026.09.28"


def mp_doc(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "material_id": "mp-2998",
        "formula_pretty": "BaTiO3",
        "band_gap": 1.78,
        "e_total": 61.5,
        "energy_above_hull": 0.0,
        "bulk_modulus": {"voigt": 160.0, "reuss": 150.0, "vrh": 155.0},
    }
    return {**doc, **over}


def mp_rows(
    docs: list[dict[str, Any]], run_id: str = "run1", props: tuple[str, ...] = ("band_gap",)
) -> Any:
    return materials_project_rows(
        docs, run_id=run_id, properties=props, database_version=VERSION, retrieved_at=NOW
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("BaTiO3", "BaO3Ti"),
        ("LiFePO4", "FeLiO4P"),
        ("Li0.50CoO2", "CoLi0.5O2"),
        ("SiSi", "Si2"),
        ("H2O", "H2O"),
        ("O1", "O"),
        ("Ba(TiO3)2", None),
        ("Xx2", "Xx2"),  # symbols are checked by the contract, not here
        ("ba2", None),
        ("", None),
        ("Li0", None),
        (None, None),
        (3, None),
        ("Ba Ti O3", None),
    ],
)
def test_formulas_are_normalised_to_one_closed_form(raw: object, expected: str | None) -> None:
    assert canonical_formula(raw) == expected


def test_a_materials_project_document_becomes_a_composition_and_property_rows() -> None:
    rows, skipped = mp_rows([mp_doc()], props=("band_gap", "bulk_modulus", "dielectric_constant"))
    assert skipped == {}
    by_slot = {(r.record.kind, r.record.property): r for r in rows}
    assert set(by_slot) == {
        ("composition", None),
        ("property", "band_gap"),
        ("property", "bulk_modulus"),
        ("property", "dielectric_constant"),
    }
    gap = by_slot[("property", "band_gap")]
    assert (gap.record.value, gap.record.unit, gap.record.formula) == (1.78, "eV", "BaO3Ti")
    assert gap.record.provider == "materials_project"
    assert gap.record.source_record_id == "mp-2998"
    assert gap.record.database_version == VERSION
    assert gap.record.retrieved_at == NOW
    assert gap.record.source_url == "https://next-gen.materialsproject.org/materials/mp-2998"
    assert gap.fetch_run_id == "run1"
    assert gap.anchor == "band_gap"
    assert by_slot[("property", "bulk_modulus")].anchor == "bulk_modulus.vrh"
    assert by_slot[("property", "bulk_modulus")].record.value == 155.0
    assert by_slot[("property", "dielectric_constant")].record.unit == "1"
    assert by_slot[("composition", None)].anchor == "formula_pretty"


def test_every_row_carries_the_run_it_was_fetched_by() -> None:
    rows, _ = mp_rows([mp_doc(), mp_doc(material_id="mp-1")], run_id="runa")
    assert {r.fetch_run_id for r in rows} == {"runa"}
    assert all(r.record.evidence_id.startswith("db:materials_project:") for r in rows)
    other, _ = mp_rows([mp_doc(), mp_doc(material_id="mp-1")], run_id="runb")
    # ids are run-scoped; the observation itself (its content hash) is not
    assert {r.record.evidence_id for r in rows}.isdisjoint({r.record.evidence_id for r in other})
    assert sorted(r.record.content_hash for r in rows) == sorted(
        r.record.content_hash for r in other
    )
    assert len({r.record.evidence_id for r in rows}) == len(rows)


def test_the_body_hash_is_the_canonical_json_of_the_record_and_no_body_is_kept() -> None:
    doc = mp_doc()
    rows, _ = mp_rows([doc])
    reordered = dict(reversed(list(doc.items())))
    assert body_sha256(doc) == body_sha256(reordered)
    assert {r.body_sha256 for r in rows} == {body_sha256(doc)}
    assert body_sha256({"a": float("nan")}) is not None
    assert body_sha256({"a": object()}) is None
    dumped = [json.dumps(r.model_dump(mode="json")) for r in rows]
    assert all("voigt" not in text and "reuss" not in text for text in dumped)


def test_the_content_hash_covers_the_normalised_fields_only() -> None:
    base: dict[str, Any] = {
        "provider": "materials_project",
        "source_record_id": "mp-1",
        "kind": "property",
        "formula": "Si",
        "prop": "band_gap",
        "value": 1.1,
        "unit": "eV",
        "database_version": VERSION,
    }
    one = content_hash_of(**base)
    assert one == content_hash_of(**base)
    for field, value in (
        ("value", 1.2),
        ("formula", "Ge"),
        ("unit", "V"),
        ("database_version", "2026.10.19"),
        ("source_record_id", "mp-2"),
        ("space_group", 221),
    ):
        assert content_hash_of(**{**base, field: value}) != one
    assert evidence_id_for(
        provider="materials_project", run_id="r1", source_record_id="mp-1", slot="band_gap"
    ) != evidence_id_for(
        provider="materials_project", run_id="r2", source_record_id="mp-1", slot="band_gap"
    )


def test_unusable_values_and_records_are_skipped_and_counted_never_kept() -> None:
    docs = [
        mp_doc(material_id="mp-ok"),
        mp_doc(material_id="mp-nan", band_gap=float("nan")),
        mp_doc(material_id="mp-bool", band_gap=True),
        mp_doc(material_id="mp-text", band_gap="3.1 eV"),
        mp_doc(material_id="mp-null", band_gap=None),
        mp_doc(material_id="mp-formula", formula_pretty="Ba(TiO3)2"),
        mp_doc(material_id=None),
        mp_doc(material_id="mp bad id"),
        {"formula_pretty": "Si"},
    ]
    rows, skipped = mp_rows(docs)
    assert set(skipped) <= set(SKIP_REASONS)
    assert skipped["value_invalid"] == 3  # nan, bool, text; a null is simply absent
    assert skipped["formula_invalid"] == 1
    assert skipped["record_invalid"] >= 2
    gaps = {r.record.source_record_id for r in rows if r.record.property == "band_gap"}
    assert gaps == {"mp-ok"}
    # the three records with an unusable band gap still give a composition row
    comps = {r.record.source_record_id for r in rows if r.record.kind == "composition"}
    assert {"mp-ok", "mp-nan", "mp-bool", "mp-text", "mp-null"} <= comps
    assert "mp-formula" not in comps


def test_a_property_the_spec_did_not_ask_for_is_not_stored() -> None:
    rows, _ = mp_rows([mp_doc()], props=())
    assert [r.record.kind for r in rows] == ["composition"]
    rows, _ = mp_rows([mp_doc()], props=("specific_capacity",))  # no Materials Project source
    assert [r.record.kind for r in rows] == ["composition"]


def test_optimade_structures_become_rows_with_no_database_version() -> None:
    doc = {
        "id": "1234",
        "type": "structures",
        "attributes": {"chemical_formula_reduced": "BaO3Ti", "nelements": 3, "nsites": 5},
    }
    rows, skipped = optimade_rows(
        [doc, {"id": "9", "attributes": {"chemical_formula_reduced": "Ba(O)2"}}, {"id": 7}],
        provider="cod",
        base_url="https://www.crystallography.net/cod/optimade/",
        run_id="run1",
        properties=("number_of_elements", "number_of_sites", "band_gap"),
        retrieved_at=NOW,
    )
    assert skipped == {"formula_invalid": 1, "record_invalid": 1}
    by_slot = {r.record.property: r for r in rows}
    assert set(by_slot) == {None, "number_of_elements", "number_of_sites"}
    nel = by_slot["number_of_elements"]
    assert (nel.record.value, nel.record.unit, nel.record.formula) == (3.0, "1", "BaO3Ti")
    assert nel.record.provider == "cod"
    assert nel.record.database_version is None
    assert (
        nel.record.source_url == "https://www.crystallography.net/cod/optimade/v1/structures/1234"
    )
    assert nel.anchor == "attributes.nelements"
    assert by_slot[None].anchor == "attributes.chemical_formula_reduced"
    assert {r.fetch_run_id for r in rows} == {"run1"}
    assert {r.body_sha256 for r in rows} == {body_sha256(doc)}


def test_the_space_group_is_read_from_symmetry_number_and_set_on_every_row_of_the_record() -> None:
    rows, skipped = mp_rows(
        [
            mp_doc(symmetry={"number": 221, "symbol": "Pm-3m"}),
            mp_doc(material_id="mp-5777", symmetry={"number": 99}, band_gap=2.0),
        ],
        props=("band_gap", "dielectric_constant"),
    )
    assert skipped == {}
    by_record: dict[str, set[int | None]] = {}
    for row in rows:
        by_record.setdefault(row.record.source_record_id, set()).add(row.record.space_group)
    assert by_record == {"mp-2998": {221}, "mp-5777": {99}}
    assert sum(r.record.source_record_id == "mp-2998" for r in rows) >= 2  # composition + property
    assert space_groups_of(rows) == {
        ("materials_project", "mp-2998"): 221,
        ("materials_project", "mp-5777"): 99,
    }
    # the same observation with a different space group is a different content hash
    other, _ = mp_rows([mp_doc(symmetry={"number": 222})])
    assert {r.record.content_hash for r in rows}.isdisjoint({r.record.content_hash for r in other})


@pytest.mark.parametrize(
    "symmetry",
    [
        None,
        {},
        {"number": None},
        {"number": 0},
        {"number": 231},
        {"number": True},
        {"number": "221"},
        {"number": 221.0},
        "221",
        [221],
    ],
)
def test_an_unusable_space_group_is_none_and_never_skips_the_record(symmetry: object) -> None:
    rows, skipped = mp_rows([mp_doc(symmetry=symmetry)])
    assert skipped == {}
    assert rows and all(r.record.space_group is None for r in rows)
    assert space_groups_of(rows) == {}


def test_optimade_rows_carry_no_space_group() -> None:
    rows, _ = optimade_rows(
        [
            {
                "id": "c1",
                "attributes": {
                    "chemical_formula_reduced": "O2Ti",
                    "nelements": 2,
                    "space_group": 12,
                },
            }
        ],
        provider="cod",
        base_url="https://www.crystallography.net/cod/optimade",
        run_id="run1",
        properties=("number_of_elements",),
        retrieved_at=NOW,
    )
    assert rows and all(r.record.space_group is None for r in rows)

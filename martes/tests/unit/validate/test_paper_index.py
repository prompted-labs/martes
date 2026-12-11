"""The run's evidence-set index (``des`` §4.10 bullet 1; proposal §3.9). Offline.

The index is the one membership and value lookup both C-17 validators read: database rows and
paper items land in the same shape, so a citation is judged the same way whichever store the
evidence came from. Nothing here fetches, builds or writes.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.validate import ValidationContext, WriteUpInvalid, match_number, numbers_in
from martes.validate.paper_index import (
    PaperIndex,
    identity_for_formula,
    reduced_formula,
    reduced_key,
    symbols_of_key,
)

PROVIDER = "materials_project"


def database_row(
    formula: str,
    prop: str | None,
    value: float | None,
    unit: str | None,
    space_group: int | None = 62,
) -> EvidenceRecord:
    digest = hashlib.sha256(f"{formula}|{prop}|{value}".encode()).hexdigest()
    return EvidenceRecord(
        evidence_id=f"db:{PROVIDER}:{digest[:16]}",
        kind="property" if prop else "composition",
        provider=PROVIDER,
        source_record_id=f"mp-{digest[:8]}",
        formula=formula,
        space_group=space_group,
        property=prop,
        value=value,
        unit=unit,
        database_version="2026.09.28",
        source_url=f"https://example.org/{digest[:8]}",
        retrieved_at="2026-12-06T10:00:00Z",
        content_hash=digest,
    )


def paper_item(
    evidence_id: str,
    reduced: str,
    prop: str,
    *,
    value: float | None = None,
    unit: str | None = None,
) -> PaperEvidence:
    hex_tail = evidence_id.split("_", 1)[1]
    return PaperEvidence(
        evidence_id=evidence_id,
        kind="claim" if evidence_id.startswith("clm_") else "value",
        publication_id="pub_" + hex_tail,
        doi="10.1000/example",
        page=1,
        span_id="spn_" + hex_tail,
        sentence_hash="d" * 64,
        material_entity_id="mat_" + hex_tail,
        reduced_key=reduced,
        match_class="exact_unique",
        property_id=prop,
        value=value,
        unit=unit,
        retrieved_via="graph",
        ingested_this_run=False,
        content_hash="f" * 64,
    )


BA_GAP = database_row("BaTiO3", "band_gap", 3.2, "eV")
SR_GAP = database_row("SrTiO3", "band_gap", 3.2, "eV")
BA_DIEL = database_row("BaTiO3", "dielectric_constant", 120.0, "1", space_group=None)
BA_COMP = database_row("Ba2Ti2O6", None, None, None)
SR_CLAIM = paper_item("clm_" + "1" * 32, "O3|Sr1|Ti1", "dielectric_constant")
BA_CLAIM_VALUED = paper_item("clm_" + "4" * 32, "Ba1|O3|Ti1", "band_gap", value=3.2, unit="eV")
BA_CLAIM_KJMOL = paper_item("clm_" + "5" * 32, "Ba1|O3|Ti1", "band_gap", value=310.0, unit="kJ/mol")
BA_VALUE = paper_item("val_" + "2" * 32, "Ba1|O3|Ti1", "band_gap", value=3.2, unit="eV")
BA_VALUE_KJMOL = paper_item("val_" + "3" * 32, "Ba1|O3|Ti1", "band_gap", value=310.0, unit="kJ/mol")


def entries(*records: Any) -> dict[str, Any]:
    return {record.evidence_id: record for record in records}


def test_the_material_identity_is_the_reduced_composition_key() -> None:
    assert reduced_key("Ba2|O6|Ti2") == "Ba1|O3|Ti1"
    assert reduced_key("Co1|Li0.5|O2") == "Co2|Li1|O4"
    assert identity_for_formula("Ba2Ti2O6")[0] == identity_for_formula("BaTiO3")[0]


def test_the_reduced_formula_keeps_the_written_element_order() -> None:
    # A composition key sorts by symbol; the reduced *formula* must not, or Ti2O4 would read O2Ti.
    assert reduced_formula("Ti2O4") == "TiO2"
    assert reduced_formula("BaTiO3") == "BaTiO3"
    assert reduced_formula("Ba(TiO3)2") == "BaTi2O6"
    assert reduced_formula("not a formula") == "not a formula"


def test_the_surface_forms_a_sentence_may_name_a_material_by() -> None:
    identity, surfaces = identity_for_formula("Ti2O4")
    assert identity == "O2|Ti1"
    assert {"Ti2O4", "TiO2"} <= surfaces


def test_the_key_symbols_are_extracted() -> None:
    assert symbols_of_key("Fe1|Li1|O4|P1") == frozenset({"Fe", "Li", "O", "P"})
    # A fallback identity is a formula-shaped string; its symbols are read off directly.
    assert symbols_of_key("BaTiO3") == frozenset({"Ba", "Ti", "O"})


def test_a_citation_is_brief_foreign_or_citable() -> None:
    index = PaperIndex.build(entries(BA_GAP, BA_COMP, BA_DIEL))
    assert index.citation_code(BA_GAP.evidence_id) is None
    assert index.citation_code("brief:0123") == "evidence_id_brief"
    assert index.citation_code("db:materials_project:ffffffffffffffff") == "evidence_id_foreign"
    assert len(index) == 3 and BA_GAP.evidence_id in index


def test_a_brief_id_is_refused_even_when_it_is_in_the_set() -> None:
    planted = BA_GAP.model_copy(update={"evidence_id": "brief:0123"})
    index = PaperIndex.build(entries(planted, BA_GAP))
    assert index.citation_code("brief:0123") == "evidence_id_brief"


def test_a_database_row_carries_its_value_and_space_group() -> None:
    index = PaperIndex.build(entries(BA_GAP, BA_COMP))
    gap = index.get(BA_GAP.evidence_id)
    assert gap is not None
    assert gap.values == (3.2,) and gap.space_groups == frozenset({62})
    assert gap.property_id == "band_gap"
    comp = index.get(BA_COMP.evidence_id)
    assert comp is not None and comp.values == () and comp.property_id is None


def test_a_paper_value_is_canonicalised_through_its_registry_unit() -> None:
    index = PaperIndex.build(entries(BA_VALUE, BA_VALUE_KJMOL))
    canonical = index.get(BA_VALUE.evidence_id)
    unconvertible = index.get(BA_VALUE_KJMOL.evidence_id)
    assert canonical is not None and canonical.values == (3.2,)
    # No conversion table exists: a value in another unit is not number-matchable (fail closed).
    assert unconvertible is not None and unconvertible.values == ()
    assert unconvertible.property_id == "band_gap"


def _every_number_matches(sentence: str, entry: Any) -> bool:
    """The number rule the validators apply to a sentence: each stated number matches a value."""
    return all(
        any(match_number(stated, value) for value in entry.values)
        for stated in numbers_in(sentence)
    )


def test_a_claim_with_a_value_supports_a_number_it_matches() -> None:
    index = PaperIndex.build(entries(BA_CLAIM_VALUED, BA_CLAIM_KJMOL, SR_CLAIM))
    valued = index.get(BA_CLAIM_VALUED.evidence_id)
    assert valued is not None
    assert valued.kind == "claim" and valued.values == (3.2,)
    assert valued.property_id == "band_gap"
    # A sentence citing only this claim passes when its number matches the claim's value ...
    assert _every_number_matches("The band gap is 3.2 eV.", valued)
    assert _every_number_matches("The band gap is 3.20 eV.", valued)
    # ... and fails when it does not, at the matcher's own precision.
    assert not _every_number_matches("The band gap is 3.3 eV.", valued)
    assert not _every_number_matches("The band gap is 3.25 eV.", valued)


def test_a_claim_in_another_unit_or_without_a_value_supports_no_number() -> None:
    index = PaperIndex.build(entries(BA_CLAIM_KJMOL, SR_CLAIM))
    unconvertible = index.get(BA_CLAIM_KJMOL.evidence_id)
    valueless = index.get(SR_CLAIM.evidence_id)
    assert unconvertible is not None and unconvertible.values == ()
    assert valueless is not None and valueless.values == ()
    assert not _every_number_matches("The band gap is 310 kJ/mol.", unconvertible)
    assert not _every_number_matches("The dielectric constant is 3.2.", valueless)


def test_a_paper_item_binds_its_reduced_key_and_entity_id() -> None:
    index = PaperIndex.build(entries(SR_CLAIM))
    entry = index.get(SR_CLAIM.evidence_id)
    assert entry is not None
    assert entry.material_keys == frozenset({SR_CLAIM.reduced_key, SR_CLAIM.material_entity_id})
    assert entry.space_groups == frozenset()


def test_the_two_stores_share_one_material_identity() -> None:
    index = PaperIndex.build(entries(BA_COMP, BA_VALUE))
    materials = index.materials()
    identity = identity_for_formula("BaTiO3")[0]
    assert identity in materials
    assert "BaTiO3" in materials[identity]  # the database row's own formula
    assert "Ba2Ti2O6" in materials[identity]  # and its reduced form names the same material


def test_the_index_accepts_a_context_evidence_mapping() -> None:
    rows = entries(BA_GAP)
    context = ValidationContext(evidence=rows, slots={})
    assert PaperIndex.from_context(context).entries.keys() == rows.keys()


@pytest.mark.parametrize("bad", [{"db:x:1": BA_GAP}, [object()]])
def test_a_set_of_the_wrong_shape_is_the_callers_bug(bad: Any) -> None:
    with pytest.raises(WriteUpInvalid) as caught:
        PaperIndex.build(bad)
    assert caught.value.reason_code == "context_evidence_invalid"

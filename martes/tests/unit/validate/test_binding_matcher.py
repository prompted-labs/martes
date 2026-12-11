"""The C-17 binding matcher (``des`` §4.11; ``amd`` §4; F-D3b). Offline.

Every material and property a sentence names must be bound by at least one of its citations.
The plants below are the two directions of the predicate: a name with no binding citation is
refused, and the same name with a binding citation passes. The qualitative residual is not
tested as a failure -- it is a pass, disclosed (``amd:95``), not a check.
"""

from __future__ import annotations

import hashlib
from typing import Any

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.query_spec import AskTarget, ElementSetSelector, FormulaSelector
from martes.validate.binding_matcher import BINDING_MATCHER_VERSION, BindingMatcher
from martes.validate.paper_index import PaperIndex, identity_for_formula

PROVIDER = "materials_project"


def database_row(
    formula: str, prop: str | None, value: float | None, unit: str | None
) -> EvidenceRecord:
    digest = hashlib.sha256(f"{formula}|{prop}|{value}".encode()).hexdigest()
    return EvidenceRecord(
        evidence_id=f"db:{PROVIDER}:{digest[:16]}",
        kind="property" if prop else "composition",
        provider=PROVIDER,
        source_record_id=f"mp-{digest[:8]}",
        formula=formula,
        space_group=None if prop is None else 62,
        property=prop,
        value=value,
        unit=unit,
        database_version="2026.09.28",
        source_url=f"https://example.org/{digest[:8]}",
        retrieved_at="2026-12-06T10:00:00Z",
        content_hash=digest,
    )


def paper_claim(evidence_id: str, reduced: str, prop: str) -> PaperEvidence:
    tail = evidence_id.split("_", 1)[1]
    return PaperEvidence(
        evidence_id=evidence_id,
        kind="claim",
        publication_id="pub_" + tail,
        doi="10.1000/example",
        page=1,
        span_id="spn_" + tail,
        sentence_hash="d" * 64,
        material_entity_id="mat_" + tail,
        reduced_key=reduced,
        match_class="exact_unique",
        property_id=prop,
        retrieved_via="graph",
        ingested_this_run=False,
        content_hash="f" * 64,
    )


BA_GAP = database_row("BaTiO3", "band_gap", 3.2, "eV")
BA_DIEL = database_row("BaTiO3", "dielectric_constant", 120.0, "1")
BA_COMP = database_row("Ba2Ti2O6", None, None, None)
SR_GAP = database_row("SrTiO3", "band_gap", 3.2, "eV")
SR_CLAIM = paper_claim("clm_" + "1" * 32, "O3|Sr1|Ti1", "dielectric_constant")


def entries(*records: Any) -> dict[str, Any]:
    return {record.evidence_id: record for record in records}


def matcher(*records: Any, targets: tuple[AskTarget, ...] = ()) -> BindingMatcher:
    return BindingMatcher.from_index(PaperIndex.build(entries(*records)), targets=targets)


def test_the_matcher_returns_its_version() -> None:
    assert BINDING_MATCHER_VERSION == "martes.binding_matcher/1"
    assert matcher(BA_GAP).version == BINDING_MATCHER_VERSION


def test_a_sentence_names_a_material_by_formula_and_a_property_by_surface_form() -> None:
    bound = matcher(BA_GAP)
    assert bound.named_materials("BaTiO3 has a band gap of 3.2 eV.") == frozenset(
        {identity_for_formula("BaTiO3")[0]}
    )
    assert bound.named_properties("BaTiO3 has a band gap of 3.2 eV.") == frozenset({"band_gap"})
    assert bound.named_properties("The bandgap is 3.2 eV.") == frozenset({"band_gap"})


def test_a_material_name_is_case_sensitive_and_a_property_name_is_not() -> None:
    bound = matcher(BA_GAP)
    assert bound.named_materials("batio3 has a gap.") == frozenset()
    assert bound.named_properties("The BAND GAP is wide.") == frozenset({"band_gap"})


def test_a_shorter_synonym_inside_a_longer_match_names_only_the_longer_property() -> None:
    # ``conductivity`` is a synonym of electrical_conductivity but sits inside ionic conductivity.
    bound = matcher(BA_GAP)
    assert bound.named_properties("The ionic conductivity is high.") == frozenset(
        {"ionic_conductivity"}
    )
    assert bound.named_properties("The conductivity is high.") == frozenset(
        {"electrical_conductivity"}
    )


def test_f_d3b_half_one_a_named_material_no_citation_binds_is_refused() -> None:
    # "BaTiO3 ... [clm_x]" where clm_x binds SrTiO3: the material is named, nothing binds it.
    index = PaperIndex.build(entries(BA_GAP, SR_GAP, SR_CLAIM))
    bound = BindingMatcher.from_index(index)
    cited = index.get(SR_CLAIM.evidence_id)
    assert cited is not None
    assert bound.unbound("BaTiO3 has a high dielectric constant.", (cited,)) == (
        identity_for_formula("BaTiO3")[0],
    )


def test_f_d3b_half_two_the_same_sentence_passes_with_a_binding_citation() -> None:
    # The residual, shown to exist: no number, and the named material is bound, so it passes.
    index = PaperIndex.build(entries(BA_DIEL, SR_CLAIM))
    bound = BindingMatcher.from_index(index)
    cited = index.get(BA_DIEL.evidence_id)
    assert cited is not None
    assert bound.unbound("BaTiO3 has a high dielectric constant.", (cited,)) == ()
    assert bound.names_are_bound("BaTiO3 has a high dielectric constant.", (cited,))


def test_an_unbound_property_is_reported_by_id() -> None:
    index = PaperIndex.build(entries(BA_GAP))
    bound = BindingMatcher.from_index(index)
    cited = index.get(BA_GAP.evidence_id)
    assert cited is not None
    assert bound.unbound("The density of BaTiO3 is unknown.", (cited,)) == ("density",)


def test_a_material_bound_by_composition_only_needs_its_formula_or_reduced_form() -> None:
    index = PaperIndex.build(entries(BA_COMP))
    bound = BindingMatcher.from_index(index)
    cited = index.get(BA_COMP.evidence_id)
    assert cited is not None
    assert bound.names_are_bound("BaTiO3 is a perovskite.", (cited,))
    assert bound.names_are_bound("Ba2Ti2O6 is the same material.", (cited,))


def test_an_ask_target_adds_its_formula_to_the_material_universe() -> None:
    target = AskTarget(selector=FormulaSelector(formula="SrTiO3"), property_id="band_gap")
    bound = matcher(BA_GAP, targets=(target,))
    identity = identity_for_formula("SrTiO3")[0]
    assert bound.named_materials("SrTiO3 has a band gap of 3.2 eV.") == frozenset({identity})
    # Nothing in the evidence binds it, so the named target material and property are unbound.
    assert bound.unbound("SrTiO3 has a band gap of 3.2 eV.", ()) == (identity, "band_gap")


def test_an_element_set_target_adds_no_material_name() -> None:
    target = AskTarget(
        selector=ElementSetSelector(elements=["Ba", "Ti", "O"]), property_id="band_gap"
    )
    bound = matcher(BA_GAP, targets=(target,))
    assert bound.named_materials("The barium titanate family is large.") == frozenset()

"""The extraction profile and limb 5d's surface-form matcher (S10a's asset, consumed by S11).

The negative direction matters as much as the positive one: a matcher that returned "matches" for
everything would pass every positive assertion here and fail this file's exclusion and unmatched
cases, which is why both directions are asserted.
"""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

import pytest

from martes.extraction.errors import ExtractionError
from martes.extraction.profile import M3Profile, SurfaceVerdict
from martes.registry import package_registry


def _shipped_document() -> dict[str, Any]:
    raw = files("martes.prompts").joinpath("m3_extraction_profile.json").read_text("utf-8")
    document: dict[str, Any] = json.loads(raw)
    return document


def test_the_shipped_profile_loads_registry_wide() -> None:
    profile = M3Profile.from_package()
    assert profile.profile_id == "profile.m3.2"
    assert profile.profile_version == "1.3.0"
    assert profile.property_ids == (
        "band_gap",
        "specific_capacity",
        "average_voltage",
        "ionic_conductivity",
        "electrical_conductivity",
        "thermal_conductivity",
        "density",
        "formation_energy",
        "energy_above_hull",
        "bulk_modulus",
        "melting_point",
        "zt",
        "dielectric_constant",
        "dielectric_constant_ionic",
        "dielectric_constant_electronic",
        "refractive_index",
        "shear_modulus",
        "number_of_elements",
        "number_of_sites",
    )
    assert profile.material_class == "unspecified"


def test_every_profile_property_carries_the_registry_unit() -> None:
    profile = M3Profile.from_package()
    units = {prop.id: prop.unit for prop in package_registry().properties}
    assert profile.properties() == [
        {"id": property_id, "unit": units[property_id]} for property_id in profile.property_ids
    ]


@pytest.mark.parametrize(
    ("property_id", "sentence", "form"),
    [
        ("specific_capacity", "The specific capacity is 150 mAh/g.", "specific capacity"),
        (
            "specific_capacity",
            "Its gravimetric capacity reached 200 mAh/g.",
            "gravimetric capacity",
        ),
        ("average_voltage", "The operating voltage is 3.9 V.", "operating voltage"),
        ("ionic_conductivity", "The ionic conductivity is 1e-3 S/cm.", "ionic conductivity"),
        ("density", "A tap density of 1.2 g/cm3 was measured.", "tap density"),
        ("density", "A MASS DENSITY of 2.1 g/cm3 was measured.", "mass density"),
    ],
)
def test_a_declared_surface_form_matches(property_id: str, sentence: str, form: str) -> None:
    verdict = M3Profile.from_package().surface_verdict(property_id, sentence)
    assert verdict.declared is True
    assert verdict.excluded is False
    assert verdict.form == form


@pytest.mark.parametrize(
    "sentence",
    [
        "The energy density is 500 Wh/kg.",
        "The power density reached 900 W/kg.",
        "The current density was 2 mA/cm2.",
        "The density of states peaks at the Fermi level.",
    ],
)
def test_a_declared_form_in_an_excluded_context_is_withheld(sentence: str) -> None:
    verdict = M3Profile.from_package().surface_verdict("density", sentence)
    assert verdict.declared is True
    assert verdict.excluded is True
    assert verdict.form is None
    assert verdict.matches is False


def test_a_sentence_with_no_declared_form_does_not_match() -> None:
    verdict = M3Profile.from_package().surface_verdict(
        "density", "The sample was heated overnight."
    )
    assert (verdict.declared, verdict.excluded, verdict.form) == (True, False, None)


def test_a_declared_form_matches_through_a_pdf_typographic_ligature() -> None:
    """Limb 5d reads the pinned normalisation, so a ``U+FB01`` ligature cannot hide a form.

    A PDF text layer may write ``fi`` as one codepoint (LATIN SMALL LIGATURE FI). The declared
    form spells the two letters, so a raw-text match would miss it; ``normalise()`` folds the
    ligature to ``fi`` and the form matches.
    """
    sentence = "The speci\ufb01c capacity is 150 mAh/g."
    assert "\ufb01" in sentence
    assert "specific" not in sentence
    verdict = M3Profile.from_package().surface_verdict("specific_capacity", sentence)
    assert verdict.declared is True
    assert verdict.excluded is False
    assert verdict.form == "specific capacity"


def test_a_property_with_no_declared_form_is_attestation_grade() -> None:
    document = _shipped_document()
    surface_forms = dict(document["surface_forms"])
    del surface_forms["density"]
    document["surface_forms"] = surface_forms
    profile = M3Profile.from_mapping(document)
    verdict = profile.surface_verdict("density", "The energy density is 500 Wh/kg.")
    assert verdict == SurfaceVerdict(declared=False, excluded=False, form=None)
    assert verdict.matches is False


def test_the_unit_equivalents_map_a_spelling_to_its_canonical_unit() -> None:
    profile = M3Profile.from_package()
    assert profile.canonical_unit("mAh g-1") == "mah/g"
    assert profile.canonical_unit("V") == "v"
    assert profile.canonical_unit("g/cm3") == "g/cm^3"
    # An undeclared spelling is its own canonical form, under the same fold the map is keyed by.
    assert profile.canonical_unit("N/kg") == "n/kg"


def test_a_profile_naming_an_unknown_property_is_refused() -> None:
    document = _shipped_document()
    document["property_ids"] = [*document["property_ids"], "not_a_property"]
    with pytest.raises(ExtractionError) as caught:
        M3Profile.from_mapping(document)
    assert caught.value.reason_code == "profile_property_unknown"


def test_a_profile_with_an_invalid_pattern_is_refused() -> None:
    document = _shipped_document()
    surface_forms = dict(document["surface_forms"])
    surface_forms["density"] = ["("]
    document["surface_forms"] = surface_forms
    with pytest.raises(ExtractionError) as caught:
        M3Profile.from_mapping(document)
    assert caught.value.reason_code == "profile_pattern_invalid"

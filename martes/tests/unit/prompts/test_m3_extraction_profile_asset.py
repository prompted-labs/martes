"""The S9b extraction-profile asset eval: the plural surface forms and the pinned version.

The M3 extraction profile (``m3_extraction_profile.json``) is a prompt asset owned by
the prompt owner and consumed by ``martes.extraction.profile``. S9's diagnosis measured two
orthographic mechanisms behind paper 1's 13 ``surface_form_unmatched`` drops: (a) limb 5d matched
raw text while limbs 5a/5b/5c matched ``normalise()`` output (a PDF ``U+FB01`` ligature hid
"specific"), and (b) the profile declared singular forms only while the paper also writes
"capacities". The code half of (a) is the builder's change in ``profile.py``; this file pins the
asset half of (b) and the pair's joint behaviour.

What is asserted:

* the asset parses, still validates against the same schema, and ``M3Profile.from_package()``
  still loads it;
* the version is bumped on this behaviour change (``1.3.0``);
* ``specific_capacity`` carries the five singular forms unchanged **and** the five plural
  spellings added beside them, and no other property's forms, the units or the density exclusion
  rules were altered; the property ids are the registry's nineteen, in registry order, and the
  material class is the ``unspecified`` sentinel;
* a plural sentence matches, the singular still matches, the longest declared form wins, and a
  plural of an untouched property does **not** match (the change did not spill);
* a ligature **and** plural sentence matches -- the end-to-end S9b pair. If either half (the
  matcher's ``normalise()`` or the declared plural) is reverted, this reddens.

No model call, no network: files only. Sentences here are synthetic, not paper text.
"""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

from martes.extraction.profile import M3Profile

PROPERTY = "specific_capacity"

SINGULAR_FORMS: tuple[str, ...] = (
    "specific capacity",
    "gravimetric capacity",
    "charge capacity",
    "discharge capacity",
    "reversible capacity",
)

PLURAL_FORMS: tuple[str, ...] = (
    "specific capacities",
    "gravimetric capacities",
    "charge capacities",
    "discharge capacities",
    "reversible capacities",
)

UNCHANGED_FORMS: dict[str, tuple[str, ...]] = {
    "average_voltage": (
        "average voltage",
        "operating voltage",
        "mean voltage",
        "plateau voltage",
    ),
    "ionic_conductivity": ("ionic conductivity", "ion conductivity", "ionic conduction"),
    "electrical_conductivity": ("electrical conductivity", "electronic conductivity"),
    "density": ("density", "mass density", "tap density"),
}

EXCLUSION_IDS: tuple[str, ...] = (
    "density.energy",
    "density.current_charge",
    "density.electronic",
    "density.packing",
    "density.of_states",
    "density.functional",
)


def _shipped_document() -> dict[str, Any]:
    raw = files("martes.prompts").joinpath("m3_extraction_profile.json").read_text("utf-8")
    document: dict[str, Any] = json.loads(raw)
    return document


def test_the_asset_parses_and_the_profile_still_loads() -> None:
    document = _shipped_document()
    assert document["schema"] == "martes.extraction_profile.m3/1"
    assert document["profile_id"] == "profile.m3.2"
    profile = M3Profile.from_package()
    assert profile.profile_id == document["profile_id"]
    assert profile.property_ids == tuple(document["property_ids"])


def test_the_version_is_bumped_for_the_asset_change() -> None:
    # S9b adds surface forms, which changes matcher and prompt-input behaviour; the asset's
    # semver convention (v1.1.0 was the density guard) requires the minor bump.
    assert _shipped_document()["profile_version"] == "1.3.0"


def test_specific_capacity_declares_the_plurals_beside_the_singulars() -> None:
    document = _shipped_document()
    declared = document["surface_forms"][PROPERTY]
    for form in (*SINGULAR_FORMS, *PLURAL_FORMS):
        assert form in declared, form
    # nothing beyond the five singulars and their five plurals.
    assert sorted(declared) == sorted((*SINGULAR_FORMS, *PLURAL_FORMS))


def test_the_curated_forms_units_and_exclusions_are_untouched() -> None:
    document = _shipped_document()
    assert document["property_ids"] == [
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
    ]
    for property_id, forms in UNCHANGED_FORMS.items():
        assert tuple(document["surface_forms"][property_id]) == forms, property_id
    assert document["unit_surface_equivalents"] == {
        "mah/g": "mah/g",
        "ma h/g": "mah/g",
        "mah g-1": "mah/g",
        "mah*g-1": "mah/g",
        "v": "v",
        "s/cm": "s/cm",
        "s cm-1": "s/cm",
        "s*cm-1": "s/cm",
        "s/m": "s/m",
        "s m-1": "s/m",
        "s*m-1": "s/m",
        "g/cm^3": "g/cm^3",
        "g/cm3": "g/cm^3",
        "g cm-3": "g/cm^3",
        "g*cm-3": "g/cm^3",
    }
    assert tuple(rule["id"] for rule in document["surface_form_exclusions"]["density"]) == (
        EXCLUSION_IDS
    )


def test_a_plural_form_matches_and_the_singular_still_matches() -> None:
    profile = M3Profile.from_package()
    plural = profile.surface_verdict(PROPERTY, "The charge capacities were 150 mAh/g.")
    assert plural.matches is True
    assert plural.form == "charge capacities"  # longest declared form wins
    singular = profile.surface_verdict(PROPERTY, "The charge capacity was 150 mAh/g.")
    assert singular.matches is True
    assert singular.form == "charge capacity"


def test_a_plural_of_an_untouched_property_does_not_match() -> None:
    # Scope guard: only specific_capacity gained plurals. "densities" is not a substring of
    # "density", so it is not matched by the singular form -- unlike "voltages", which the
    # existing "voltage" form already covers as a substring.
    profile = M3Profile.from_package()
    verdict = profile.surface_verdict("density", "The densities were measured twice.")
    assert verdict.declared is True
    assert verdict.form is None


def test_a_ligature_and_plural_sentence_matches_the_delivered_pair() -> None:
    # The end-to-end S9b pair: the asset's plural plus the matcher's normalise() of U+FB01.
    sentence = "The speciﬁc capacities were 150 mAh/g."
    assert "ﬁ" in sentence and "specific" not in sentence
    verdict = M3Profile.from_package().surface_verdict(PROPERTY, sentence)
    assert verdict.matches is True
    assert verdict.form == "specific capacities"

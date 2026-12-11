"""M4 extraction profiles and the catalog that names them (design §4.8).

Two profiles ship at M4. ``battery_cathode`` names M3's existing registry-wide profile, in place
(``profile.m3.2``, ``material_class: "unspecified"``); ``oxide_dielectric`` is new and answers at
least one reviewed surface form for each of the five registry properties the design names.
What is pinned here:

* the catalog lists exactly those two material classes and nothing else;
* ``battery_cathode``'s entry names M3's file *in place*: its digest is computed from that
  file's own bytes, so an edit to the M3 profile without a catalog update fails this file;
* ``oxide_dielectric`` loads through B0A-2's reader with **both** pins the reader checks
  (``sha256`` over the bytes, ``profile_id`` against the document);
* it validates against the **shipped** ``martes.extraction_profile.m3/1`` document shape by
  calling ``M3Profile.from_mapping`` -- the extraction stage's own validator -- rather than a
  parallel re-implementation of it;
* every surface form it lists is a **reviewed** form of its property: the frozen property
  registry's title or one of its synonyms. A form the registry does not hold is a fabricated
  mapping -- it would silently extract the wrong numbers -- so it fails here, not at run time;
* the exclusions hold: the total constant's bare ``permittivity`` does not also claim a sentence
  that states the ionic or electronic contribution, and ``peak value`` does not read as
  ``k value``.

The registry check is paired with a planted-violation test, so a checker that silently stopped
detecting anything would itself fail.

The reader resolves an entry's ``file`` against the prompts root, so the ``battery_cathode``
entry resolves to M3's file in place and loads through the reader with both pins.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Final

import martes
from martes.extraction.profile import M3Profile
from martes.prompts.profile_catalog import load_profile_catalog, read_profile
from martes.registry import package_registry

PACKAGE: Final = Path(martes.__file__).resolve().parent
PROMPTS: Final = PACKAGE / "prompts"
CATALOG_DIR: Final = PROMPTS / "extraction_profiles"
M3_PROFILE: Final = PROMPTS / "m3_extraction_profile.json"
OXIDE_PROFILE: Final = CATALOG_DIR / "oxide_dielectric.json"

# The five properties fixed for ``oxide_dielectric``, in the profile's own order.
OXIDE_PROPERTIES: Final = (
    "dielectric_constant",
    "dielectric_constant_ionic",
    "dielectric_constant_electronic",
    "band_gap",
    "refractive_index",
)


def _document() -> dict[str, Any]:
    """The oxide profile as shipped, parsed strictly enough to fail on a truncated write."""
    document: dict[str, Any] = json.loads(OXIDE_PROFILE.read_text(encoding="utf-8"))
    return document


def _profile() -> M3Profile:
    """The oxide profile loaded by the consumer's own validator (the shipped schema check)."""
    return M3Profile.from_mapping(_document())


def _reviewed_forms() -> dict[str, frozenset[str]]:
    """Per property, the registry's reviewed spellings: its title plus its synonyms."""
    return {
        property_.id: frozenset({property_.title, *property_.synonyms})
        for property_ in package_registry().properties
    }


def _unreviewed_forms(document: dict[str, Any], reviewed: dict[str, frozenset[str]]) -> set[str]:
    """Every ``property:form`` pair whose form the registry does not hold for that property."""
    surface_forms: dict[str, list[str]] = document["surface_forms"]
    return {
        f"{property_id}:{form}"
        for property_id, forms in surface_forms.items()
        for form in forms
        if form not in reviewed.get(property_id, frozenset())
    }


def test_the_catalog_lists_exactly_the_two_shipped_profiles() -> None:
    catalog = load_profile_catalog()
    assert catalog.schema_ == "martes.profile_catalog/1"
    assert sorted(catalog.profiles) == ["battery_cathode", "oxide_dielectric"]


def test_the_battery_cathode_entry_names_the_m3_file_in_place() -> None:
    """The pin is the M3 file's own digest, so a drifted catalog is measured, not asserted by hand.

    M3's profile is registry-wide (``ced3478``): its document says ``material_class:
    "unspecified"`` because it serves every class, and the ``battery_cathode`` key is the class a
    caller asks for, not a claim about the document. Id, version and digest are all read off the
    file on disk, and the reader must load the entry (both of its pins) without error.
    """
    catalog = load_profile_catalog()
    entry = catalog.profiles["battery_cathode"]
    document: dict[str, Any] = json.loads(M3_PROFILE.read_text(encoding="utf-8"))

    assert entry.file == M3_PROFILE.name
    assert entry.profile_id == document["profile_id"]
    assert entry.version == document["profile_version"]
    assert entry.sha256 == hashlib.sha256(M3_PROFILE.read_bytes()).hexdigest()
    assert document["schema"] == "martes.extraction_profile.m3/1"
    assert document["material_class"] == "unspecified"

    asset = read_profile(catalog, "battery_cathode")
    assert asset is not None
    assert asset.material_class == "battery_cathode"
    assert asset.file == M3_PROFILE.name
    assert asset.profile_id == document["profile_id"]
    assert asset.version == document["profile_version"]
    assert asset.sha256 == hashlib.sha256(M3_PROFILE.read_bytes()).hexdigest()
    assert asset.text == M3_PROFILE.read_text(encoding="utf-8")


def test_the_oxide_profile_reads_through_the_reader_with_both_pins() -> None:
    catalog = load_profile_catalog()
    entry = catalog.profiles["oxide_dielectric"]
    asset = read_profile(catalog, "oxide_dielectric")

    assert asset is not None
    assert asset.file == OXIDE_PROFILE.name
    assert asset.profile_id == entry.profile_id
    assert asset.version == entry.version
    assert asset.sha256 == entry.sha256
    assert asset.text == OXIDE_PROFILE.read_text(encoding="utf-8")


def test_the_oxide_profile_validates_against_the_shipped_m3_schema() -> None:
    catalog_entry = load_profile_catalog().profiles["oxide_dielectric"]
    document = _document()
    profile = _profile()

    assert document["schema"] == "martes.extraction_profile.m3/1"
    assert profile.profile_id == catalog_entry.profile_id
    assert profile.profile_version == catalog_entry.version
    assert profile.material_class == "oxide_dielectric"
    assert profile.property_ids == OXIDE_PROPERTIES


def test_every_declared_surface_form_is_a_reviewed_form_of_its_property() -> None:
    document = _document()
    reviewed = _reviewed_forms()

    assert set(document["surface_forms"]) == set(OXIDE_PROPERTIES)
    for property_id in OXIDE_PROPERTIES:
        forms: list[str] = document["surface_forms"][property_id]
        assert forms, f"{property_id} declares no surface form"
        assert set(forms) <= reviewed[property_id], sorted(set(forms) - reviewed[property_id])
    assert _unreviewed_forms(document, reviewed) == set()


def test_the_registry_check_flags_a_planted_fabricated_form() -> None:
    """A checker that stopped detecting anything would fail here, not silently pass."""
    planted = deepcopy(_document())
    planted["surface_forms"]["dielectric_constant"].append("epsilon infinity")

    assert _unreviewed_forms(planted, _reviewed_forms()) == {"dielectric_constant:epsilon infinity"}


def test_each_declared_form_binds_and_an_unrelated_sentence_does_not() -> None:
    profile = _profile()
    document = _document()

    for property_id in OXIDE_PROPERTIES:
        forms: list[str] = document["surface_forms"][property_id]
        for form in forms:
            verdict = profile.surface_verdict(property_id, f"The {form} is 12.")
            assert verdict.declared and verdict.matches, (property_id, form)
            assert verdict.form == form, (property_id, form, verdict.form)

        unmatched = profile.surface_verdict(
            property_id, "The films were annealed at 900 degrees for one hour."
        )
        assert unmatched.declared and not unmatched.matches, property_id


def test_the_ionic_and_electronic_forms_do_not_double_bind_the_total_constant() -> None:
    profile = _profile()

    for sentence, contribution in (
        ("The ionic permittivity is 9.1.", "dielectric_constant_ionic"),
        ("The electronic permittivity is 4.2.", "dielectric_constant_electronic"),
    ):
        total = profile.surface_verdict("dielectric_constant", sentence)
        assert total.excluded and not total.matches, sentence
        assert profile.surface_verdict(contribution, sentence).matches, sentence


def test_peak_value_is_not_read_as_the_k_value() -> None:
    profile = _profile()

    assert not profile.surface_verdict(
        "dielectric_constant", "The peak value was 2.1 MV/cm."
    ).matches


def test_both_catalogued_classes_exist_in_the_registry() -> None:
    classes = {material.id for material in package_registry().material_classes}

    assert set(load_profile_catalog().profiles) <= classes
    assert {"battery_cathode", "oxide_dielectric"} <= classes

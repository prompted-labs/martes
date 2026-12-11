"""The deterministic material key (design §B.3; plan S12, S9h).

Every test asserts the exact key or the exact refusal reason. A resolver test that only checks
"no exception" is decorative, and D4's negative control is a pure-function property a wrong key
would break: two mentions whose expanded composition multisets differ never share a key. Names,
non-stoichiometric variables and phase labels are unresolved with a reason, never guessed.

A composite mention (``S9h``) is keyed **fragment-wise**: each ``/`` fragment is parsed by the
single-phase path, the fragment keys are sorted and joined with ``/``, and any bad fragment
refuses the whole mention. The composite is a third entity — never a summed formula, never pooled
into a component phase. A closed, versioned morphology-descriptor registry (``3DOP``) is stripped
only as a leading whole token followed by whitespace.
"""

from __future__ import annotations

import hashlib

import pytest
from pydantic import TypeAdapter, ValidationError

from martes.contracts._types import MaterialKey
from martes.entity import (
    COMPOSITE_SEPARATOR,
    MORPHOLOGY_DESCRIPTORS,
    MORPHOLOGY_DESCRIPTORS_VERSION,
    RESOLUTION_REASONS,
    ResolvedMaterial,
    UnresolvedMaterial,
    material_entity_id,
    material_key,
    resolve_mention,
)

_MATERIAL_KEY = TypeAdapter(MaterialKey)

# All 13 S9f claim records carry this one mention, and its composite key is fixed.
_PAPER_ONE_MENTION = "3DOP Mo3P/Mo"
_PAPER_ONE_KEY = "Mo1/Mo3|P1"


@pytest.mark.parametrize(
    ("mention", "key"),
    [
        ("LiFePO4", "Fe1|Li1|O4|P1"),
        ("O4P1Fe1Li1", "Fe1|Li1|O4|P1"),  # composition is order-free
        ("CuSO4·5H2O", "Cu1|H10|O9|S1"),  # a hydrate expands and multiplies
        ("CuSO4", "Cu1|O4|S1"),
        ("Ba(TiO3)2", "Ba1|O6|Ti2"),  # parentheses expand and multiply
        ("Ca3(PO4)2", "Ca3|O8|P2"),
        ("[Fe(CN)6]", "C6|Fe1|N6"),
        ("Li0.5CoO2", "Co1|Li0.5|O2"),
        ("Li0.50CoO2", "Co1|Li0.5|O2"),  # trailing zeros are not part of the amount
        ("Fe0.5Mn0.5O", "Fe0.5|Mn0.5|O1"),
        ("Fe3+", "Fe1|Qp3"),
        ("Fe+3", "Fe1|Qp3"),
        ("Fe^3+", "Fe1|Qp3"),
        ("Fe2+", "Fe1|Qp2"),
        ("O2-", "O1|Qm2"),
        ("Cl-", "Cl1|Qm1"),
        ("SO4^2-", "O4|Qm2|S1"),
    ],
)
def test_a_mention_yields_its_exact_composition_key(mention: str, key: str) -> None:
    assert material_key(mention) == key


def test_charge_notation_is_normalised_but_the_magnitude_is_kept() -> None:
    assert material_key("Fe3+") == material_key("Fe+3") == material_key("Fe^3+")
    assert material_key("Fe2+") != material_key("Fe3+")
    assert material_key("O2-") != material_key("O-")


def test_whitespace_and_the_unicode_minus_are_folded() -> None:
    assert material_key(" LiFePO4 ") == material_key("LiFePO4")
    assert material_key("Fe−3") == material_key("Fe-3") == "Fe1|Qm3"


# ---- composite mentions (S9h) ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mention", "key"),
    [
        ("Mo3P/Mo", "Mo1/Mo3|P1"),
        ("Mo/Mo3P", "Mo1/Mo3|P1"),  # fragment order does not matter
        ("LiFePO4/C", "C1/Fe1|Li1|O4|P1"),
        ("CuSO4·5H2O/C", "C1/Cu1|H10|O9|S1"),
        ("Fe3+/Fe2+", "Fe1|Qp2/Fe1|Qp3"),
        ("3DOP Mo3P/Mo", "Mo1/Mo3|P1"),  # the descriptor is stripped, the composite is keyed
    ],
)
def test_a_composite_mention_keys_fragment_wise(mention: str, key: str) -> None:
    assert material_key(mention) == key


def test_the_paper_one_mention_resolves_to_one_composite_key() -> None:
    mentions = [_PAPER_ONE_MENTION] * 13  # every S9f claim record carries this one mention
    resolved = [resolve_mention(mention) for mention in mentions]
    assert all(isinstance(resolution, ResolvedMaterial) for resolution in resolved)
    keys = {r.material_key for r in resolved if isinstance(r, ResolvedMaterial)}
    ids = {r.entity_id for r in resolved if isinstance(r, ResolvedMaterial)}
    assert keys == {_PAPER_ONE_KEY}
    assert len(ids) == 1
    assert len(resolved) == 13


def test_a_composite_is_a_third_entity_distinct_from_each_phase() -> None:
    composite = material_key("Mo3P/Mo")
    mo3p = material_key("Mo3P")
    mo = material_key("Mo")
    assert composite is not None and mo3p is not None and mo is not None
    assert len({composite, mo3p, mo}) == 3
    assert composite != mo3p
    assert composite != mo


def test_a_composite_never_sums_into_a_fictitious_formula() -> None:
    composite = material_key("Mo3P/Mo")
    assert composite == "Mo1/Mo3|P1"
    assert composite is not None and COMPOSITE_SEPARATOR in composite
    assert composite != "Mo4|P1"  # a summed Mo3P + Mo composition would be this; it is not minted
    assert composite != "Mo2|Mo3|P1"


@pytest.mark.parametrize(
    "mention",
    ["LiFePO4/", "/C", "LiFePO4//C", "Mo3P/Mo heterojunction"],
)
def test_an_empty_or_unparseable_fragment_refuses_the_whole_mention(mention: str) -> None:
    assert material_key(mention) is None
    resolution = resolve_mention(mention)
    assert isinstance(resolution, UnresolvedMaterial)
    assert resolution.reason_code in RESOLUTION_REASONS


def test_a_composite_mention_always_resolves_the_same() -> None:
    assert resolve_mention(_PAPER_ONE_MENTION) == resolve_mention(_PAPER_ONE_MENTION)


# ---- the morphology-descriptor registry --------------------------------------------------------


def test_the_descriptor_registry_is_closed_and_versioned() -> None:
    assert MORPHOLOGY_DESCRIPTORS == frozenset({"3DOP"})
    assert MORPHOLOGY_DESCRIPTORS_VERSION == "1"


def test_the_descriptor_is_stripped_case_insensitively_and_whole_token_only() -> None:
    assert material_key("3dop Mo3P/Mo") == material_key("3DOP Mo3P/Mo")
    assert material_key("3DOP Mo3P/Mo") == material_key("Mo3P/Mo")
    # A descriptor with no whitespace after it is not a leading whole token, so it is not stripped.
    assert material_key("3DOPMo3P/Mo") is None


@pytest.mark.parametrize("mention", ["3DOP", "3DOP anatase", "3DOP Mo3P/"])
def test_a_descriptor_alone_does_not_invent_a_formula(mention: str) -> None:
    assert material_key(mention) is None


def test_a_descriptor_word_is_never_stripped_generally() -> None:
    assert material_key("anatase TiO2") is None
    assert material_key("anatase TiO2") != material_key("TiO2")  # never becomes TiO2
    resolution = resolve_mention("anatase TiO2")
    assert isinstance(resolution, UnresolvedMaterial)
    assert resolution.reason_code == "material_mention_unparseable"


# ---- the closed refusal reasons -----------------------------------------------------------------


def test_different_expanded_compositions_never_share_a_key() -> None:
    pairs = [
        ("Fe2O3", "Fe3O4"),
        ("TiO2", "Ti2O4"),  # the same ratio is still a different multiset
        ("LiCoO2", "Li0.5CoO2"),
        ("CuSO4", "CuSO4·5H2O"),
        ("Fe2+", "Fe3+"),
        ("BaTiO3", "Ba(TiO3)2"),
        ("Mo3P", "Mo3P/Mo"),
        ("Mo", "Mo3P/Mo"),
    ]
    for left, right in pairs:
        left_key = material_key(left)
        right_key = material_key(right)
        assert left_key is not None and right_key is not None
        assert left_key != right_key


@pytest.mark.parametrize(
    ("mention", "reason"),
    [
        ("anatase", "material_name_without_formula"),
        ("Anatase", "material_name_without_formula"),
        ("hydroxyapatite", "material_name_without_formula"),
        ("lithium iron phosphate", "material_name_without_formula"),
        ("La1-xSrxMnO3", "material_non_stoichiometric"),
        ("TiO2 (anatase)", "material_phase_distinct"),
        ("NH4+", "material_charge_ambiguous"),
        ("SO42-", "material_charge_ambiguous"),
        ("", "material_mention_empty"),
    ],
)
def test_a_non_formula_mention_is_unresolved_with_its_reason(
    mention: str, reason: str
) -> None:
    resolution = resolve_mention(mention)
    assert isinstance(resolution, UnresolvedMaterial)
    assert resolution.reason_code == reason
    assert reason in RESOLUTION_REASONS
    assert material_key(mention) is None


def test_a_resolved_mention_carries_the_id_of_its_key() -> None:
    resolution = resolve_mention("LiFePO4")
    assert isinstance(resolution, ResolvedMaterial)
    expected = "mat_" + hashlib.sha256(b"Fe1|Li1|O4|P1").hexdigest()[:32]
    assert resolution.material_key == "Fe1|Li1|O4|P1"
    assert resolution.entity_id == expected
    assert material_entity_id(resolution.material_key) == expected


def test_the_same_mention_always_resolves_the_same() -> None:
    assert resolve_mention("CuSO4·5H2O") == resolve_mention("CuSO4·5H2O")


# ---- the contract type --------------------------------------------------------------------------


def test_the_material_key_contract_accepts_a_composite_key() -> None:
    assert _MATERIAL_KEY.validate_python("Mo1/Mo3|P1") == "Mo1/Mo3|P1"
    assert _MATERIAL_KEY.validate_python("Fe1|Li1|O4|P1") == "Fe1|Li1|O4|P1"


@pytest.mark.parametrize("value", ["not a key", "xq2"])
def test_the_material_key_contract_still_refuses_non_keys(value: str) -> None:
    with pytest.raises(ValidationError):
        _MATERIAL_KEY.validate_python(value)

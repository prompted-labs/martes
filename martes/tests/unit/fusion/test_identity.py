"""F-ID1 and SEC-ND: the identity join's reduced key and its closed match classes (§4.2).

The key is computed by one function on both sides, so a candidate formula and a paper
``material_key`` meet whether or not M3 reduced the key. Anything that is not a composition is
refused: that is what keeps a raw paper surface string out of research focus and helper prompts.
"""

from __future__ import annotations

from typing import Literal

import pytest

from martes.contracts.entity_identity import EntityIdentity
from martes.fusion.identity import (
    FusionError,
    focus_formula,
    identity_join,
    match_class_for,
    reduced_composition,
)

MAT = "mat_" + "0" * 32


def identity(
    suffix: int,
    key: str | None,
    *,
    model_assisted: bool = False,
    review: Literal["confirmed", "pending", "refused"] = "confirmed",
) -> EntityIdentity:
    return EntityIdentity(
        entity_id=f"mat_{suffix:032x}",
        material_key=key,
        model_assisted=model_assisted,
        source_entity_ids=[MAT] if model_assisted else [],
        rule_id="merge_rule" if model_assisted else None,
        rule_version="1.0.0" if model_assisted else None,
        evidence_ids=[],
        review_status=review,
        prompt_id="merge_prompt" if model_assisted else None,
        prompt_version="1.0.0" if model_assisted else None,
        model_tag="model-tag" if model_assisted else None,
        created_at="2026-12-07T00:00:00Z",
    )


# --- the one key --------------------------------------------------------------------------


def test_a_formula_and_a_doubled_cell_key_reduce_to_the_same_composition() -> None:
    assert reduced_composition("BaTiO3") == "Ba1|O3|Ti1"
    assert reduced_composition("Ba2|O6|Ti2") == "Ba1|O3|Ti1"
    assert reduced_composition("Ba2O6Ti2") == "Ba1|O3|Ti1"


def test_element_order_and_a_repeated_symbol_do_not_change_the_key() -> None:
    assert reduced_composition("TiO2") == "O2|Ti1"
    assert reduced_composition("O4|Ti2") == "O2|Ti1"
    assert reduced_composition("BaBaO3") == "Ba2|O3"


def test_a_fractional_amount_is_left_unreduced() -> None:
    assert reduced_composition("Ba0.5|O3|Sr0.5|Ti1") == "Ba0.5|O3|Sr0.5|Ti1"


# --- SEC-ND: a surface string is not a composition ----------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "barium titanate",
        "BaTiO3 powder (99.9%)",
        "the sample was BaTiO3",
        "Ba2 O6 Ti2",
        "BaTiO3.",
        "",
        None,
        7,
    ],
)
def test_only_a_parsed_composition_yields_a_key(text: object) -> None:
    assert reduced_composition(text) is None


def test_focus_formula_refuses_a_surface_string_without_echoing_it() -> None:
    with pytest.raises(FusionError) as raised:
        focus_formula("the sample was BaTiO3 powder")
    assert raised.value.reason_code == "focus_not_composition"
    assert "BaTiO3" not in str(raised.value)


# --- the closed match classes (F-ID1) ------------------------------------------------------


def test_f_id1_one_candidate_is_exact_unique() -> None:
    joined = identity_join([identity(1, "Ba2|O6|Ti2")], ["BaTiO3"])
    assert [(join.reduced_key, join.match_class) for join in joined] == [
        ("Ba1|O3|Ti1", "exact_unique")
    ]


def test_f_id1_two_polymorphs_sharing_the_key_are_ambiguous_on_both() -> None:
    joined = identity_join(
        [identity(1, "O2|Ti1"), identity(2, "O2|Ti1")],
        ["TiO2", "TiO2"],
    )
    assert [join.match_class for join in joined] == ["polymorph_ambiguous", "polymorph_ambiguous"]
    assert match_class_for("O2|Ti1", ["O2|Ti1", "O2|Ti1"]) == "polymorph_ambiguous"


def test_f_id1_an_absent_key_is_unmatched() -> None:
    joined = identity_join([identity(1, "O2|Zr1")], ["BaTiO3"])
    assert [join.match_class for join in joined] == ["unmatched"]
    assert match_class_for("O2|Zr1", ["Ba1|O3|Ti1"]) == "unmatched"


# --- excluded identities -------------------------------------------------------------------


def test_a_null_key_identity_is_excluded_never_guessed_at() -> None:
    # Only a model-assisted merge can carry a null key; the contract forbids it on a
    # deterministic identity. Both an unconfirmed and a confirmed null-key merge are excluded.
    pending = identity(1, None, model_assisted=True, review="pending")
    confirmed = identity(2, None, model_assisted=True, review="confirmed")
    assert identity_join([pending, confirmed], ["BaTiO3"]) == ()


def test_an_unconfirmed_model_merge_is_excluded() -> None:
    pending = identity(1, "Ba1|O3|Ti1", model_assisted=True, review="pending")
    refused = identity(2, "Ba1|O3|Ti1", model_assisted=True, review="refused")
    confirmed = identity(3, "Ba1|O3|Ti1", model_assisted=True, review="confirmed")
    joined = identity_join([pending, refused, confirmed], ["BaTiO3"])
    assert [join.entity_id for join in joined] == [confirmed.entity_id]


def test_the_join_is_in_entity_id_order() -> None:
    joined = identity_join(
        [identity(9, "Ba1|O3|Ti1"), identity(2, "Ba1|O3|Ti1")],
        ["BaTiO3"],
    )
    assert [join.entity_id for join in joined] == [f"mat_{2:032x}", f"mat_{9:032x}"]

"""``martes.term_mapping/1``: the mapping-log entry (plan V5; round 1 §2, round 3 §6.5).

The contract mirrors the frozen ``term_mappings`` table columns exactly, fixes the closed
enumerations and the status/evidence pairing, refuses a repeated confirmation, and refuses any
wildcard grant — ``confirmed_for`` is a publication list, so ``"*"`` fails the id shape (T37).
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import TermMapping
from martes.state.term_mapping_schema import TERM_MAPPING_COLUMNS

PUB = "pub_" + "a" * 32
OTHER_PUB = "pub_" + "b" * 32
TERM_ID = "trm_" + "c" * 32


def mapping(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "source_term_id": TERM_ID,
        "target_kind": "property",
        "target_ref": "martes:band_gap",
        "relation": "exact",
        "status": "exact_label",
        "evidence_kind": "label_equality",
        "origin_publication": PUB,
        "scope": "global",
        "confirmed_for": [PUB],
    }
    base.update(over)
    return base


def test_a_mapping_validates_and_round_trips() -> None:
    parsed = TermMapping.model_validate(mapping())
    assert parsed.contract_id == "martes.term_mapping/1"
    assert TermMapping.model_validate_json(parsed.model_dump_json()) == parsed


def test_the_contract_mirrors_the_state_tables_columns() -> None:
    # ``entry_seq`` and ``created_at`` are log metadata the table assigns, not entry fields.
    mirrored = set(TERM_MAPPING_COLUMNS) - {"entry_seq", "created_at"}
    assert set(TermMapping.model_fields) == mirrored


def test_a_wildcard_grant_is_refused() -> None:
    for wildcard in ("*", "ALL", ""):
        with pytest.raises(ValidationError):
            TermMapping.model_validate(mapping(confirmed_for=[wildcard]))
    with pytest.raises(ValidationError):
        TermMapping.model_validate(mapping(confirmed_for=[PUB, "*"]))


def test_the_status_and_evidence_kind_agree() -> None:
    with pytest.raises(ValidationError):
        TermMapping.model_validate(mapping(status="exact_label", evidence_kind="review"))
    with pytest.raises(ValidationError):
        TermMapping.model_validate(mapping(status="mapped_core", evidence_kind="label_equality"))


def test_a_non_confirming_entry_grants_nothing() -> None:
    for status, evidence in (("refused", "review"), ("mapped_core", "model_proposal")):
        parsed = TermMapping.model_validate(
            mapping(status=status, evidence_kind=evidence, confirmed_for=[])
        )
        assert parsed.confirmed_for == []
        with pytest.raises(ValidationError):  # a non-confirming entry cannot name publications
            TermMapping.model_validate(
                mapping(status=status, evidence_kind=evidence, confirmed_for=[PUB])
            )


def test_an_exact_label_mapping_names_its_publications() -> None:
    with pytest.raises(ValidationError):  # the confirmation list must not read as "everywhere"
        TermMapping.model_validate(mapping(confirmed_for=[]))
    # A review may be a recorded global confirmation (empty list) or name its publications.
    assert (
        TermMapping.model_validate(
            mapping(status="review_confirmed", evidence_kind="review", confirmed_for=[])
        ).confirmed_for
        == []
    )
    assert TermMapping.model_validate(
        mapping(status="review_confirmed", evidence_kind="review", confirmed_for=[PUB])
    ).confirmed_for == [PUB]


def test_a_confirmation_is_unique_and_global() -> None:
    with pytest.raises(ValidationError):
        TermMapping.model_validate(mapping(confirmed_for=[PUB, PUB]))
    with pytest.raises(ValidationError):
        TermMapping.model_validate(mapping(scope="publication"))


def test_the_target_ref_is_printable_ascii_and_the_origin_is_a_publication() -> None:
    assert TermMapping.model_validate(mapping(target_ref="martes:unit/eV")).target_ref
    with pytest.raises(ValidationError):  # a space is outside the table's printable-ASCII GLOB
        TermMapping.model_validate(mapping(target_ref="martes:band gap"))
    with pytest.raises(ValidationError):
        TermMapping.model_validate(mapping(origin_publication="not-a-publication"))
    with pytest.raises(ValidationError):  # every entry names the paper it was proposed for
        TermMapping.model_validate(mapping(origin_publication=None))


def test_the_enumerations_are_closed() -> None:
    for column_value in (
        {"target_kind": "unknown"},
        {"relation": "equivalent"},
        {"status": "active"},
        {"evidence_kind": "guess"},
    ):
        with pytest.raises(ValidationError):
            TermMapping.model_validate(mapping(**column_value))

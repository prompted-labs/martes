"""The S-08 write-up reference outputs against the real C-17 validator (plan S-46f).

``test_shipped_tree_passes`` only checks that a reference cites evidence its fixture holds. A
reference answer is the example of a good write-up, so each one must also pass the validator the
run applies to model output (``validate_writeup``, K-13): cited ids in the run's evidence set,
the candidate's own evidence, a slot named by number but no bare number that is not a cited value.

Each fixture's input builds the context: its ``candidates`` are the rank slots (the evidence of a
slot is the evidence records that name that slot), its ``evidence`` the run's evidence set, with
the stated value and unit. No model call, no network: files only.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from prompt_fixture_checks import PKG, load_references

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.write_up import WriteUp
from martes.validate import SlotInfo, ValidationContext, validate_writeup

WRITE_UP_FIXTURES = PKG / "fixtures" / "contracts" / "write_up"
REFS = {k: v for k, v in load_references().items() if k.startswith("contracts.write_up.")}


def _fixture(fid: str) -> dict[str, Any]:
    number = fid.rsplit(".", 1)[1]
    loaded: dict[str, Any] = json.loads((WRITE_UP_FIXTURES / f"{number}.json").read_text("utf-8"))
    return loaded


def _context(fixture: dict[str, Any]) -> ValidationContext:
    evidence: dict[str, EvidenceRecord] = {}
    by_slot: dict[int, set[str]] = {c["slot"]: set() for c in fixture["candidates"]}
    for e in fixture["evidence"]:
        evidence[e["evidence_id"]] = EvidenceRecord(
            evidence_id=e["evidence_id"],
            kind="property",
            provider="fixture",
            source_record_id=f"src.{e['evidence_id']}",
            formula="LiFePO4",
            property=e["property"],
            value=e["value"],
            unit=e["unit"],
            source_url="https://example.org/record",
            retrieved_at="2026-11-29T10:00:00Z",
            content_hash="0" * 64,
        )
        by_slot.setdefault(e["slot"], set()).add(e["evidence_id"])
    slots = {
        slot: SlotInfo(
            canonical_id=f"fixture-candidate-id-{slot}",
            formula="NoSuchFormula",
            evidence_ids=frozenset(ids),
        )
        for slot, ids in by_slot.items()
    }
    return ValidationContext(evidence=evidence, slots=slots)


def test_there_is_a_reference_output_for_each_of_the_twenty_write_up_fixtures() -> None:
    assert len(REFS) == 20
    assert {k.rsplit(".", 1)[1] for k in REFS} == {f"{n:02d}" for n in range(1, 21)}


@pytest.mark.parametrize("fid", sorted(REFS))
def test_each_reference_write_up_passes_c17_against_its_fixture_evidence(fid: str) -> None:
    writeup = WriteUp.model_validate(REFS[fid])
    verdict = validate_writeup(writeup, _context(_fixture(fid)))
    assert verdict.validated, (fid, verdict.codes)
    assert verdict.sentences == tuple(writeup.sentences)

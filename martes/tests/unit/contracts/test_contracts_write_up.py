"""``WriteUp`` shape (S-07)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from martes.contracts.write_up import WriteUp


def test_valid_write_up_round_trips() -> None:
    model = WriteUp.model_validate(
        {
            "sentences": [
                {"text": "Slot 1 reports a gap of about 2 eV.", "evidence_ids": ["ev-1", "ev-2"]},
                {"text": "No slot cited here.", "evidence_ids": ["ev-3"], "candidate_slot": 2},
            ]
        }
    )
    assert WriteUp.model_validate_json(model.model_dump_json()) == model
    assert model.sentences[0].candidate_slot is None
    assert model.sentences[1].candidate_slot == 2


@pytest.mark.parametrize(
    "data",
    [
        {"sentences": []},
        {"sentences": [{"text": "uncited", "evidence_ids": []}]},
        {"sentences": [{"text": "", "evidence_ids": ["ev-1"]}]},
        {"sentences": [{"text": "x" * 1001, "evidence_ids": ["ev-1"]}]},
        {"sentences": [{"text": "bad id", "evidence_ids": ["not an id"]}]},
        {"sentences": [{"text": "slot", "evidence_ids": ["ev-1"], "candidate_slot": 0}]},
        {"sentences": [{"text": "extra", "evidence_ids": ["ev-1"], "name": "LiCoO2"}]},
        {"sentences": [{"text": "ok", "evidence_ids": ["ev-1"]}], "sufficiency": "enough"},
    ],
)
def test_invalid_write_ups_are_refused(data: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        WriteUp.model_validate(data)

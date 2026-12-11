"""Offline tests for the six ingestion-side contracts (S-07; M3 promotions)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import (
    ClaimSet,
    ContractModel,
    CropCheck,
    Extraction,
    ExtractionProfile,
    Narration,
    Transcription,
)

HASH = "a" * 64
PUB = "pub_" + "b" * 32
SPAN = "spn_" + "c" * 32
VALUE = "val_" + "d" * 32
ENTITY = "mat_" + "e" * 32
CLAIM = "clm_" + "f" * 32

VALID: dict[type[ContractModel], dict[str, Any]] = {
    Transcription: {
        "page_id": "paper1-p3",
        "text": "The band gap was 2.31 eV at 300 K.",
        "numeric_tokens": ["2.31", "300"],
    },
    CropCheck: {
        "crop_id": "paper1-p3-c1",
        "content": "table",
        "is_complete": False,
        "issues": ["cut_off", "blurry"],
    },
    Narration: {
        "crop_id": "paper1-p3-c1",
        "prose": "A bar chart of conductivity against temperature.",
        "values": [{"value": 1.2, "unit": "S/cm", "approximate": True}],
    },
    ExtractionProfile: {
        "profile_id": "profile-1",
        "material_class": "cathode_oxide",
        "property_ids": ["band_gap", "ionic_conductivity"],
        "sections": ["results", "tables"],
    },
    Extraction: {
        "profile_id": "profile-1",
        "publication_id": PUB,
        "items": [
            {
                "value_id": VALUE,
                "property_id": "band_gap",
                "value": 2.31,
                "unit": "eV",
                "quote": "The band gap was 2.31 eV.",
                "confidence": "high",
                "material_mention": "LiFePO4",
                "material_key": "Fe1|Li1|O4|P1",
                "material_entity_id": ENTITY,
                "source": {
                    "page": 3,
                    "section": "results",
                    "sentence_hash": HASH,
                    "origin": "text",
                    "span_id": SPAN,
                },
                "disposition": "asserted",
                "conflict_group_id": None,
                "prompt_id": "martes.prompt.extraction",
                "prompt_version": "0.2.0",
                "model_tag": "glm-5.3-flash:cloud",
            },
            {
                "value_id": "val_" + "1" * 32,
                "property_id": "density",
                "value": None,
                "unit": "g/cm^3",
                "quote": "Density was not reported.",
                "confidence": "low",
                "source": {
                    "page": 4,
                    "sentence_hash": HASH,
                    "origin": "table",
                    "span_id": "spn_" + "2" * 32,
                },
                "prompt_id": "martes.prompt.extraction",
                "prompt_version": "0.2.0",
                "model_tag": "glm-5.3-flash:cloud",
            },
        ],
    },
    ClaimSet: {
        "publication_id": PUB,
        "claims": [
            {
                "claim_id": CLAIM,
                "publication_id": PUB,
                "doi": "10.1000/example",
                "material_mention": "LiFePO4",
                "material_key": "Fe1|Li1|O4|P1",
                "material_entity_id": ENTITY,
                "property_id": "band_gap",
                "value": 2.31,
                "unit": "eV",
                "statement": "LiFePO4 has a band gap of 2.31 eV.",
                "source": {
                    "sentence_hash": HASH,
                    "span_id": SPAN,
                    "page": 3,
                    "section": "results",
                    "origin": "text",
                },
                "decomposition_index": 0,
                "claimify": {
                    "selection": "selected",
                    "disambiguation": "resolved",
                    "stage_prompt_ids": ["martes.prompt.claimify_select"],
                },
                "verification": "verified",
                "withheld_reason": None,
                "graph_node_id": None,
                "qdrant_point_id": None,
                "prompt_id": "martes.prompt.claim_set",
                "prompt_version": "0.2.0",
                "model_tag": "glm-5.3-flash:cloud",
            }
        ],
    },
}


@pytest.mark.parametrize("model", VALID, ids=lambda m: m.__name__)
def test_valid_instance_round_trips_through_json(model: type[ContractModel]) -> None:
    instance = model.model_validate(VALID[model])
    assert model.model_validate_json(instance.model_dump_json()) == instance


@pytest.mark.parametrize("model", VALID, ids=lambda m: m.__name__)
def test_unknown_field_is_refused(model: type[ContractModel]) -> None:
    with pytest.raises(ValidationError):
        model.model_validate({**VALID[model], "unexpected": 1})


@pytest.mark.parametrize("model", VALID, ids=lambda m: m.__name__)
def test_missing_required_field_is_refused(model: type[ContractModel]) -> None:
    for field in VALID[model]:
        data = {k: v for k, v in VALID[model].items() if k != field}
        with pytest.raises(ValidationError):
            model.model_validate(data)


@pytest.mark.parametrize(
    ("model", "mutate"),
    [
        (Transcription, lambda d: d.update(text="")),
        (Transcription, lambda d: d.update(page_id="has space")),
        (Transcription, lambda d: d.update(numeric_tokens=[""])),
        (CropCheck, lambda d: d.update(content="photograph")),
        (CropCheck, lambda d: d.update(issues=["smudged"])),
        (CropCheck, lambda d: d.update(is_complete="yes")),
        (Narration, lambda d: d["values"][0].update(approximate=False)),
        (Narration, lambda d: d["values"][0].update(value=float("inf"))),
        (Narration, lambda d: d["values"][0].update(unit="siemens per cm")),
        (ExtractionProfile, lambda d: d.update(property_ids=[])),
        (ExtractionProfile, lambda d: d.update(sections=["appendix"])),
        (ExtractionProfile, lambda d: d.update(material_class="Cathode Oxide")),
        (Extraction, lambda d: d["items"][0].update(confidence="medium")),
        (Extraction, lambda d: d["items"][0]["source"].update(page=0)),
        (Extraction, lambda d: d["items"][0]["source"].update(sentence_hash="abc")),
        (Extraction, lambda d: d["items"][0]["source"].update(origin="audio")),
        (Extraction, lambda d: d["items"][0].update(material_key="not a key")),
        (Extraction, lambda d: d["items"][0].update(material_entity_id=None)),
        (Extraction, lambda d: d["items"][0].update(disposition="disputed")),
        (Extraction, lambda d: d["items"][0].update(prompt_version="0.2")),
        (ClaimSet, lambda d: d["claims"][0].update(material_mention='with"quote')),
        (ClaimSet, lambda d: d["claims"][0].update(material_key="xq2")),
        (ClaimSet, lambda d: d["claims"][0].update(value=float("nan"))),
        (ClaimSet, lambda d: d["claims"][0].update(statement="")),
        (ClaimSet, lambda d: d["claims"][0].update(material_entity_id=None)),
        (
            ClaimSet,
            lambda d: d["claims"][0].update(
                verification="unverifiable",
                qdrant_point_id="00000000-0000-5000-8000-000000000000",
            ),
        ),
        (ClaimSet, lambda d: d["claims"][0]["claimify"].update(selection="maybe")),
    ],
)
def test_invalid_values_are_refused(model: type[ContractModel], mutate: Any) -> None:
    import copy

    data = copy.deepcopy(VALID[model])
    mutate(data)
    with pytest.raises(ValidationError):
        model.model_validate(data)


def test_narration_approximate_defaults_to_true() -> None:
    data = copy_valid(Narration)
    del data["values"][0]["approximate"]
    assert Narration.model_validate(data).values[0].approximate is True


def copy_valid(model: type[ContractModel]) -> dict[str, Any]:
    import copy

    return copy.deepcopy(VALID[model])

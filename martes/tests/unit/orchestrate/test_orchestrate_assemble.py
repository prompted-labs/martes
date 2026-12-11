"""The prompt inputs of the two remote steps (plan S-47; design C-19; DoD 5; MF-4).

The interpret input is the only document that holds request text, and it leaves the process only
as ``RequestDerived`` under the run's gate pass. The write-up input is built from typed values
only: the spec, the ranking, the dossiers and the run's evidence. A planted canary proves it.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from martes.contracts import RequestDerived
from martes.orchestrate.assemble import (
    INTERPRET_INPUT,
    WRITEUP_INPUT,
    WRITEUP_MAX_CANDIDATES,
    interpret_input,
)
from martes.registry import package_registry

CANARY = "ZQASSEMBLECANARY5"
CATIONS = "Ba Sr Ca Mg Zn Cd Pb Sn Ge Si Zr Hf Ce La Y Sc Al Ga In Fe Co Ni Mn Cr V".split()


def test_the_interpret_input_is_request_derived_and_carries_mode_request_and_vocabulary() -> None:
    registry = package_registry()

    document = interpret_input(RequestDerived(f"find {CANARY}"), registry, mode="triage")

    assert type(document) is RequestDerived
    body = json.loads(document.reveal())
    assert body == {
        "input": INTERPRET_INPUT,
        "mode": "triage",
        "request": f"find {CANARY}",
        "vocabulary": registry.vocabulary(),
    }
    # the document is canonical text: the same request gives byte-equal input
    again = interpret_input(RequestDerived(f"find {CANARY}"), registry, mode="triage")
    assert again.reveal() == document.reveal()


def test_the_interpret_input_is_built_from_a_request_derived_value_only() -> None:
    with pytest.raises(TypeError):
        interpret_input("plain text", package_registry(), mode="triage")  # type: ignore[arg-type]


def writeup_document(world: Any) -> dict[str, Any]:
    world.run()
    return json.loads(world.daemon.calls[-1].document)  # type: ignore[no-any-return]


def test_the_write_up_input_lists_candidates_in_rank_order_with_their_own_evidence(
    world: Any,
) -> None:
    document = writeup_document(world)

    assert document["input"] == WRITEUP_INPUT
    assert [c["slot"] for c in document["candidates"]] == [1, 2, 3]
    cited = {
        eid for c in document["candidates"] for p in c["properties"] for eid in p["evidence_ids"]
    }
    listed = {e["evidence_id"] for e in document["evidence"]}
    assert cited == listed and cited
    for entry in document["evidence"]:
        assert entry["source_kind"] == "database"
        assert entry["method"] == "materials_project"
        assert entry["slot"] in {1, 2, 3}
    assert document["query_spec"]["mode"] == "triage"


def test_the_write_up_input_holds_no_request_text(world: Any) -> None:
    world.request = f"{CANARY} find oxide dielectrics with a wide band gap"

    world.run()

    assert CANARY in world.daemon.calls[0].document
    assert CANARY not in world.daemon.calls[1].document


def test_the_write_up_input_lists_at_most_twenty_candidates(world: Any) -> None:
    world.mp.docs = [
        {
            "material_id": f"mp-{n}",
            "formula_pretty": f"{cation}TiO3",
            "e_total": 30.0 - n,
            "band_gap": 3.0,
            "energy_above_hull": 0.01,
            "nelements": 3,
            "nsites": 5,
            "symmetry": {"number": 221},
        }
        for n, cation in enumerate(CATIONS, start=1)
    ]

    outcome = world.run()

    document = json.loads(world.daemon.calls[-1].document)
    assert len(outcome.result.candidates) == len(CATIONS) == 25
    assert [c["slot"] for c in document["candidates"]] == list(range(1, WRITEUP_MAX_CANDIDATES + 1))
    # a candidate past the cut has no sentences; the write-up still validates
    assert outcome.result.writeup_status.state == "validated"
    assert all(c.rationale_sentences for c in outcome.result.candidates[:WRITEUP_MAX_CANDIDATES])
    assert all(
        c.rationale_sentences == [] for c in outcome.result.candidates[WRITEUP_MAX_CANDIDATES:]
    )

"""Prompt assembly (design C-19: from RankResult, dossier and evidence only; plan S-47).

The two documents a remote role receives, built as JSON text in the shapes the prompts declare:

* **interpret** (``martes.prompt_input.query_spec/0``): the mode, the request and the registry
  vocabulary. It is the only document that holds request text, so it is returned as a
  ``RequestDerived`` and can leave the process only under the run's ``GatePass``;
* **write-up** (``martes.prompt_input.write_up/0``): built **only from typed values** -- the
  ``QuerySpec`` (it has no free-text field), the ``RankResult`` order, the dossiers and the
  evidence records of the run. It returns a plain ``str``: it holds no request text, and a test
  plants a canary in the request to prove it.

The write-up document lists at most ``WRITEUP_MAX_CANDIDATES`` candidates in rank order (the
contract allows 100 sentences and the prompt asks for at most four per candidate), and at most
``WRITEUP_EVIDENCE_PER_PROPERTY`` evidence records per property. The validator (C-17) checks the
cited ids against the dossier's whole list, so listing fewer never lets a foreign id through. A
candidate past the cut simply has no sentences, and the renderer states its rationale from stored
values. Evidence is presented as ``source_kind: database`` with the provider id as ``method``;
the record carries no experiment or computation flag, and none is invented.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Final

from martes.contracts import RequestDerived
from martes.contracts.dossier import Dossier
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import RankResult
from martes.evidence import EvidenceSnapshot
from martes.registry import Registry

__all__ = [
    "INTERPRET_INPUT",
    "WRITEUP_EVIDENCE_PER_PROPERTY",
    "WRITEUP_INPUT",
    "WRITEUP_MAX_CANDIDATES",
    "interpret_input",
    "write_up_input",
]

INTERPRET_INPUT: Final = "martes.prompt_input.query_spec/0"
WRITEUP_INPUT: Final = "martes.prompt_input.write_up/0"
WRITEUP_MAX_CANDIDATES: Final = 20
WRITEUP_EVIDENCE_PER_PROPERTY: Final = 4
SOURCE_KIND: Final = "database"


def _dump(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def interpret_input(request: RequestDerived, registry: Registry, *, mode: str) -> RequestDerived:
    """The interpret prompt's input document, wrapped as request-derived (it holds the request)."""
    if type(request) is not RequestDerived:
        raise TypeError("the interpret input is built from a RequestDerived request")
    return RequestDerived(
        _dump(
            {
                "input": INTERPRET_INPUT,
                "mode": mode,
                "request": request.reveal(),
                "vocabulary": registry.vocabulary(),
            }
        )
    )


def _evidence_entry(record: EvidenceRecord, slot: int) -> dict[str, Any]:
    return {
        "evidence_id": record.evidence_id,
        "slot": slot,
        "property": record.property,
        "value": record.value,
        "unit": record.unit,
        "source_kind": SOURCE_KIND,
        "method": record.provider,
    }


def write_up_input(
    spec: QuerySpec,
    ranking: RankResult,
    dossiers: Sequence[Dossier],
    snapshot: EvidenceSnapshot,
) -> str:
    """The write-up prompt's input document, from typed values only (see the module docstring)."""
    by_id = {d.candidate_id: d for d in dossiers}
    records = {s.record.evidence_id: s.record for s in snapshot.records}
    candidates: list[dict[str, Any]] = []
    evidence: dict[str, dict[str, Any]] = {}
    for ranked in ranking.ranked[:WRITEUP_MAX_CANDIDATES]:
        dossier = by_id[ranked.canonical_id]
        properties: list[dict[str, Any]] = []
        for prop in dossier.properties:
            shown = sorted(prop.evidence_ids)[:WRITEUP_EVIDENCE_PER_PROPERTY]
            properties.append(
                {
                    "property": prop.property,
                    "value": prop.value,
                    "unit": prop.unit,
                    "evidence_ids": shown,
                }
            )
            for evidence_id in shown:
                record = records.get(evidence_id)
                if record is not None and evidence_id not in evidence:
                    evidence[evidence_id] = _evidence_entry(record, ranked.rank)
        candidates.append(
            {
                "slot": ranked.rank,
                "properties": properties,
                "caveats": list(dossier.caveats),
                "missing_fields": list(dossier.missing_fields),
            }
        )
    return _dump(
        {
            "input": WRITEUP_INPUT,
            "query_spec": spec.model_dump(mode="json"),
            "candidates": candidates,
            "evidence": [evidence[key] for key in sorted(evidence)],
        }
    )

"""The master result: assembly, hash, JSON (design C-18; T-4).

``build_master_result`` is the only place a ``MasterResult`` (``martes.result/1``) is made
from the stages' outputs. **Order and membership come from the ``RankResult`` only** (K-14):
candidates are the ranked list in rank order, each joined to its dossier by canonical id, and
exclusions and the sensitivity grid are copied through. The write-up contributes sentences to
a candidate's ``rationale_sentences`` by rank slot and nothing else: it cannot add, drop or
move a candidate. A withheld write-up carries no sentences.

Coverage is reported honestly. A source whose fetch was truncated, and a ranked or excluded
list the contract's size caps cut, are listed in ``coverage.gaps`` (``truncated_<provider>``,
``ranked_list_capped``, ``exclusions_list_capped``) together with any gap the caller names, and
``coverage.research`` stays ``absent``: the M1 result has no paper evidence.

**The ``martes.result/2`` assembly.** ``build_master_result_v2`` is the only place a
``MasterResultV2`` is made. The five-member terminal set, the per-DOI ``pending_dois[]``
dispositions and the kinds-only ``gaps[]`` are the S-88 contract's; this builder copies them in
as given (the caller's dispositions are the denominator's one entry per DOI) and validates the
result as a whole, so a repeated DOI or a gap count that disagrees with its dispositions is a
``RenderInvalid``, never a malformed result file. The spend report is built from the run's
disaggregated USD amounts by the same builder (``build_spend_used``): no free credit is netted
and only units the price table bills carry a nonzero amount.

``master_result_hash`` is the SHA-256 of the canonical JSON of the master document. Every render
of a result, in every style and format, prints this one hash.

The parse and document helpers dispatch on the result contract: the ``martes.result/1`` path
is unchanged, a ``martes.result/2`` document (the research and ingest results)
takes its own validate path through ``MasterResultV2``, and a ``martes.result/3`` document
(BLR; ``triage`` and ``ask``) its own through ``MasterResultV3``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any, Final, Literal

from pydantic import ValidationError

from martes.contracts.dossier import Dossier
from martes.contracts.query_spec import QuerySpec
from martes.contracts.result import (
    CONTRACT_ID,
    Coverage,
    MasterResult,
    ResultCandidate,
    SourceRef,
    Versions,
)
from martes.contracts.result_v2 import (
    GAP_KINDS,
    AcquisitionRow,
    DoiDisposition,
    GapCount,
    MasterResultV2,
    SpendUsed,
    TerminalState,
)
from martes.contracts.result_v2 import Coverage as CoverageV2
from martes.contracts.result_v3 import MasterResultV3
from martes.contracts.write_up import WriteUpSentence
from martes.rank import RankOutcome
from martes.render.errors import RenderInvalid
from martes.validate import WriteUpVerdict

__all__ = [
    "GAP_KINDS",
    "TerminalState",
    "build_coverage",
    "build_master_result",
    "build_master_result_v2",
    "build_spend_used",
    "master_document",
    "master_result_hash",
    "master_result_json",
    "parse_master_result",
]

_TRUNCATED: Final = "truncated_"
_RANKED_CAPPED: Final = "ranked_list_capped"
_EXCLUSIONS_CAPPED: Final = "exclusions_list_capped"


def build_master_result(
    *,
    run_id: str,
    query_spec: QuerySpec,
    effective_config_hash: str,
    outcome: RankOutcome,
    dossiers: Sequence[Dossier],
    verdict: WriteUpVerdict,
    sources: Sequence[SourceRef],
    versions: Versions,
    timings: Mapping[str, float],
    spend_used: float,
    gaps: Sequence[str] = (),
) -> MasterResult:
    """The ``martes.result/1`` for one triage run; see the module docstring."""
    ranking = outcome.result
    by_id = {d.candidate_id: d for d in dossiers}
    by_slot = _sentences_by_slot(verdict, len(ranking.ranked))
    candidates: list[ResultCandidate] = []
    for ranked in ranking.ranked:
        dossier = by_id.get(ranked.canonical_id)
        if dossier is None:
            raise RenderInvalid("candidate_dossier_missing")
        candidates.append(
            ResultCandidate(
                rank=ranked.rank,
                front=ranked.front,
                canonical_id=ranked.canonical_id,
                completeness=ranked.completeness,
                material=dossier.formula,
                properties=list(dossier.properties),
                caveats=list(dossier.caveats),
                missing_fields=list(dossier.missing_fields),
                hazard=dossier.hazard,
                rationale_sentences=by_slot.get(ranked.rank, []),
            )
        )
    try:
        return MasterResult(
            run_id=run_id,
            mode="triage",
            query_spec=query_spec,
            effective_config_hash=effective_config_hash,
            evidence_snapshot_id=ranking.evidence_snapshot_id,
            rank_list_hash=ranking.rank_list_hash,
            sources=list(sources),
            candidates=candidates,
            exclusions=list(ranking.exclusions),
            sensitivity=list(ranking.sensitivity),
            writeup_status=verdict.status,
            coverage=Coverage(
                status="database_only",
                research="absent",
                pending_dois=[],
                gaps=_gaps(outcome, gaps),
                spend_used=spend_used,
            ),
            versions=versions,
            timings=dict(timings),
        )
    except ValidationError:
        raise RenderInvalid("result_invalid") from None


def _gaps(outcome: RankOutcome, extra: Sequence[str]) -> list[str]:
    found = [f"{_TRUNCATED}{provider}" for provider in outcome.truncated_providers]
    if outcome.dropped_ranked:
        found.append(_RANKED_CAPPED)
    if outcome.dropped_exclusions:
        found.append(_EXCLUSIONS_CAPPED)
    found.extend(extra)
    return sorted(set(found))


# ------------------------------------------------------------------ martes.result/2 (S-97)


def build_spend_used(
    *, cloud_helpers_usd: float, search_requests_usd: float, openalex_usd: float = 0.0
) -> SpendUsed:
    """The ``SpendUsed`` report of one research or ingest run (D5; manifest C5).

    Each unit is its own argument, in the site's list-price units; the total is their sum. No
    credit is netted here: the values are the meter's own conservative upper bound. ``openalex_usd``
    is the acquisition client's accumulated per-request cost header; a run whose only OpenAlex
    calls are singleton lookups reporting no cost passes ``0.0`` (no ``martes.price-table/3`` unit
    and no conversion constant is involved).
    """
    return SpendUsed(
        cloud_helpers_usd=cloud_helpers_usd,
        search_requests_usd=search_requests_usd,
        openalex_usd=openalex_usd,
        total_usd=cloud_helpers_usd + search_requests_usd + openalex_usd,
    )


def build_coverage(
    *,
    dispositions: Sequence[tuple[str, TerminalState]],
    status: Literal["complete", "incomplete"],
    spend_used: SpendUsed,
    run_gap_kinds: Sequence[str] = (),
) -> CoverageV2:
    """The research arm's coverage: one ``{doi, state}`` disposition per nominated DOI, in the
    order nominated, and ``gaps[]`` as the kinds only, with each kind's count.

    ``dispositions`` is the nominated set: exactly one entry per DOI in it. A kind whose
    dispositions exist is counted from them, so the contract's count equality holds by
    construction and every DOI is counted once — in ``pending_dois[]``, never twice.

    ``run_gap_kinds`` names a gap the **run** carries without any DOI carrying it: a
    search-provider fault prevents nomination, so a DOI that was never
    nominated never enters the set, yet the gap is still reported. Such a kind enters
    ``gaps[]`` with its disposition count (zero), which is the honest count and keeps the
    denominator rule: the fault is told by ``status`` (``incomplete``) and by the kind's
    presence, never by inventing a disposition. The build copies the caller's order; the
    contract's own validators re-check the whole report.
    """
    counts = {kind: 0 for kind in GAP_KINDS}
    for kind in run_gap_kinds:
        if kind not in counts:
            raise RenderInvalid("result_invalid")
    entries: list[DoiDisposition] = []
    for doi, state in dispositions:
        entries.append(DoiDisposition(doi=doi, state=state))
        if state.startswith("gap("):
            kind = state[len("gap(") : -1]
            counts[kind] = counts[kind] + 1
    gaps = [
        GapCount(kind=kind, count=counts[kind])
        for kind in GAP_KINDS
        if counts[kind] or kind in run_gap_kinds
    ]
    return CoverageV2(
        status=status,
        pending_dois=entries,
        gaps=gaps,
        spend_used=spend_used,
    )


def build_master_result_v2(
    *,
    run_id: str,
    mode: str,
    sources: Sequence[SourceRef],
    versions: Versions,
    coverage: CoverageV2,
    candidates: Sequence[ResultCandidate] | None,
    acquisition_rows: Sequence[AcquisitionRow] | None,
) -> MasterResultV2:
    """The ``martes.result/2`` document for one research or ingest run (the S-88 contract's):
    a triage result carries candidates and an ingest result
    acquisition rows, never both; the whole document is validated as a contract value, so a
    malformed coverage or row set is a ``RenderInvalid`` with a fixed code, never a file.
    """
    try:
        return MasterResultV2(
            run_id=run_id,
            mode=mode,  # type: ignore[arg-type]
            sources=list(sources),
            versions=versions,
            coverage=coverage,
            candidates=list(candidates) if candidates is not None else None,
            acquisition_rows=list(acquisition_rows) if acquisition_rows is not None else None,
        )
    except ValidationError:
        raise RenderInvalid("result_invalid") from None


def _sentences_by_slot(
    verdict: WriteUpVerdict, ranked_count: int
) -> dict[int, list[WriteUpSentence]]:
    placed: dict[int, list[WriteUpSentence]] = {}
    if not verdict.validated:
        return placed
    for sentence in verdict.sentences:
        slot = sentence.candidate_slot
        if slot is None:
            raise RenderInvalid("sentence_slot_missing")
        if not 1 <= slot <= ranked_count:
            raise RenderInvalid("sentence_slot_unknown")
        placed.setdefault(slot, []).append(sentence)
    return placed


def master_document(result: MasterResult | MasterResultV2 | MasterResultV3) -> dict[str, Any]:
    """The master result as a JSON-ready document, labelled with its contract id."""
    if isinstance(result, MasterResultV2):
        return {
            "contract_id": MasterResultV2.contract_id,
            **result.model_dump(mode="json"),
        }
    if isinstance(result, MasterResultV3):
        return {
            "contract_id": MasterResultV3.contract_id,
            **result.model_dump(mode="json"),
        }
    return {"contract_id": CONTRACT_ID, **result.model_dump(mode="json")}


def master_result_hash(result: MasterResult | MasterResultV2 | MasterResultV3) -> str:
    """SHA-256 of the canonical (sorted, compact, ASCII) JSON of the master document."""
    text = json.dumps(master_document(result), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def master_result_json(result: MasterResult | MasterResultV2 | MasterResultV3) -> str:
    """The master-result file's text: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(master_document(result), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def parse_master_result(
    text: str | bytes,
) -> MasterResult | MasterResultV2 | MasterResultV3:
    """A master result from its JSON (``martes.result/1``, ``/2`` or ``/3`` dispatches on the
    label), or ``RenderInvalid`` (no input echoed).

    A ``reports/<run_id>/result.json`` may hold a research-run *digest* that advertises
    ``martes.result/2`` without being one (see ``martes.state.reports``); the label alone does
    not identify the shape, so such a digest raises ``RenderInvalid`` here."""
    try:
        document = json.loads(text)
        if not isinstance(document, dict):
            raise RenderInvalid("result_invalid")
        contract_id = document.pop("contract_id", None)
        if contract_id == CONTRACT_ID:
            return MasterResult.model_validate(document)
        if isinstance(contract_id, str) and contract_id == MasterResultV2.contract_id:
            return MasterResultV2.model_validate(document)
        if isinstance(contract_id, str) and contract_id == MasterResultV3.contract_id:
            return MasterResultV3.model_validate(document)
        raise RenderInvalid("result_invalid")
    except (ValueError, ValidationError):
        raise RenderInvalid("result_invalid") from None

"""The display model a template reads (design C-18).

``build_view`` turns a ``MasterResult`` (``martes.result/1``) or a ``MasterResultV3``
(``martes.result/3``) into plain display strings, once, for every style and format. **Nothing
here reorders or filters the result**: candidates are the master result's candidates in the
order it holds them (the ranker's order, K-14), and every exclusion, sensitivity cell and source
is carried through. Verbosity decides which *sections* a template prints, never which candidates.

A ``/3`` result adds the answer block (``ask``), the coverage report (status, rounds, the
window research ran for, ``gaps[]`` and the DOI dispositions) and the render options it was
produced under. ``retracted`` flags the citations it reaches: a paper-evidence record whose
publication id is in the set, or a nominated DOI whose publication id derives into it. One flag
raises the banner; the stored result is never rewritten.

Every dynamic string is cleaned of control, format and line-break characters (an ESC byte or a
bidi override in a model sentence or a terminology label never reaches a terminal or a file).
Escaping for the output format happens in the template environment (``martes.render.engine``),
not here, so a template cannot forget it.

Links: a source URL is a link only when it is ``http`` or ``https`` with a host; any other
value is shown as text and never becomes an ``href``.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlsplit

from martes.contracts.coverage import CoverageGap
from martes.contracts.dossier import DossierProperty
from martes.contracts.dossier_v2 import DossierPropertyV2
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.query_spec import ElementFilter, FormulaFilter, PropertyRange
from martes.contracts.result import MasterResult, ResultCandidate
from martes.contracts.result_v3 import (
    AnswerOutcome,
    MasterResultV3,
    RenderOptions,
    ResultCandidateV3,
)
from martes.graph.iri import publication_id_for_doi
from martes.registry import package_registry
from martes.render.terminology import Terminology

__all__ = [
    "ASK_RESEARCH_LEAD",
    "ASK_RESEARCH_SCOPE",
    "AnswerView",
    "CandidateView",
    "DoiOutcomeView",
    "EvidenceView",
    "ExclusionView",
    "GapView",
    "PAPER_GATE_NOTE",
    "PropertyView",
    "SensitivityView",
    "View",
    "build_view",
    "clean",
    "safe_href",
]

RETRACTION_BANNER: Final = (
    "RETRACTION NOTICE: this result cites a publication that has been retracted since it ran. "
    "The affected citations are marked RETRACTED; the stored result is unchanged."
)

# The audit view prints this once when a cited item is a paper item. It states what the publish
# gate guarantees for a paper claim that reaches an answer and that the report does not run the
# check again. A paper item carries no verification outcome of its own, so nothing here is read
# per item and the text is the same on every run.
PAPER_GATE_NOTE: Final = (
    "Paper claims are published only after the source-verification gate; "
    "this report does not repeat that check."
)

# What an ``ask`` report says about research. The command answers from stored evidence and runs
# no research round, so no line of its report may say or suggest that research ran. The scope
# line sits under the coverage heading; the lead opens the notes.
ASK_RESEARCH_SCOPE: Final = "Research did not run for this question."
ASK_RESEARCH_LEAD: Final = (
    "Research did not run for this question: the coverage section says what was and was not found."
)

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_URL_BAD = re.compile(r"[\s<>\"'`\\\x00-\x1f\x7f-\x9f]")
_TRUNCATED = "truncated_"
_SHORT_HASH = 12

Label = Callable[[str], str]
NumberOf = Callable[[str], int]


def clean(text: str) -> str:
    """``text`` with control, format and line-break characters turned to spaces, whitespace
    collapsed and the ends trimmed. The result is one line."""
    kept = [
        " " if unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp", "Co"} else c for c in text
    ]
    return " ".join("".join(kept).split())


def safe_href(url: str | None) -> str | None:
    """``url`` when it is an ``http`` or ``https`` URL with a host and no unsafe character."""
    if not isinstance(url, str) or not url or _URL_BAD.search(url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() not in _ALLOWED_SCHEMES or not host:
        return None
    return url


@dataclass(frozen=True, slots=True)
class EvidenceView:
    number: int
    evidence_id: str
    known: bool
    provider: str
    database_version: str
    retrieved_at: str
    source_url: str
    href: str | None
    retracted: bool = False
    # Paper provenance, filled only for a ``PaperEvidence`` item; every field is on the item, so
    # the view reads nothing beyond the mapping the render was given. A paper item has no
    # provider, database version or retrieval time, so the templates branch on ``paper``.
    paper: bool = False
    publication_id: str = ""
    doi: str = ""
    page: str = ""
    span_id: str = ""
    sentence_hash: str = ""
    retrieved_via: str = ""


@dataclass(frozen=True, slots=True)
class AnswerView:
    """The ``ask`` answer block: the answer or the refusal, and its sufficiency."""

    status: str
    reason: str
    sentences: tuple[str, ...]
    sentence_numbers: tuple[tuple[int, ...], ...]
    sufficiency: str


@dataclass(frozen=True, slots=True)
class GapView:
    """One ``coverage.gaps[]`` entry: a source that was down for part of the run."""

    kind: str
    source: str
    provider_id: str
    label: str


@dataclass(frozen=True, slots=True)
class DoiOutcomeView:
    """One ``coverage.dois[]`` disposition, flagged when its publication is retracted."""

    doi: str
    state: str
    reason: str
    retracted: bool


@dataclass(frozen=True, slots=True)
class PropertyView:
    property_id: str
    label: str
    value: str
    unit: str
    status: str
    status_label: str
    confidence_label: str
    evidence_ids: tuple[str, ...]
    evidence_numbers: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class CandidateView:
    rank: int
    front: int
    canonical_id: str
    material: str
    completeness: str
    completeness_label: str
    hazard_label: str
    hazard_outcome: str
    hazard_detail: str
    caveats: tuple[str, ...]
    caveat_codes: tuple[str, ...]
    missing: tuple[str, ...]
    properties: tuple[PropertyView, ...]
    rationale_kind: str
    sentences: tuple[str, ...]
    sentence_numbers: tuple[tuple[int, ...], ...]
    sentence_ids: tuple[tuple[str, ...], ...]
    template_rationale: str


@dataclass(frozen=True, slots=True)
class ExclusionView:
    canonical_id: str
    reason_code: str
    reason_label: str
    criterion: str


@dataclass(frozen=True, slots=True)
class SensitivityView:
    property_label: str
    perturbation: str
    top_changed: bool
    order_short: str


@dataclass(frozen=True, slots=True)
class View:
    run_id: str
    mode: str
    master_hash: str
    effective_config_hash: str
    evidence_snapshot_id: str
    rank_list_hash: str
    registry_sha256: str
    registry_version: str
    package_version: str
    daemon_version: str
    terminology: str
    material_class: str
    interpretation: tuple[str, ...]
    notes: tuple[str, ...]
    writeup_state: str
    writeup_reason: str
    candidates: tuple[CandidateView, ...]
    exclusions: tuple[ExclusionView, ...]
    sensitivity: tuple[SensitivityView, ...]
    top_stable: bool
    top_changes: int
    sources: tuple[str, ...]
    evidence: tuple[EvidenceView, ...]
    models: tuple[str, ...]
    prompts: tuple[str, ...]
    timings: tuple[tuple[str, str], ...]
    gaps: tuple[str, ...]
    spend_used: str
    # ``martes.result/3`` sections. They default empty so a ``martes.result/1`` view is
    # unchanged: the templates print a section only when its field is present.
    answer: AnswerView | None = None
    coverage_status: str = ""
    coverage_rounds: int = 0
    coverage_scope: str = ""
    window_size: int = 0
    window: tuple[str, ...] = ()
    coverage_gaps: tuple[GapView, ...] = ()
    doi_outcomes: tuple[DoiOutcomeView, ...] = ()
    retracted_banner: str = ""
    render_options: tuple[tuple[str, str], ...] = ()
    property_axis_label: str = "Confidence"
    # Non-empty exactly when a cited item is a paper item; the audit templates print it once.
    paper_note: str = ""


def build_view(
    result: MasterResult | MasterResultV3,
    *,
    master_hash: str,
    terminology: Terminology,
    evidence: Mapping[str, EvidenceRecord | PaperEvidence] | None = None,
    retracted: frozenset[str] = frozenset(),
) -> View:
    """The display model for ``result``. ``evidence`` supplies source links and retrieval facts
    for the ids the result cites; an id it lacks is listed by id with no link.

    ``retracted`` is the current retracted publication set. A ``martes.result/3`` citation is
    flagged when its evidence record names a retracted publication or when a nominated DOI
    derives a retracted publication id; any flag raises the banner. A ``martes.result/1`` result
    cites no publication, so the set changes nothing there.
    """
    known = evidence if evidence is not None else {}
    registry = package_registry()
    numbering: dict[str, int] = {}

    def number_of(evidence_id: str) -> int:
        return numbering.setdefault(evidence_id, len(numbering) + 1)

    def label(key: str, fallback: str | None = None) -> str:
        return clean(terminology.label(key, fallback))

    candidates = tuple(_candidate(c, label, number_of) for c in result.candidates or ())
    # The answer's citations are numbered before the evidence list is built: the list holds
    # exactly the ids that have a number, so numbering them afterwards would leave an ``ask``
    # answer's citations pointing at an empty list and its retracted papers unflagged.
    answer = (
        _answer(result.answer, number_of)
        if isinstance(result, MasterResultV3) and result.answer is not None
        else None
    )
    evidence_views = _evidence(numbering, known, retracted)
    klass = registry.get_material_class(result.query_spec.material_class)
    changed = sum(1 for s in result.sensitivity if s.top_changed)
    gaps: tuple[str, ...]
    spend_used: str
    extras: dict[str, Any]
    if isinstance(result, MasterResultV3):
        coverage = result.coverage
        gaps = tuple(_gap_text(gap) for gap in coverage.gaps)
        spend_used = f"{coverage.spend_used.total_usd:.4g}"
        extras = _v3_sections(result, answer, label, retracted, evidence_views)
    else:
        gaps = tuple(clean(gap) for gap in result.coverage.gaps)
        spend_used = f"{result.coverage.spend_used:.4g}"
        extras = {}
    writeup = result.writeup_status
    return View(
        run_id=clean(result.run_id),
        mode=result.mode,
        master_hash=master_hash,
        effective_config_hash=result.effective_config_hash,
        evidence_snapshot_id=result.evidence_snapshot_id,
        rank_list_hash=result.rank_list_hash or "",
        registry_sha256=result.versions.registry,
        registry_version=result.versions.registry_version,
        package_version=result.versions.package,
        daemon_version=clean(result.versions.daemon_version or "unknown"),
        terminology=clean(terminology.name or terminology.source),
        material_class=clean(klass.title if klass else result.query_spec.material_class),
        interpretation=_interpretation(result, label),
        notes=_notes(result),
        writeup_state=writeup.state if writeup is not None else "none",
        writeup_reason=clean(writeup.reason or "") if writeup is not None else "",
        candidates=candidates,
        exclusions=tuple(
            ExclusionView(
                canonical_id=clean(e.canonical_id),
                reason_code=e.reason_code,
                reason_label=label(f"exclusion.{e.reason_code}"),
                criterion=label(f"property.{e.criterion}") if e.criterion else "",
            )
            for e in result.exclusions
        ),
        sensitivity=tuple(
            SensitivityView(
                property_label=label(f"property.{s.property}"),
                perturbation=s.perturbation,
                top_changed=s.top_changed,
                order_short=s.order_sha256[:_SHORT_HASH],
            )
            for s in result.sensitivity
        ),
        top_stable=changed == 0,
        top_changes=changed,
        sources=tuple(
            clean(f"{s.provider} {s.database_version}" if s.database_version else s.provider)
            for s in result.sources
        ),
        evidence=evidence_views,
        models=tuple(
            clean(f"{m.role}: {m.tag} ({m.kind}, {m.path}) {m.digest_or_unknown}")
            for m in result.versions.models
        ),
        prompts=tuple(
            clean(f"{p.id} {p.version} {p.sha256[:_SHORT_HASH]}") for p in result.versions.prompts
        ),
        timings=tuple((clean(k), f"{v:.3f}") for k, v in sorted(result.timings.items())),
        gaps=gaps,
        spend_used=spend_used,
        paper_note=PAPER_GATE_NOTE if any(e.paper for e in evidence_views) else "",
        **extras,
    )


def _v3_sections(
    result: MasterResultV3,
    answer: AnswerView | None,
    label: Label,
    retracted: frozenset[str],
    evidence: tuple[EvidenceView, ...],
) -> dict[str, Any]:
    """The ``martes.result/3``-only view fields; absent from a ``martes.result/1`` view."""
    coverage = result.coverage
    doi_outcomes = tuple(
        DoiOutcomeView(
            doi=clean(entry.doi),
            state=entry.state,
            reason=clean(entry.reason_code or ""),
            retracted=_doi_retracted(entry.doi, retracted),
        )
        for entry in coverage.dois
    )
    flagged = any(entry.retracted for entry in doi_outcomes) or any(
        entry.retracted for entry in evidence
    )
    return {
        "answer": answer,
        "coverage_status": coverage.status,
        "coverage_rounds": coverage.rounds,
        "coverage_scope": (
            ASK_RESEARCH_SCOPE
            if result.mode == "ask"
            else (
                "Research ran for window subjects only."
                if coverage.research_scope == "window_subjects_only"
                else clean(coverage.research_scope.replace("_", " "))
            )
        ),
        "window_size": coverage.window.size,
        "window": tuple(clean(member) for member in coverage.window.members),
        "coverage_gaps": tuple(
            GapView(
                kind=gap.kind,
                source=gap.source,
                provider_id=clean(gap.provider_id or ""),
                label=clean(f"{gap.kind.replace('_', ' ')} ({gap.source})"),
            )
            for gap in coverage.gaps
        ),
        "doi_outcomes": doi_outcomes,
        "retracted_banner": RETRACTION_BANNER if flagged else "",
        "render_options": _render_options(result.render_options),
        "property_axis_label": "Agreement",
    }


def _answer(answer: AnswerOutcome, number_of: NumberOf) -> AnswerView:
    return AnswerView(
        status=answer.status,
        reason=clean(answer.reason or ""),
        sentences=tuple(clean(sentence.text) for sentence in answer.sentences),
        sentence_numbers=tuple(
            tuple(number_of(evidence_id) for evidence_id in sentence.evidence_ids)
            for sentence in answer.sentences
        ),
        sufficiency=answer.sufficiency,
    )


def _render_options(options: RenderOptions) -> tuple[tuple[str, str], ...]:
    terminology = options.terminology
    if terminology.source == "name":
        used = clean(terminology.name or "")
    elif terminology.source == "path":
        used = clean((terminology.sha256 or "")[:_SHORT_HASH])
    else:
        used = "default"
    return (
        ("style", options.style),
        ("format", options.format),
        ("verbosity", options.verbosity),
        ("terminology", used),
    )


def _doi_retracted(doi: str, retracted: frozenset[str]) -> bool:
    return bool(retracted) and publication_id_for_doi(doi) in retracted


def _gap_text(gap: CoverageGap) -> str:
    provider = f" {gap.provider_id}" if gap.provider_id else ""
    return clean(f"{gap.kind} ({gap.source}{provider})")


def _fmt(value: float | None) -> str:
    return "" if value is None else f"{value:.4g}"


def _candidate(
    c: ResultCandidate | ResultCandidateV3, label: Label, number_of: NumberOf
) -> CandidateView:
    sentence_numbers = tuple(
        tuple(number_of(e) for e in s.evidence_ids) for s in c.rationale_sentences
    )
    properties = _properties(c, label, number_of)
    flags = ", ".join(sorted({f.element for f in c.hazard.flags}))
    sentences = tuple(clean(s.text) for s in c.rationale_sentences)
    return CandidateView(
        rank=c.rank,
        front=c.front,
        canonical_id=clean(c.canonical_id),
        material=clean(c.material),
        completeness=c.completeness,
        completeness_label=label(f"completeness.{c.completeness}"),
        hazard_label=label(f"hazard.{c.hazard.outcome}"),
        hazard_outcome=c.hazard.outcome,
        hazard_detail=flags,
        caveats=tuple(label(f"caveat.{code}") for code in c.caveats),
        caveat_codes=tuple(clean(code) for code in c.caveats),
        missing=tuple(label(f"property.{p}") for p in c.missing_fields),
        properties=properties,
        rationale_kind="written" if sentences else "template",
        sentences=sentences,
        sentence_numbers=sentence_numbers,
        sentence_ids=tuple(tuple(s.evidence_ids) for s in c.rationale_sentences),
        template_rationale=_template_rationale(c, properties, label),
    )


def _properties(
    c: ResultCandidate | ResultCandidateV3, label: Label, number_of: NumberOf
) -> tuple[PropertyView, ...]:
    if isinstance(c, ResultCandidateV3):
        return tuple(_property_v3(p, label, number_of) for p in c.properties)
    return tuple(_property_v1(p, label, number_of) for p in c.properties)


def _property_v1(p: DossierProperty, label: Label, number_of: NumberOf) -> PropertyView:
    return PropertyView(
        property_id=p.property,
        label=label(f"property.{p.property}"),
        value=_fmt(p.value),
        unit=clean(p.unit),
        status=p.status,
        status_label=label(f"status.{p.status}"),
        confidence_label=label(f"confidence.{p.confidence}"),
        evidence_ids=tuple(p.evidence_ids),
        evidence_numbers=tuple(number_of(e) for e in p.evidence_ids),
    )


def _property_v3(p: DossierPropertyV2, label: Label, number_of: NumberOf) -> PropertyView:
    """A fused property: the ranking value when one exists, else its observations' ids. The
    confidence axis of the ``martes.result/1`` table is the agreement verdict here."""
    ranking = p.ranking_value
    evidence_ids = (
        tuple(ranking.evidence_ids)
        if ranking is not None
        else tuple(observation.evidence_id for observation in p.observations)
    )
    return PropertyView(
        property_id=p.property_id,
        label=label(f"property.{p.property_id}"),
        value=_fmt(ranking.value) if ranking is not None else "",
        unit=clean(ranking.unit) if ranking is not None else "",
        status=p.status,
        status_label=label(f"status.{p.status}"),
        confidence_label=label(f"agreement.{p.agreement}"),
        evidence_ids=evidence_ids,
        evidence_numbers=tuple(number_of(e) for e in evidence_ids),
    )


def _template_rationale(
    c: ResultCandidate | ResultCandidateV3, properties: tuple[PropertyView, ...], label: Label
) -> str:
    """A sentence built only from stored fields, for a candidate with no validated rationale."""
    parts = [f"Ranked {c.rank} in front {c.front}: {label(f'completeness.{c.completeness}')}."]
    seen = [
        f"{p.label} {p.value} {p.unit}".strip()
        for p in properties
        if p.status == "observed" and p.value
    ]
    if seen:
        parts.append("Observed: " + "; ".join(seen) + ".")
    if c.missing_fields:
        parts.append(
            "Not found: " + "; ".join(label(f"property.{p}") for p in c.missing_fields) + "."
        )
    parts.append(f"Hazard: {label(f'hazard.{c.hazard.outcome}')}.")
    return clean(" ".join(parts))


def _interpretation(result: MasterResult | MasterResultV3, label: Label) -> tuple[str, ...]:
    spec = result.query_spec
    lines: list[str] = []
    for f in spec.hard_filters:
        if isinstance(f, PropertyRange):
            bounds = " to ".join(
                x
                for x in (
                    f"at least {_fmt(f.minimum)}" if f.minimum is not None else "",
                    f"at most {_fmt(f.maximum)}" if f.maximum is not None else "",
                )
                if x
            )
            lines.append(f"{label(f'property.{f.property}')}: {bounds} {f.unit}")
        elif isinstance(f, ElementFilter):
            lines.append(f"{f.presence} element {f.symbol}")
        elif isinstance(f, FormulaFilter):
            lines.append(f"formula {f.match} {f.formula}")
    for p in spec.preferences:
        lines.append(
            f"prefer {p.direction} {label(f'property.{p.property}')} "
            f"(weight {p.weight:.2g}, if missing: {p.missing_rule})"
        )
    for d in spec.fuzzy_defaults:
        lines.append(
            f"default for {label(f'property.{d.property}')} '{d.term_id}': {_fmt(d.value)} {d.unit}"
        )
    return tuple(clean(line) for line in lines)


def _notes(result: MasterResult | MasterResultV3) -> tuple[str, ...]:
    """The honest notices: what the result could not see, said at every verbosity."""
    if isinstance(result, MasterResultV3):
        notes = [
            _coverage_lead(result),
        ]
        notes.extend(_v3_gap_notes(result))
        writeup_state = result.writeup_status.state if result.writeup_status else "none"
        has_candidates = bool(result.candidates)
    else:
        notes = ["Database evidence only: no research papers were read."]
        notes.extend(_v1_gap_notes(result.coverage.gaps))
        writeup_state = result.writeup_status.state
        has_candidates = bool(result.candidates)
    if writeup_state == "withheld":
        notes.append(
            "The written rationale was withheld because it did not pass validation; "
            "each rationale below is generated from the stored values instead."
        )
    if not has_candidates and result.mode == "triage":
        notes.append("No candidate satisfied the request.")
    return tuple(clean(n) for n in notes)


def _coverage_lead(result: MasterResultV3) -> str:
    """The one sentence a ``martes.result/3`` result leads with: what research actually read.

    An ``ask`` result says that research did not run. The view cannot say *why* (switched off, or
    nothing to research): the result records no research setting, and a gap's reason code lives
    on the stored coverage rows, which a result does not carry. So it states the fact and no
    cause.
    """
    if result.mode == "ask":
        return ASK_RESEARCH_LEAD
    if result.coverage.research_scope == "window_subjects_only":
        return (
            "Research ran for window subjects only: the coverage section says what was and was "
            "not found."
        )
    return "Research scope: " + clean(result.coverage.research_scope.replace("_", " ")) + "."


def _v1_gap_notes(gaps: tuple[str, ...] | list[str]) -> list[str]:
    notes: list[str] = []
    for gap in gaps:
        if gap.startswith(_TRUNCATED):
            provider = gap[len(_TRUNCATED) :]
            notes.append(
                f"The source {provider} returned a truncated answer: the shortlist may be "
                "missing candidates it holds."
            )
        elif gap == "ranked_list_capped":
            notes.append("More candidates ranked than a result can carry: the list is cut.")
        elif gap == "exclusions_list_capped":
            notes.append("More candidates were excluded than a result can list: the list is cut.")
        else:
            notes.append(f"Coverage gap: {gap.replace('_', ' ')}.")
    return notes


def _v3_gap_notes(result: MasterResultV3) -> list[str]:
    notes: list[str] = []
    for gap in result.coverage.gaps:
        if gap.kind == "search_provider_unavailable":
            notes.append(
                "A search provider was unavailable: a paper it would have found may be missing."
            )
        elif gap.provider_id:
            notes.append(
                f"The source {gap.source} ({gap.provider_id}) was unavailable for part of the "
                "run: its coverage is incomplete."
            )
        else:
            notes.append(f"The source {gap.source} was unavailable: its coverage is incomplete.")
    return notes


def _evidence(
    numbering: Mapping[str, int],
    known: Mapping[str, EvidenceRecord | PaperEvidence],
    retracted: frozenset[str] = frozenset(),
) -> tuple[EvidenceView, ...]:
    views: list[EvidenceView] = []
    for evidence_id, number in sorted(numbering.items(), key=lambda kv: kv[1]):
        record = known.get(evidence_id)
        database = record if isinstance(record, EvidenceRecord) else None
        paper = record if isinstance(record, PaperEvidence) else None
        views.append(
            EvidenceView(
                number=number,
                evidence_id=clean(evidence_id),
                known=record is not None,
                provider=clean(database.provider) if database is not None else "",
                database_version=(
                    clean(database.database_version or "unknown") if database is not None else ""
                ),
                retrieved_at=clean(database.retrieved_at) if database is not None else "",
                source_url=clean(database.source_url) if database is not None else "",
                href=safe_href(database.source_url) if database is not None else None,
                retracted=paper is not None and paper.publication_id in retracted,
                paper=paper is not None,
                publication_id=clean(paper.publication_id) if paper is not None else "",
                doi=clean(paper.doi) if paper is not None else "",
                page=str(paper.page) if paper is not None else "",
                span_id=clean(paper.span_id) if paper is not None else "",
                sentence_hash=clean(paper.sentence_hash) if paper is not None else "",
                retrieved_via=clean(paper.retrieved_via) if paper is not None else "",
            )
        )
    return tuple(views)

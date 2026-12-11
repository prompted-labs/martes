"""The display model a template reads (design C-18; plan S-46).

``build_view`` turns a ``MasterResult`` into plain display strings, once, for every style and
format. **Nothing here reorders or filters the result**: candidates are the master result's
candidates in the order it holds them (the ranker's order, K-14), and every exclusion, sensitivity
cell and source is carried through. Verbosity decides which *sections* a template prints, never
which candidates.

Every dynamic string is cleaned of control, format and line-break characters (an ESC byte or a
bidi override in a model sentence or a terminology label never reaches a terminal or a file).
Escaping for the output format happens in the template environment (``martes.render.engine``),
not here, so a template cannot forget it.

Links: a source URL is a link only when it is ``http`` or ``https`` with a host (F-39); any other
value is shown as text and never becomes an ``href``.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.query_spec import ElementFilter, FormulaFilter, PropertyRange
from martes.contracts.result import MasterResult, ResultCandidate
from martes.registry import package_registry
from martes.render.terminology import Terminology

__all__ = [
    "CandidateView",
    "EvidenceView",
    "ExclusionView",
    "PropertyView",
    "SensitivityView",
    "View",
    "build_view",
    "clean",
    "safe_href",
]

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


def build_view(
    result: MasterResult,
    *,
    master_hash: str,
    terminology: Terminology,
    evidence: Mapping[str, EvidenceRecord] | None = None,
) -> View:
    """The display model for ``result``. ``evidence`` supplies source links and retrieval facts
    for the ids the result cites; an id it lacks is listed by id with no link."""
    known = evidence if evidence is not None else {}
    registry = package_registry()
    numbering: dict[str, int] = {}

    def number_of(evidence_id: str) -> int:
        return numbering.setdefault(evidence_id, len(numbering) + 1)

    def label(key: str, fallback: str | None = None) -> str:
        return clean(terminology.label(key, fallback))

    candidates = tuple(_candidate(c, label, number_of) for c in result.candidates)
    klass = registry.get_material_class(result.query_spec.material_class)
    changed = sum(1 for s in result.sensitivity if s.top_changed)
    return View(
        run_id=clean(result.run_id),
        mode=result.mode,
        master_hash=master_hash,
        effective_config_hash=result.effective_config_hash,
        evidence_snapshot_id=result.evidence_snapshot_id,
        rank_list_hash=result.rank_list_hash,
        registry_sha256=result.versions.registry,
        registry_version=result.versions.registry_version,
        package_version=result.versions.package,
        daemon_version=clean(result.versions.daemon_version or "unknown"),
        terminology=clean(terminology.name or terminology.source),
        material_class=clean(klass.title if klass else result.query_spec.material_class),
        interpretation=_interpretation(result, label),
        notes=_notes(result),
        writeup_state=result.writeup_status.state,
        writeup_reason=clean(result.writeup_status.reason or ""),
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
        evidence=_evidence(numbering, known),
        models=tuple(
            clean(f"{m.role}: {m.tag} ({m.kind}, {m.path}) {m.digest_or_unknown}")
            for m in result.versions.models
        ),
        prompts=tuple(
            clean(f"{p.id} {p.version} {p.sha256[:_SHORT_HASH]}") for p in result.versions.prompts
        ),
        timings=tuple((clean(k), f"{v:.3f}") for k, v in sorted(result.timings.items())),
        gaps=tuple(clean(g) for g in result.coverage.gaps),
        spend_used=f"{result.coverage.spend_used:.4g}",
    )


def _fmt(value: float | None) -> str:
    return "" if value is None else f"{value:.4g}"


def _candidate(c: ResultCandidate, label: Label, number_of: NumberOf) -> CandidateView:
    sentence_numbers = tuple(
        tuple(number_of(e) for e in s.evidence_ids) for s in c.rationale_sentences
    )
    properties = tuple(
        PropertyView(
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
        for p in c.properties
    )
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


def _template_rationale(
    c: ResultCandidate, properties: tuple[PropertyView, ...], label: Label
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


def _interpretation(result: MasterResult, label: Label) -> tuple[str, ...]:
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


def _notes(result: MasterResult) -> tuple[str, ...]:
    """The honest notices: what the result could not see, said at every verbosity."""
    notes = ["Database evidence only: no research papers were read."]
    for gap in result.coverage.gaps:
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
    if result.writeup_status.state == "withheld":
        notes.append(
            "The written rationale was withheld because it did not pass validation; "
            "each rationale below is generated from the stored values instead."
        )
    if not result.candidates:
        notes.append("No candidate satisfied the request.")
    return tuple(clean(n) for n in notes)


def _evidence(
    numbering: Mapping[str, int], known: Mapping[str, EvidenceRecord]
) -> tuple[EvidenceView, ...]:
    views: list[EvidenceView] = []
    for evidence_id, number in sorted(numbering.items(), key=lambda kv: kv[1]):
        record = known.get(evidence_id)
        views.append(
            EvidenceView(
                number=number,
                evidence_id=clean(evidence_id),
                known=record is not None,
                provider=clean(record.provider) if record else "",
                database_version=clean(record.database_version or "unknown") if record else "",
                retrieved_at=clean(record.retrieved_at) if record else "",
                source_url=clean(record.source_url) if record else "",
                href=safe_href(record.source_url) if record else None,
            )
        )
    return tuple(views)

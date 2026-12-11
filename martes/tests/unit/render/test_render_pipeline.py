"""C-18 ``render``: the master result and its six renders.

Offline: the evidence, the dossiers and the ranking are built in memory and nothing is fetched.
The checks: order and membership come from the ``RankResult`` only; six renders come from one
master-result hash; HTML is autoescaped and links only ``http``/``https``; truncation and
coverage gaps are shown at every verbosity; a withheld write-up shows the template rationale."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from martes.config.loader import Entry, Snapshot
from martes.contracts import MasterResultV2
from martes.contracts.dossier import Dossier, DossierProperty, HazardEvaluation
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.query_spec import QuerySpec
from martes.contracts.result import MasterResult, ModelVersion, SourceRef, Versions
from martes.contracts.write_up import WriteUpSentence
from martes.evidence import EvidenceSnapshot, compute_snapshot_id
from martes.rank import RankOutcome, RankSettings, rank_outcome
from martes.registry import package_registry
from martes.render import (
    FORMATS,
    STYLES,
    VERBOSITIES,
    RenderInvalid,
    RenderSettings,
    build_master_result,
    load_terminology,
    master_result_hash,
    master_result_json,
    parse_master_result,
    render,
    render_all,
    safe_href,
)
from martes.state import StoredEvidence
from martes.validate import SentenceFailure, WriteUpVerdict

REGISTRY = package_registry()
PROVIDER = "materials_project"
HEX64 = re.compile(r"[0-9a-f]{64}")
# By band gap: slot 1 LiFePO4 (3.6), slot 2 TiO2 (3.1), slot 3 NaFePO4 (2.9); SiO2 (9.0) is cut by
# the hard filter.
ORDER = ["LiFePO4", "TiO2", "NaFePO4"]


class World(NamedTuple):
    snapshot: EvidenceSnapshot
    dossiers: tuple[Dossier, ...]
    spec: QuerySpec
    outcome: RankOutcome
    gap: dict[int, str]


def _row(
    source: str, formula: str, prop: str | None, value: float | None, sg: int
) -> StoredEvidence:
    digest = hashlib.sha256(f"{source}|{prop}|{value}".encode()).hexdigest()
    registered = REGISTRY.get_property(prop) if prop else None
    return StoredEvidence(
        record=EvidenceRecord(
            evidence_id=f"db:{PROVIDER}:{digest[:16]}",
            kind="property" if prop else "composition",
            provider=PROVIDER,
            source_record_id=source,
            formula=formula,
            space_group=sg,
            property=prop,
            value=value,
            unit=registered.unit if registered else None,
            database_version="2026.09.28",
            source_url=f"https://example.org/{source}?a=1&b=2",
            retrieved_at="2026-11-29T10:00:00Z",
            content_hash=digest,
        ),
        fetch_run_id="run1",
        anchor="x",
        body_sha256="c" * 64,
    )


def _hazard(candidate_id: str) -> HazardEvaluation:
    fields: dict[str, Any] = {
        "candidate_id": candidate_id,
        "list_sha256": "a" * 64,
        "mode": "caveat",
        "status": "clear",
        "flags": [],
        "outcome": "none",
    }
    # S-44's record names where the mode came from; the field is added when that step lands.
    if "mode_source" in HazardEvaluation.model_fields:
        fields["mode_source"] = "built_in_default"
    return HazardEvaluation.model_validate(fields)


def _candidate(
    source: str, formula: str, elements: list[str], gap: float, sg: int
) -> tuple[Dossier, list[StoredEvidence]]:
    composition = _row(source, formula, None, None, sg)
    band = _row(source, formula, "band_gap", gap, sg)
    candidate_id = f"cand:{formula}:sg{sg}"
    dossier = Dossier(
        candidate_id=candidate_id,
        formula=formula,
        elements=elements,
        properties=[
            DossierProperty(
                property="band_gap",
                value=gap,
                unit="eV",
                status="observed",
                confidence="medium",
                evidence_ids=[band.record.evidence_id],
            ),
            DossierProperty(
                property="density",
                value=None,
                unit="g/cm^3",
                status="missing",
                confidence="none",
                evidence_ids=[],
            ),
        ],
        caveats=["properties_missing"],
        hazard=_hazard(candidate_id),
        missing_fields=["density"],
        evidence_ids=sorted([composition.record.evidence_id, band.record.evidence_id]),
    )
    return dossier, [composition, band]


def make_world(settings: RankSettings | None = None) -> World:
    parts = [
        _candidate("mp-1", "LiFePO4", ["Li", "Fe", "P", "O"], 3.6, 62),
        _candidate("mp-2", "NaFePO4", ["Na", "Fe", "P", "O"], 2.9, 62),
        _candidate("mp-3", "TiO2", ["Ti", "O"], 3.1, 136),
        _candidate("mp-4", "SiO2", ["Si", "O"], 9.0, 152),
    ]
    dossiers = tuple(d for d, _ in parts)
    rows = [r for _, rs in parts for r in rs]
    version = REGISTRY.registry_version
    snapshot = EvidenceSnapshot(
        compute_snapshot_id([(r.record.evidence_id, r.record.content_hash) for r in rows], version),
        version,
        tuple(rows),
    )
    spec = QuerySpec.model_validate(
        {
            "material_class": "oxide_dielectric",
            "hard_filters": [
                {"kind": "property_range", "property": "band_gap", "maximum": 5.0, "unit": "eV"}
            ],
            "preferences": [
                {
                    "property": "band_gap",
                    "direction": "maximize",
                    "weight": 1.0,
                    "missing_rule": "penalize",
                }
            ],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
    )
    outcome = rank_outcome(spec, snapshot, dossiers, settings)
    by_id = {d.candidate_id: d for d in dossiers}
    gap = {
        c.rank: by_id[c.canonical_id].properties[0].evidence_ids[0] for c in outcome.result.ranked
    }
    return World(snapshot, dossiers, spec, outcome, gap)


WORLD = make_world()
EVIDENCE = {s.record.evidence_id: s.record for s in WORLD.snapshot.records}
# No fixture publication is retracted; ``render`` still requires the set (I-14), so every call
# below passes this one.
RETRACTED: frozenset[str] = frozenset()


def versions() -> Versions:
    return Versions(
        package="0.0.0",
        registry="b" * 64,
        registry_version=REGISTRY.registry_version,
        ontology="absent",
        prompts=[],
        daemon_version=None,
        models=[
            ModelVersion(
                role="martes",
                tag="deepseek-v4.1-flash",
                path="daemon_remote",
                kind="remote",
                remote_model="deepseek-v4.1-flash",
                digest_or_unknown="unknown",
            )
        ],
    )


def sentence(text: str, slot: int, ids: list[str] | None = None) -> WriteUpSentence:
    return WriteUpSentence(text=text, evidence_ids=ids or [WORLD.gap[slot]], candidate_slot=slot)


def validated(*sentences: WriteUpSentence) -> WriteUpVerdict:
    return WriteUpVerdict(sentences=tuple(sentences), failures=())


WITHHELD = WriteUpVerdict.withheld(SentenceFailure(1, "number_unmatched"))
WRITE_UP = validated(
    sentence("Candidate 3 has the narrowest band gap, 2.9 eV.", 3),
    sentence("Candidate 1 has the widest band gap, 3.6 eV.", 1),
    sentence("Candidate 2 sits between them at 3.1 eV.", 2),
)  # deliberately out of order (K-14)


def build(
    verdict: WriteUpVerdict = WRITE_UP,
    *,
    world: World = WORLD,
    gaps: tuple[str, ...] = (),
    dossiers: tuple[Dossier, ...] | None = None,
    outcome: RankOutcome | None = None,
) -> MasterResult:
    return build_master_result(
        run_id="run1",
        query_spec=world.spec,
        effective_config_hash="e" * 64,
        outcome=outcome or world.outcome,
        dossiers=dossiers if dossiers is not None else tuple(reversed(world.dossiers)),
        verdict=verdict,
        sources=[
            SourceRef(provider=PROVIDER, database_version="2026.09.28"),
            SourceRef(provider="optimade_example"),
        ],
        versions=versions(),
        timings={"fetch": 0.5, "rank": 0.01},
        spend_used=1.25,
        gaps=gaps,
    )


def texts(result: MasterResult, verbosity: str = "standard") -> dict[tuple[str, str], str]:
    return render_all(
        result, RenderSettings(verbosity=verbosity), evidence=EVIDENCE, retracted=RETRACTED
    )


# --- order and membership: the RankResult's alone (K-14) --------------------------------------


def test_candidates_and_exclusions_are_the_rank_results_whatever_order_the_inputs_come_in() -> None:
    result = build()
    ranking = WORLD.outcome.result
    assert [c.canonical_id for c in result.candidates] == [c.canonical_id for c in ranking.ranked]
    assert [c.material for c in result.candidates] == ORDER
    assert [c.rank for c in result.candidates] == [1, 2, 3]
    assert result.exclusions == ranking.exclusions and len(result.exclusions) == 1
    assert result.sensitivity == ranking.sensitivity
    assert result.rank_list_hash == ranking.rank_list_hash
    assert result.evidence_snapshot_id == ranking.evidence_snapshot_id
    # The excluded candidate's dossier was given and is not a candidate.
    assert "SiO2" not in [c.material for c in result.candidates]
    shuffled = build(
        dossiers=(WORLD.dossiers[2], WORLD.dossiers[0], WORLD.dossiers[3], WORLD.dossiers[1])
    )
    assert master_result_hash(shuffled) == master_result_hash(result)


def test_an_out_of_order_write_up_still_renders_the_rankers_order() -> None:
    result = build()
    placed = {c.rank: [s.text for s in c.rationale_sentences] for c in result.candidates}
    assert placed[1] == ["Candidate 1 has the widest band gap, 3.6 eV."]
    assert placed[3] == ["Candidate 3 has the narrowest band gap, 2.9 eV."]
    for key, text in texts(result).items():
        positions = [text.index(formula) for formula in ORDER]
        assert positions == sorted(positions), key


def test_a_candidate_with_no_sentence_gets_the_template_rationale_beside_written_ones() -> None:
    result = build(validated(sentence("Candidate 1 has the widest band gap, 3.6 eV.", 1)))
    assert result.writeup_status.state == "validated"
    assert [len(c.rationale_sentences) for c in result.candidates] == [1, 0, 0]
    for _key, text in texts(result).items():
        assert "generated from stored values" in text


# --- coverage and truncation, said honestly ---------------------------------------------------


def test_a_withheld_write_up_has_no_sentences_and_says_why() -> None:
    result = build(WITHHELD)
    assert (
        result.writeup_status.state == "withheld" and result.writeup_status.reason == "validation"
    )
    assert all(not c.rationale_sentences for c in result.candidates)
    for key, text in texts(result).items():
        assert "withheld" in text.lower(), key
        assert "widest band gap" not in text


def test_a_truncated_source_and_every_coverage_gap_are_shown_at_every_verbosity() -> None:
    truncated = make_world(RankSettings(truncated_providers=("materials_project",)))
    assert not truncated.outcome.candidate_set_complete
    result = build(world=truncated, gaps=("fetch_failed_optimade_example",))
    assert result.coverage.gaps == [
        "fetch_failed_optimade_example",
        "truncated_materials_project",
    ]
    assert result.coverage.research == "absent" and result.coverage.status == "database_only"
    for verbosity in VERBOSITIES:
        for key, text in texts(result, verbosity).items():
            lowered = text.lower()
            assert "truncated" in lowered and "materials" in lowered, (verbosity, key)
            assert "no research papers" in lowered, (verbosity, key)
            assert "fetch failed optimade example" in lowered, (verbosity, key)


def test_a_cut_candidate_list_is_a_gap_too() -> None:
    cut = dataclasses.replace(WORLD.outcome, dropped_ranked=3, dropped_exclusions=2)
    assert not cut.candidate_set_complete
    result = build(outcome=cut)
    assert result.coverage.gaps == ["exclusions_list_capped", "ranked_list_capped"]
    for key, text in texts(result, "brief").items():
        assert "list is cut" in text, key


def test_a_complete_candidate_set_reports_no_gap() -> None:
    assert WORLD.outcome.candidate_set_complete
    assert build().coverage.gaps == []


# --- assembly refuses what it cannot place ----------------------------------------------------


def test_assembly_refuses_a_sentence_it_cannot_place() -> None:
    off = WriteUpSentence.model_construct(text="x", evidence_ids=["a"], candidate_slot=9)
    with pytest.raises(RenderInvalid) as unknown:
        build(validated(off))
    assert unknown.value.reason_code == "sentence_slot_unknown"
    none = WriteUpSentence.model_construct(text="x", evidence_ids=["a"], candidate_slot=None)
    with pytest.raises(RenderInvalid) as missing:
        build(validated(none))
    assert missing.value.reason_code == "sentence_slot_missing"
    with pytest.raises(RenderInvalid) as nodossier:
        build(dossiers=WORLD.dossiers[1:])
    assert nodossier.value.reason_code == "candidate_dossier_missing"


# --- one hash, six renders --------------------------------------------------------------------


def test_six_renders_come_from_one_master_result_hash() -> None:
    result = build()
    digest = master_result_hash(result)
    assert HEX64.fullmatch(digest)
    rendered = texts(result)
    assert (
        sorted(rendered) == sorted((s, f) for s in STYLES for f in FORMATS) and len(rendered) == 6
    )
    for key, text in rendered.items():
        assert text.count(digest) == 1, key
    assert len(set(rendered.values())) == 6


def test_the_hash_is_stable_and_follows_the_content() -> None:
    assert master_result_hash(build()) == master_result_hash(build())
    assert master_result_hash(build()) != master_result_hash(build(WITHHELD))


def test_the_master_result_json_round_trips_and_is_labelled() -> None:
    result = build()
    text = master_result_json(result)
    assert text.endswith("\n") and json.loads(text)["contract_id"] == "martes.result/1"
    assert parse_master_result(text) == result
    assert master_result_hash(parse_master_result(text)) == master_result_hash(result)


# The M2 result version: a martes.result/2 document takes its own validate path
# through the parse dispatch, and the refused case widens to martes.result/3 — nothing removed.


def _v2_ingest_result() -> MasterResultV2:
    """One minimal, contract-valid martes.result/2 document (an ingest run's shape)."""
    return MasterResultV2.model_validate(
        {
            "run_id": "run-2026-12-03-0001",
            "mode": "ingest",
            "sources": [{"provider": "crossref"}, {"provider": "unpaywall"}],
            "versions": versions(),
            "coverage": {
                "status": "complete",
                "pending_dois": [
                    {"doi": "10.1234/ingest-me", "state": "inbox_job_created"},
                    {"doi": "10.1234/no-oa-copy", "state": "abstract_only"},
                    {"doi": "10.5678/policy-refused", "state": "gap(acquire_refused_by_policy)"},
                ],
                "gaps": [{"kind": "acquire_refused_by_policy", "count": 1}],
                "spend_used": {
                    "cloud_helpers_usd": 0.0,
                    "search_requests_usd": 0.005,
                    "openalex_usd": 0.0,
                    "total_usd": 0.005,
                },
            },
            "acquisition_rows": [
                {
                    "doi": "10.1234/ingest-me",
                    "state": "inbox_job_created",
                    "doi_verified_by": ["crossref"],
                    "resolver": "unpaywall",
                    "license": "cc-by-4.0",
                    "oa_status": "gold",
                    "sha256": "a" * 64,
                    "byte_length": 12345,
                    "evidence_id": "ev-10-1234-ingest-me",
                    "inbox_job_id": "job-1",
                },
                {
                    "doi": "10.1234/no-oa-copy",
                    "state": "abstract_only",
                    "doi_verified_by": ["crossref"],
                    "oa_status": "closed",
                },
                {
                    "doi": "10.5678/policy-refused",
                    "state": "gap(acquire_refused_by_policy)",
                    "doi_verified_by": ["crossref"],
                },
            ],
        }
    )


def test_a_result_v2_document_round_trips_and_is_labelled() -> None:
    result = _v2_ingest_result()
    text = master_result_json(result)
    assert text.endswith("\n") and json.loads(text)["contract_id"] == "martes.result/2"
    parsed = parse_master_result(text)
    assert parsed == result
    assert master_result_hash(parsed) == master_result_hash(result)


def test_the_parse_dispatch_sends_a_v1_document_to_v1_and_a_v2_document_to_v2() -> None:
    v1_parsed = parse_master_result(master_result_json(build()))
    v2_parsed = parse_master_result(master_result_json(_v2_ingest_result()))
    assert isinstance(v1_parsed, MasterResult) and v1_parsed == build()
    assert isinstance(v2_parsed, MasterResultV2) and v2_parsed == _v2_ingest_result()


@pytest.mark.parametrize(
    "raw",
    [
        "not json ZZSECRETMARKER",
        "[]",
        json.dumps({"contract_id": "martes.result/3"}),
        json.dumps({"contract_id": "martes.result/1", "run_id": "ZZSECRETMARKER"}),
    ],
)
def test_a_master_result_that_does_not_parse_is_refused_without_its_input(raw: str) -> None:
    with pytest.raises(RenderInvalid) as caught:
        parse_master_result(raw)
    assert caught.value.reason_code == "result_invalid"
    assert "ZZSECRETMARKER" not in str(caught.value) + repr(caught.value)
    assert caught.value.__cause__ is None


# --- verbosity, style, terminology: words and sections, never membership ----------------------


def test_verbosity_adds_sections_and_never_candidates() -> None:
    result = build()
    for style in STYLES:
        for fmt in FORMATS:
            lengths = []
            for verbosity in VERBOSITIES:
                text = render(
                    result,
                    RenderSettings(style, fmt, verbosity),
                    evidence=EVIDENCE,
                    retracted=RETRACTED,
                )
                lengths.append(len(text))
                assert all(f in text for f in ORDER), (style, fmt, verbosity)
            assert lengths == sorted(lengths) and len(set(lengths)) == 3, (style, fmt)
    brief = render(
        result, RenderSettings("pi", "terminal", "brief"), evidence=EVIDENCE, retracted=RETRACTED
    )
    assert "widest band gap" not in brief
    full = render(
        result, RenderSettings("pi", "terminal", "full"), evidence=EVIDENCE, retracted=RETRACTED
    )
    assert "widest band gap" in full and "cand:SiO2:sg152" in full


def test_the_styles_differ_and_the_audit_view_prints_the_ids() -> None:
    result = build()
    pi = render(result, RenderSettings("pi", "terminal"), evidence=EVIDENCE, retracted=RETRACTED)
    audit = render(
        result, RenderSettings("audit", "terminal"), evidence=EVIDENCE, retracted=RETRACTED
    )
    assert pi != audit and "AUDIT VIEW" in audit and "CANDIDATE SHORTLIST" in pi
    assert all(i in audit for i in WORLD.gap.values())
    assert WORLD.outcome.result.rank_list_hash in audit
    assert "cites" in audit


def test_a_terminology_map_changes_the_words_and_nothing_else() -> None:
    result = build()
    plain = RenderSettings(terminology=load_terminology("plain_language"))
    for fmt in FORMATS:
        default = render(result, RenderSettings(format=fmt), evidence=EVIDENCE, retracted=RETRACTED)
        mapped = render(
            result,
            RenderSettings(format=fmt, terminology=plain.terminology),
            evidence=EVIDENCE,
            retracted=RETRACTED,
        )
        assert "energy gap between filled and empty electron states" in mapped
        assert "energy gap between filled" not in default and "band gap" in default
        assert "found in a database" in mapped and "found in a database" not in default
        positions = [mapped.index(f) for f in ORDER]
        assert positions == sorted(positions)
        digest = master_result_hash(result)
        assert digest in default and digest in mapped


def test_the_audit_view_labels_every_aspect_with_the_terminology_too() -> None:
    result = build()
    plain = load_terminology("plain_language")
    audit = render(
        result,
        RenderSettings("audit", "md", terminology=plain),
        evidence=EVIDENCE,
        retracted=RETRACTED,
    )
    assert "mass per volume" in audit and "plain\\_language" in audit  # the label, and the map used


def test_a_terminology_label_is_escaped_like_any_other_value(tmp_path: Path) -> None:
    label = "<b>bold</b> [x](https://evil.example) *y* | z"
    path = tmp_path / "terms.json"
    path.write_text(
        json.dumps({"schema": "martes.terminology/1", "terms": {"status.observed": label}}),
        encoding="utf-8",
    )
    terminology = load_terminology(str(path), layer="scientist")
    result = build()
    html = render(
        result,
        RenderSettings("pi", "html", terminology=terminology),
        evidence=EVIDENCE,
        retracted=RETRACTED,
    )
    assert "&lt;b&gt;bold&lt;/b&gt;" in html and "<b>bold" not in html
    md = render(
        result,
        RenderSettings("pi", "md", terminology=terminology),
        evidence=EVIDENCE,
        retracted=RETRACTED,
    )
    assert "[x](https://evil.example)" not in md and "\\[x\\]" in md and "\\|" in md
    terminal = render(
        result, RenderSettings("pi", "terminal", terminology=terminology), retracted=RETRACTED
    )
    assert label in terminal  # plain text: nothing to escape, nothing to execute


def test_settings_come_from_the_effective_configuration() -> None:
    def entry(key: str, value: Any, layer: str = "scientist") -> Entry:
        return Entry(key=key, value=value, layer=layer)

    entries = {
        "output.style": entry("output.style", "audit"),
        "output.format": entry("output.format", "md"),
        "output.verbosity": entry("output.verbosity", "full", "per_query"),
        "output.terminology_map": entry("output.terminology_map", "plain_language", "per_query"),
    }
    snapshot = Snapshot(
        entries=entries,
        layers_present=("package",),
        policy_hash="p" * 64,
        package_policy_hash="q" * 64,
    )
    settings = RenderSettings.from_snapshot(snapshot)
    assert (settings.style, settings.format, settings.verbosity) == ("audit", "md", "full")
    assert settings.terminology.name == "plain_language" and settings.terminology.source == "name"
    unset = dict(
        entries, **{"output.terminology_map": entry("output.terminology_map", None, "package")}
    )
    bare = RenderSettings.from_snapshot(dataclasses.replace(snapshot, entries=unset))
    assert bare.terminology.name is None and bare.terminology.source == "default"


# --- F-39: HTML is autoescaped and links only http and https ----------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.org/a?b=1&c=2", True),
        ("http://example.org/", True),
        ("HTTPS://EXAMPLE.ORG/", True),
        ("javascript:alert(1)", False),
        ("JaVaScRiPt:alert(1)", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ("vbscript:x", False),
        ("file:///etc/passwd", False),
        ("ftp://example.org/x", False),
        ("//example.org/x", False),
        ("/relative", False),
        ("http://", False),
        ("https:///path", False),
        ("https://example.org/ x", False),
        ('https://example.org/"onmouseover="x', False),
        ("https://example.org/<b>", False),
        ("\thttps://example.org/", False),
        ("", False),
        (None, False),
    ],
)
def test_f39_href_scheme_fixtures(url: str | None, expected: bool) -> None:
    assert (safe_href(url) is not None) is expected


def _hostile_evidence(url: str) -> dict[str, EvidenceRecord]:
    """The run's evidence set with every record's link replaced by ``url``. The contract refuses
    such a link, so the records are built around it: the renderer must not trust the contract."""
    return {
        eid: EvidenceRecord.model_construct(**{**rec.model_dump(), "source_url": url})
        for eid, rec in EVIDENCE.items()
    }


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "data:text/html,x", "ftp://example.org/x", "//example.org"]
)
def test_f39_no_active_href_is_ever_emitted_for_a_hostile_link(url: str) -> None:
    result = build()
    hostile = _hostile_evidence(url)
    for style in STYLES:
        page = render(
            result, RenderSettings(style, "html", "full"), evidence=hostile, retracted=RETRACTED
        )
        assert "href=" not in page
        md = render(
            result, RenderSettings(style, "md", "full"), evidence=hostile, retracted=RETRACTED
        )
        assert "](" not in md


def test_f39_an_http_or_https_link_is_the_only_href_and_is_escaped_and_hardened() -> None:
    result = build()
    for style in STYLES:
        page = render(
            result, RenderSettings(style, "html", "full"), evidence=EVIDENCE, retracted=RETRACTED
        )
        hrefs = re.findall(r'href="([^"]*)"', page)
        assert hrefs, style
        assert all(re.match(r"https?://", h) for h in hrefs), hrefs
        assert all("&amp;" in h and "&b=" not in h for h in hrefs)  # the query's & is escaped
        assert 'rel="noopener noreferrer"' in page
        assert "default-src 'none'" in page  # no script, image, frame or connection can load
        md = render(
            result, RenderSettings(style, "md", "full"), evidence=EVIDENCE, retracted=RETRACTED
        )
        assert re.search(r"\]\(https://example\.org/", md)


def test_an_evidence_id_the_render_was_not_given_is_listed_without_a_link() -> None:
    result = build()
    page = render(
        result, RenderSettings("audit", "html", "full"), evidence=None, retracted=RETRACTED
    )
    assert "href=" not in page and "record not in the evidence set" in page
    assert all(i in page for i in WORLD.gap.values())


def _with_sentence(text: str) -> MasterResult:
    return build(validated(sentence(text, 1)))


def test_f39_html_is_autoescaped() -> None:
    nasty = '<script>alert("x")</script> <img src=x onerror=y> & "quoted"'
    result = _with_sentence(nasty)
    for style in STYLES:
        page = render(
            result, RenderSettings(style, "html", "full"), evidence=EVIDENCE, retracted=RETRACTED
        )
        assert "<script" not in page.lower() and "<img" not in page.lower()
        assert "&lt;script&gt;" in page and "&lt;img src=x onerror=y&gt;" in page
        assert "&amp; &#34;quoted&#34;" in page


def test_a_page_carries_one_style_block_and_no_script() -> None:
    page = render(
        build(), RenderSettings("pi", "html", "full"), evidence=EVIDENCE, retracted=RETRACTED
    )
    assert "<script" not in page.lower()
    assert page.count("<style>") == 1


@pytest.mark.parametrize("fmt", ["terminal", "md", "html"])
def test_control_and_bidi_characters_never_reach_the_output(fmt: str) -> None:
    result = _with_sentence("Red \x1b[31mtext\x1b[0m ‮evil‬ and\x07 bell \x00 nul 3.6")
    for style in STYLES:
        text = render(
            result, RenderSettings(style, fmt, "full"), evidence=EVIDENCE, retracted=RETRACTED
        )
        assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]", text)
        assert "text" in text


def test_markdown_in_a_sentence_cannot_make_a_link_or_a_table_break() -> None:
    result = _with_sentence(
        "[click](https://evil.example/x) | a | b | # heading ![i](x) `code` *b*"
    )
    for style in STYLES:
        md = render(
            result, RenderSettings(style, "md", "full"), evidence=EVIDENCE, retracted=RETRACTED
        )
        assert "[click](" not in md and "![i](" not in md and "evil.example" in md
        assert "`code`" not in md and "*b*" not in md
        assert "\\[click\\]" in md


def test_a_longest_sentence_wraps_in_the_terminal_and_breaks_no_render() -> None:
    result = _with_sentence("word " * 199)  # the contract allows 1000 characters
    for style in STYLES:
        for fmt in FORMATS:
            text = render(
                result, RenderSettings(style, fmt, "full"), evidence=EVIDENCE, retracted=RETRACTED
            )
            if fmt == "terminal":
                assert max(len(line) for line in text.splitlines()) < 200


# --- the settings are closed ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("settings", "code"),
    [
        (RenderSettings(style="table"), "style_unknown"),
        (RenderSettings(format="pdf"), "format_unknown"),
        (RenderSettings(verbosity="loud"), "verbosity_unknown"),
    ],
)
def test_an_unknown_style_format_or_verbosity_is_refused_with_a_fixed_code(
    settings: RenderSettings, code: str
) -> None:
    with pytest.raises(RenderInvalid) as caught:
        render(build(), settings, retracted=RETRACTED)
    assert caught.value.reason_code == code


def test_only_a_master_result_renders_and_codes_are_closed() -> None:
    with pytest.raises(RenderInvalid) as caught:
        render({"candidates": []}, RenderSettings(), retracted=RETRACTED)  # type: ignore[arg-type]
    assert caught.value.reason_code == "result_invalid"
    with pytest.raises(ValueError, match="unknown render reason code"):
        RenderInvalid("nope")


def test_a_result_with_no_candidate_says_so() -> None:
    empty = make_world()
    nothing = dataclasses.replace(
        empty.outcome,
        result=empty.outcome.result.model_copy(update={"ranked": [], "exclusions": []}),
    )
    result = build(WITHHELD, outcome=nothing)
    assert result.candidates == []
    for key, text in texts(result).items():
        assert "No candidate satisfied the request" in text, key


def test_the_stage_span_carries_only_the_stage_name(monkeypatch: pytest.MonkeyPatch) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("martes")
    monkeypatch.setattr(trace, "get_tracer", lambda *_a, **_k: tracer)
    render(build(), RenderSettings(), retracted=RETRACTED)
    finished = exporter.get_finished_spans()
    assert [s.name for s in finished] == ["render_result"]
    assert dict(finished[0].attributes or {}) == {"stage": "render"}


# The twelve renders of the ``martes.result/1`` fixture above (every style and format, at the
# two verbosities that differ), hashed before an ``ask`` report's wording changed. A result that
# is not an ``ask`` result has no reason to print differently; a change to any entry means it
# does.
RESULT_V1_GOLDEN: dict[tuple[str, str, str], str] = {
    ("audit", "html", "standard"): (
        "7fb20b79c9881e3f0eb8f7a759ca1e511f6ce15a5528660e690d4a6847fb9ca2"
    ),
    ("audit", "md", "standard"): (
        "e816ecacc9461ab1d38c585bf29fb66a928b268f2d7c46e3066e60997de88d4e"
    ),
    ("audit", "terminal", "standard"): (
        "0e78ee9e72e9e0a1bc8e9b95c19b9ca715f4d0b40ae1d9f1eaf83ac497ed9552"
    ),
    ("pi", "html", "standard"): (
        "4639e7872818b239a4ec5bf64c526349fc5f6540242185537bbfe28ea9306a4b"
    ),
    ("pi", "md", "standard"): ("166d19653efcc4f214761969f826acea09b43673b89acb22a7bfbc9f912983fe"),
    ("pi", "terminal", "standard"): (
        "e4abff0cbf33904d664c9b113727cc35205c37db554db308913b211a5255c334"
    ),
    ("audit", "html", "full"): ("9ab0aa48fcfb1029352152b9bbfdbceb5a6802571c8ee2c8b728a3449c411cdf"),
    ("audit", "md", "full"): ("7ba4672dcd4ffd1f85a5ef68841bc3a84f837d13c435de579f7b90239174ba1f"),
    ("audit", "terminal", "full"): (
        "fabe1776625beb728850b03ea3b299b6abd161e1dda3c529fb18fe1f36cbf719"
    ),
    ("pi", "html", "full"): ("5b47f783fbb8dc807cac7f7e6346c337c96f58b7e497b6575cfbf3877a15e61d"),
    ("pi", "md", "full"): ("af85a1049c255cf9727b9f9cc529d85781e0d87b5475a43afbe3491b8c0d4f85"),
    ("pi", "terminal", "full"): (
        "68d24d5a2c11547610ad931edb8eb8325dd6b8d286401313a24fadbce85b1294"
    ),
}


def test_a_result_v1_renders_byte_for_byte_as_before_the_ask_wording_changed() -> None:
    result = build()
    rendered = {
        (style, fmt, verbosity): hashlib.sha256(
            render(
                result,
                RenderSettings(style=style, format=fmt, verbosity=verbosity),
                evidence=EVIDENCE,
                retracted=RETRACTED,
            ).encode("utf-8")
        ).hexdigest()
        for verbosity in ("standard", "full")
        for style in STYLES
        for fmt in FORMATS
    }
    assert rendered == RESULT_V1_GOLDEN

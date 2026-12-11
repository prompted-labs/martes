"""BLR: a ``martes.result/3`` renders in every shipped format.

The checks are the step's three criteria, each written to redden if the behaviour is wrong:

* every style-by-format render of a synthetic ``result/3`` is non-empty and carries a marker
  from every section the step names (answer, coverage, window, the scope sentence, ``gaps[]``,
  the DOI outcomes, the render options);
* a cited publication whose id is in ``retracted`` raises the flag **and** the banner, and the
  same result rendered with an empty set carries neither (the control half);
* a control-sequence fixture (an OSC-8 hyperlink, ``ESC[2J`` and a lone ``ESC``) comes out with
  no escape sequence or control character in any format, and HTML markup is escaped.

Offline: the result is built in memory; nothing is fetched or read.
"""

from __future__ import annotations

import json
import re

import pytest

from martes.contracts.answer import AnswerSentence
from martes.contracts.coverage import Coverage, CoverageDoi, CoverageGap, CoverageWindow, SpendUsed
from martes.contracts.dossier import HazardEvaluation
from martes.contracts.query_spec import QuerySpecV2
from martes.contracts.result import ModelVersion, SourceRef, WriteupStatus
from martes.contracts.result_v3 import (
    AnswerOutcome,
    MasterResultV3,
    RenderOptions,
    ResultCandidateV3,
    TerminologyRef,
    VersionsV3,
)
from martes.graph.iri import publication_id_for_doi
from martes.registry import package_registry
from martes.render import (
    FORMATS,
    STYLES,
    RenderSettings,
    master_result_hash,
    master_result_json,
    parse_master_result,
    render,
    render_all,
)

REGISTRY = package_registry()
DOI = "10.1234/retracted.example"
PUBLICATION = publication_id_for_doi(DOI)
CANDIDATE = "cand:LiFePO4:sg62"
EVIDENCE = "db:materials_project:0123456789abcdef"
WINDOW_MEMBER = "cand:LiFePO4:sg62"
MATERIAL = "LiFePO4"
CONTROL_SEQUENCES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
BANNER_MARK = "RETRACTION NOTICE"
FLAG_MARK = "RETRACTED"
EVERY_FORMAT = [(style, fmt) for style in STYLES for fmt in FORMATS]


def _hazard(candidate_id: str) -> HazardEvaluation:
    return HazardEvaluation.model_validate(
        {
            "candidate_id": candidate_id,
            "list_sha256": "a" * 64,
            "mode": "caveat",
            "mode_source": "built_in_default",
            "status": "clear",
            "flags": [],
            "outcome": "none",
        }
    )


def _candidate(text: str = "A stable cathode with a 3.6 eV gap.") -> ResultCandidateV3:
    return ResultCandidateV3.model_validate(
        {
            "rank": 1,
            "front": 1,
            "canonical_id": CANDIDATE,
            "completeness": "complete",
            "material": MATERIAL,
            "properties": [
                {
                    "property_id": "band_gap",
                    "status": "observed",
                    "ranking_value": {
                        "value": 3.6,
                        "unit": "eV",
                        "source": "mp",
                        "evidence_ids": [EVIDENCE],
                    },
                    "observations": [],
                    "agreement": "db_only",
                }
            ],
            "caveats": [],
            "missing_fields": [],
            "hazard": _hazard(CANDIDATE),
            "rationale_sentences": [
                {"text": text, "evidence_ids": [EVIDENCE], "candidate_slot": 1}
            ],
        }
    )


def _versions() -> VersionsV3:
    return VersionsV3.model_validate(
        {
            "package": "0.0.0",
            "registry": "b" * 64,
            "registry_version": REGISTRY.registry_version,
            "ontology": "absent",
            "prompts": [],
            "daemon_version": None,
            "models": [
                ModelVersion(
                    role="martes",
                    tag="deepseek-v4.1-flash",
                    path="daemon_remote",
                    kind="remote",
                    remote_model="deepseek-v4.1-flash",
                    digest_or_unknown="unknown",
                )
            ],
            "profiles": [],
            "fusion_policy_sha": "c" * 64,
            "splitter": "martes.splitter/1",
            "binding_matcher": "martes.binding_matcher/1",
            "templates": [],
        }
    )


def _coverage(*, dois: tuple[CoverageDoi, ...] | None = None, gap: bool = True) -> Coverage:
    return Coverage(
        status="incomplete" if gap else "complete",
        window=CoverageWindow(size=1, members=[WINDOW_MEMBER]),
        rounds=1,
        per_property_summary=[],
        gaps=(
            [CoverageGap(kind="source_unavailable", source="optimade", provider_id="openalex")]
            if gap
            else []
        ),
        dois=list(dois) if dois is not None else [CoverageDoi(doi=DOI, state="published")],
        spend_used=SpendUsed(
            martes_usd=0.0,
            helpers_usd=0.5,
            ingestion_usd=0.0,
            search_usd=0.25,
            openalex_usd=0.0,
            total_usd=0.75,
        ),
    )


def _render_options(*, style: str = "pi", fmt: str = "terminal") -> RenderOptions:
    return RenderOptions.model_validate(
        {
            "style": style,
            "format": fmt,
            "verbosity": "standard",
            "terminology": TerminologyRef(),
        }
    )


def _triage_spec() -> QuerySpecV2:
    return QuerySpecV2.model_validate(
        {
            "material_class": "oxide_dielectric",
            "hard_filters": [],
            "preferences": [],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
    )


def _ask_spec() -> QuerySpecV2:
    return QuerySpecV2.model_validate(
        {
            "material_class": "oxide_dielectric",
            "hard_filters": [],
            "preferences": [],
            "fuzzy_defaults": [],
            "mode": "ask",
            "ask_targets": [
                {
                    "selector": {"kind": "formula", "formula": MATERIAL},
                    "property_id": "band_gap",
                }
            ],
            "answer_kind": "value",
        }
    )


def _result(
    *,
    text: str = "A stable cathode with a 3.6 eV gap.",
    dois: tuple[CoverageDoi, ...] | None = None,
    gap: bool = True,
) -> MasterResultV3:
    return MasterResultV3(
        run_id="run-v3-1",
        mode="triage",
        query_spec=_triage_spec(),
        effective_config_hash="e" * 64,
        evidence_snapshot_id="f" * 64,
        published_set_id="1" * 64,
        rank_list_hash="2" * 64,
        sources=[SourceRef(provider="materials_project", database_version="2026.09.28")],
        candidates=[_candidate(text)],
        exclusions=[],
        sensitivity=[],
        writeup_status=WriteupStatus(state="validated"),
        answer=None,
        coverage=_coverage(dois=dois, gap=gap),
        render_options=_render_options(),
        versions=_versions(),
        timings={"render": 0.01},
    )


def _ask_result(*, text: str = "The band gap of LiFePO4 is 3.6 eV.") -> MasterResultV3:
    return MasterResultV3(
        run_id="run-v3-ask-1",
        mode="ask",
        query_spec=_ask_spec(),
        effective_config_hash="e" * 64,
        evidence_snapshot_id="f" * 64,
        published_set_id="1" * 64,
        rank_list_hash=None,
        sources=[SourceRef(provider="materials_project", database_version="2026.09.28")],
        candidates=None,
        exclusions=[],
        sensitivity=[],
        writeup_status=None,
        answer=AnswerOutcome(
            status="validated",
            sentences=[AnswerSentence(text=text, evidence_ids=[EVIDENCE])],
            sufficiency="sufficient",
        ),
        coverage=_coverage(gap=False),
        render_options=_render_options(),
        versions=_versions(),
        timings={"answer": 0.02},
    )


def _render(result: MasterResultV3, style: str, fmt: str, retracted: frozenset[str]) -> str:
    return render(
        result,
        RenderSettings(style=style, format=fmt, verbosity="standard"),
        retracted=retracted,
    )


# --- criterion 1: every shipped format renders, every section survives -----------------------


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_a_triage_result_v3_renders_in_every_shipped_format(style: str, fmt: str) -> None:
    text = _render(_result(), style, fmt, frozenset())
    assert text.strip(), (style, fmt)
    for marker in (
        "Coverage",
        "Research ran for window subjects only",
        WINDOW_MEMBER,
        "source unavailable (optimade",
        DOI,
        "Render options",
        MATERIAL,
    ):
        assert marker in text, (style, fmt, marker)


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_an_ask_result_v3_renders_its_answer_in_every_shipped_format(style: str, fmt: str) -> None:
    text = _render(_ask_result(), style, fmt, frozenset())
    assert text.strip(), (style, fmt)
    for marker in ("Answer", "validated", "sufficient", "The band gap of LiFePO4 is 3.6 eV."):
        assert marker in text, (style, fmt, marker)


def test_render_all_returns_the_six_style_by_format_renders_of_one_hash() -> None:
    result = _result()
    rendered = render_all(result, RenderSettings(), retracted=frozenset())
    assert sorted(rendered) == sorted(EVERY_FORMAT) and len(rendered) == 6
    digest = master_result_hash(result)
    for key, text in rendered.items():
        assert text.count(digest) == 1, key


# --- criterion 2: a cited retracted publication is flagged, and the control is clean --------
#
# Both halves go through the public ``render`` (``_render`` below calls it), so this pair also
# proves the set *arrives*: if ``render`` stops forwarding ``retracted`` to ``build_view``, the
# flagged half reddens. The empty-set half proves the flag is a filter on the set, not a
# constant.


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_a_retracted_citation_shows_the_flag_and_the_banner(style: str, fmt: str) -> None:
    flagged = _render(_result(), style, fmt, frozenset({PUBLICATION}))
    assert BANNER_MARK in flagged and FLAG_MARK in flagged, (style, fmt)
    # The falsifier: the same result with no retraction must carry neither marker.
    clean = _render(_result(), style, fmt, frozenset())
    assert BANNER_MARK not in clean and FLAG_MARK not in clean, (style, fmt)


def test_a_retraction_of_another_publication_does_not_flag_this_one() -> None:
    other = publication_id_for_doi("10.9999/another.example")
    text = _render(_result(), "audit", "terminal", frozenset({other}))
    assert BANNER_MARK not in text and FLAG_MARK not in text


# --- criterion 3: control sequences stripped, HTML escaped -----------------------------------


NASTY = (
    "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\ "
    "\x1b[2J lone \x1b <script>alert(1)</script>"
)


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_control_sequences_never_reach_any_format(style: str, fmt: str) -> None:
    text = _render(_result(text=NASTY), style, fmt, frozenset())
    assert CONTROL_SEQUENCES.search(text) is None, (style, fmt)
    # The words survive; only the controls and the HTML markup do not.
    assert "alert(1)" in text, (style, fmt)
    if fmt == "html":
        assert "<script" not in text.lower(), style
        assert "&lt;script&gt;" in text, style
    elif fmt == "md":
        assert "\\<script\\>" in text, style


def test_an_answer_sentence_with_control_sequences_is_cleaned_too() -> None:
    text = _render(_ask_result(text=NASTY), "audit", "terminal", frozenset())
    assert CONTROL_SEQUENCES.search(text) is None


# --- the assembly dispatch (``assemble.py``) --------------------------------------------------


def test_a_result_v3_document_round_trips_and_is_labelled() -> None:
    result = _result()
    text = master_result_json(result)
    document = json.loads(text)
    assert document["contract_id"] == "martes.result/3"
    parsed = parse_master_result(text)
    assert isinstance(parsed, MasterResultV3) and parsed == result
    assert master_result_hash(parsed) == master_result_hash(result)

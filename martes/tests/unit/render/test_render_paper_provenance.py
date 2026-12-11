"""A cited paper claim shows where it came from, in the audit view and the scientist view.

A ``clm_`` or ``val_`` evidence item is a ``PaperEvidence``. Each field the views print for it
is already on the item, so the render path reads nothing new:

* the audit view prints the DOI, page, publication id, ``retrieved_via``, span id and the
  **full** sentence hash, and one fixed note about the publish gate;
* the scientist view prints the DOI and the page;
* neither prints claim text, and neither prints a per-item verification outcome (the item
  does not carry one, so a value there would be a constant presented as a reading).

The checks are written to redden if a field, the note or the paper branch is missing: each
asserts the exact label-and-value pair, and the golden table pins the rendering of a result
with no paper item so the paper branch cannot change what a database citation looks like.

Offline: results are built in memory; nothing is fetched or read.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping

import pytest

from martes.contracts.answer import AnswerSentence
from martes.contracts.coverage import Coverage, CoverageWindow, SpendUsed
from martes.contracts.dossier import HazardEvaluation
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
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
from martes.render import FORMATS, STYLES, RenderSettings, render
from martes.render.view import PAPER_GATE_NOTE

REGISTRY = package_registry()
MATERIAL = "LiFePO4"
CANDIDATE = "cand:LiFePO4:sg62"
DB_ID = "db:materials_project:0123456789abcdef"
UNKNOWN_DB_ID = "db:materials_project:ffffffffffffffff"
CLAIM_ID = "clm_" + "a1" * 16
VALUE_ID = "val_" + "b2" * 16
DOI = "10.1234/paper.example"
OTHER_DOI = "10.5678/second.example"
PAGE = 7
OTHER_PAGE = 12
SENTENCE_HASH = hashlib.sha256(b"the claim sentence").hexdigest()
OTHER_SENTENCE_HASH = hashlib.sha256(b"the value sentence").hexdigest()
SPAN_ID = "spn_" + "c3" * 16
OTHER_SPAN_ID = "spn_" + "d4" * 16
EVERY_FORMAT = [(style, fmt) for style in STYLES for fmt in FORMATS]
VERBOSITIES = ("brief", "standard", "full")
CONTROL_SEQUENCES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
# The fixed note is the same constant in every run.
EXPECTED_NOTE = (
    "Paper claims are published only after the source-verification gate; "
    "this report does not repeat that check."
)
# One DOI that passes the DOI contract (no whitespace) and carries every hostile shape.
HOSTILE_DOI = "10.1234/ab\x1b[2Jcd\x9b2Jef\u202eev\x00<script>alert(1)</script>&\"'"
HOSTILE_TEXT = HOSTILE_DOI


# --- fixtures --------------------------------------------------------------------------------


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


def _candidate() -> ResultCandidateV3:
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
                        "evidence_ids": [DB_ID],
                    },
                    "observations": [],
                    "agreement": "db_only",
                }
            ],
            "caveats": [],
            "missing_fields": [],
            "hazard": _hazard(CANDIDATE),
            "rationale_sentences": [
                {
                    "text": "A stable cathode with a 3.6 eV gap.",
                    "evidence_ids": [DB_ID],
                    "candidate_slot": 1,
                }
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


def _coverage() -> Coverage:
    return Coverage(
        status="complete",
        window=CoverageWindow(size=1, members=[CANDIDATE]),
        rounds=1,
        per_property_summary=[],
        gaps=[],
        dois=[],
        spend_used=SpendUsed(
            martes_usd=0.0,
            helpers_usd=0.5,
            ingestion_usd=0.0,
            search_usd=0.25,
            openalex_usd=0.0,
            total_usd=0.75,
        ),
    )


def _options() -> RenderOptions:
    return RenderOptions.model_validate(
        {
            "style": "pi",
            "format": "terminal",
            "verbosity": "standard",
            "terminology": TerminologyRef(),
        }
    )


def _spec(mode: str) -> QuerySpecV2:
    document: dict[str, object] = {
        "material_class": "oxide_dielectric",
        "hard_filters": [],
        "preferences": [],
        "fuzzy_defaults": [],
        "mode": mode,
    }
    if mode == "ask":
        document["ask_targets"] = [
            {"selector": {"kind": "formula", "formula": MATERIAL}, "property_id": "band_gap"}
        ]
        document["answer_kind"] = "value"
    return QuerySpecV2.model_validate(document)


def _triage_result() -> MasterResultV3:
    """A triage result that cites database evidence only."""
    return MasterResultV3(
        run_id="run-paper-triage",
        mode="triage",
        query_spec=_spec("triage"),
        effective_config_hash="e" * 64,
        evidence_snapshot_id="f" * 64,
        published_set_id="1" * 64,
        rank_list_hash="2" * 64,
        sources=[SourceRef(provider="materials_project", database_version="2026.09.28")],
        candidates=[_candidate()],
        exclusions=[],
        sensitivity=[],
        writeup_status=WriteupStatus(state="validated"),
        answer=None,
        coverage=_coverage(),
        render_options=_options(),
        versions=_versions(),
        timings={"render": 0.01},
    )


def _ask_result(*sentences: tuple[str, list[str]]) -> MasterResultV3:
    """An ``ask`` result whose answer sentences cite the given ids."""
    return MasterResultV3(
        run_id="run-paper-ask",
        mode="ask",
        query_spec=_spec("ask"),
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
            sentences=[AnswerSentence(text=text, evidence_ids=ids) for text, ids in sentences],
            sufficiency="sufficient",
        ),
        coverage=_coverage(),
        render_options=_options(),
        versions=_versions(),
        timings={"answer": 0.02},
    )


def _database_only_ask() -> MasterResultV3:
    return _ask_result(
        ("The band gap of LiFePO4 is 3.6 eV.", [DB_ID]),
        ("Another source is not in this render's evidence set.", [UNKNOWN_DB_ID]),
    )


def _paper_ask() -> MasterResultV3:
    return _ask_result(
        ("The gap is reported as a wide-gap insulator.", [CLAIM_ID]),
        ("The reported gap is 3.2 eV.", [VALUE_ID, DB_ID]),
    )


def _db_record() -> EvidenceRecord:
    digest = hashlib.sha256(b"db-record").hexdigest()
    return EvidenceRecord(
        evidence_id=DB_ID,
        kind="property",
        provider="materials_project",
        source_record_id="mp-19017",
        formula=MATERIAL,
        space_group=62,
        property="band_gap",
        value=3.6,
        unit="eV",
        database_version="2026.09.28",
        source_url="https://example.org/mp-19017?a=1&b=2",
        retrieved_at="2026-11-29T10:00:00Z",
        content_hash=digest,
    )


def _paper_fields(**over: object) -> dict[str, object]:
    fields: dict[str, object] = {
        "evidence_id": CLAIM_ID,
        "kind": "claim",
        "publication_id": publication_id_for_doi(DOI),
        "doi": DOI,
        "page": PAGE,
        "span_id": SPAN_ID,
        "sentence_hash": SENTENCE_HASH,
        "material_entity_id": "mat_" + "e5" * 16,
        "reduced_key": "Fe1|Li1|O4|P1",
        "match_class": "exact_unique",
        "property_id": "band_gap",
        "retrieved_via": "graph",
        "ingested_this_run": False,
        "content_hash": hashlib.sha256(b"claim-item").hexdigest(),
    }
    fields.update(over)
    return fields


def _claim_item(**over: object) -> PaperEvidence:
    return PaperEvidence.model_validate(_paper_fields(**over))


def _value_item() -> PaperEvidence:
    return PaperEvidence.model_validate(
        _paper_fields(
            evidence_id=VALUE_ID,
            kind="value",
            doi=OTHER_DOI,
            publication_id=publication_id_for_doi(OTHER_DOI),
            page=OTHER_PAGE,
            span_id=OTHER_SPAN_ID,
            sentence_hash=OTHER_SENTENCE_HASH,
            retrieved_via="both",
            value=3.2,
            unit="eV",
            content_hash=hashlib.sha256(b"value-item").hexdigest(),
        )
    )


def _evidence(*papers: PaperEvidence) -> dict[str, EvidenceRecord | PaperEvidence]:
    items: dict[str, EvidenceRecord | PaperEvidence] = {DB_ID: _db_record()}
    items.update({paper.evidence_id: paper for paper in papers})
    return items


def _render(
    result: MasterResultV3,
    style: str,
    fmt: str,
    evidence: Mapping[str, EvidenceRecord | PaperEvidence] | None,
    *,
    verbosity: str = "standard",
    retracted: frozenset[str] = frozenset(),
) -> str:
    return render(
        result,
        RenderSettings(style=style, format=fmt, verbosity=verbosity),
        evidence=evidence,
        retracted=retracted,
    )


def _plain(text: str, fmt: str) -> str:
    """``text`` with the Markdown escape backslashes removed, so ids read as they are stored."""
    return text.replace("\\", "") if fmt == "md" else text


def _flat(text: str) -> str:
    return " ".join(text.split())


# --- the paper branch: every pair renders, and no field is blank ------------------------------


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_a_result_citing_a_paper_claim_renders_in_every_style_and_format(
    style: str, fmt: str
) -> None:
    text = _render(_paper_ask(), style, fmt, _evidence(_claim_item(), _value_item()))
    plain = _plain(text, fmt)
    assert text.strip(), (style, fmt)
    assert CLAIM_ID in plain and VALUE_ID in plain, (style, fmt)
    assert DOI in plain and OTHER_DOI in plain, (style, fmt)


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_a_paper_item_renders_no_blank_or_none_field(style: str, fmt: str) -> None:
    text = _render(_paper_ask(), style, fmt, _evidence(_claim_item(), _value_item()))
    assert "None" not in text, (style, fmt)
    # The database branch prints "<provider> <version>, retrieved <time>"; a paper item that
    # fell into it would print the words with nothing after them.
    assert re.search(r"retrieved\s*(?:[;,.<]|$)", text, re.MULTILINE) is None, (style, fmt)
    visible = re.sub(r"<[^>]+>", "", re.sub(r"(?s)<style>.*?</style>", "", text))
    labelled = re.compile(
        r"(?:DOI|page|publication|span|sentence hash|retrieved via)[ \t]*(?:[;,]|$)", re.MULTILINE
    )
    assert labelled.search(visible) is None, (style, fmt)


# --- the audit view: six fields per paper item ----------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_audit_view_prints_every_provenance_field_of_a_cited_claim(fmt: str) -> None:
    text = _plain(_render(_paper_ask(), "audit", fmt, _evidence(_claim_item())), fmt)
    for expected in (
        f"DOI {DOI}",
        f"page {PAGE}",
        f"publication {publication_id_for_doi(DOI)}",
        "retrieved via graph",
        f"span {SPAN_ID}",
        f"sentence hash {SENTENCE_HASH}",
    ):
        assert expected in _flat(re.sub(r"<[^>]+>", "", text)), (fmt, expected)


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_value_item_prints_the_same_fields_as_a_claim_item(fmt: str) -> None:
    text = _plain(_render(_paper_ask(), "audit", fmt, _evidence(_value_item())), fmt)
    flat = _flat(re.sub(r"<[^>]+>", "", text))
    for expected in (
        f"DOI {OTHER_DOI}",
        f"page {OTHER_PAGE}",
        f"publication {publication_id_for_doi(OTHER_DOI)}",
        "retrieved via both",
        f"span {OTHER_SPAN_ID}",
        f"sentence hash {OTHER_SENTENCE_HASH}",
    ):
        assert expected in flat, (fmt, expected)


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_sentence_hash_is_printed_whole_and_each_item_prints_its_own(fmt: str) -> None:
    text = _plain(_render(_paper_ask(), "audit", fmt, _evidence(_claim_item(), _value_item())), fmt)
    assert len(SENTENCE_HASH) == 64
    assert SENTENCE_HASH in text and OTHER_SENTENCE_HASH in text
    # A short form would be a prefix of the hash followed by something that is not hex.
    for digest in (SENTENCE_HASH, OTHER_SENTENCE_HASH):
        assert re.search(rf"(?<![0-9a-f]){digest[:12]}(?![0-9a-f])", text) is None


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_audit_view_keeps_the_database_line_for_a_database_citation(fmt: str) -> None:
    text = _plain(_render(_paper_ask(), "audit", fmt, _evidence(_claim_item(), _value_item())), fmt)
    assert "materials_project 2026.09.28" in text
    assert "retrieved 2026-11-29T10:00:00Z" in text


# --- the scientist view: DOI and page only -----------------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_scientist_view_prints_doi_and_page_for_a_cited_paper_item(fmt: str) -> None:
    text = _plain(_render(_paper_ask(), "pi", fmt, _evidence(_claim_item(), _value_item())), fmt)
    flat = _flat(re.sub(r"<[^>]+>", "", text))
    for expected in (f"DOI {DOI}", f"page {PAGE}", f"DOI {OTHER_DOI}", f"page {OTHER_PAGE}"):
        assert expected in flat, (fmt, expected)


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_scientist_view_leaves_the_audit_fields_out(fmt: str) -> None:
    text = _render(_paper_ask(), "pi", fmt, _evidence(_claim_item(), _value_item()))
    plain = _plain(text, fmt)
    for absent in (
        SENTENCE_HASH,
        OTHER_SENTENCE_HASH,
        SPAN_ID,
        OTHER_SPAN_ID,
        publication_id_for_doi(DOI),
        "retrieved via",
        EXPECTED_NOTE,
    ):
        assert absent not in plain, (fmt, absent)


# --- nothing that is not on the item, and nothing that reads as a verdict --------------------


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_no_view_prints_the_statement_hash_or_a_per_item_verification_outcome(
    style: str, fmt: str
) -> None:
    statement = hashlib.sha256(b"claim text that must not be printed").hexdigest()
    item = _claim_item(statement_sha256=statement)
    text = _render(_paper_ask(), style, fmt, _evidence(item, _value_item()))
    assert statement not in text and "statement_sha256" not in text, (style, fmt)
    assert not re.search(r"verification (?:outcome|result)|verified:", text, re.IGNORECASE), (
        style,
        fmt,
    )


# --- the fixed note -------------------------------------------------------------------------


def test_the_fixed_note_is_the_published_constant() -> None:
    assert PAPER_GATE_NOTE == EXPECTED_NOTE


@pytest.mark.parametrize("verbosity", VERBOSITIES)
@pytest.mark.parametrize("fmt", FORMATS)
def test_the_audit_view_prints_the_note_once_when_a_paper_item_is_cited(
    fmt: str, verbosity: str
) -> None:
    text = _render(
        _paper_ask(), "audit", fmt, _evidence(_claim_item(), _value_item()), verbosity=verbosity
    )
    assert _flat(_plain(text, fmt)).count(EXPECTED_NOTE) == 1, (fmt, verbosity)


@pytest.mark.parametrize("verbosity", VERBOSITIES)
@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_the_note_never_appears_when_no_paper_item_is_cited(
    style: str, fmt: str, verbosity: str
) -> None:
    for result in (_database_only_ask(), _triage_result()):
        text = _render(result, style, fmt, _evidence(_claim_item()), verbosity=verbosity)
        assert "source-verification gate" not in _flat(text), (style, fmt, verbosity)


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_note_claims_only_the_publish_gate_and_no_per_item_reading(fmt: str) -> None:
    text = _flat(_plain(_render(_paper_ask(), "audit", fmt, _evidence(_claim_item())), fmt))
    start = text.index("Paper claims are published")
    note = text[start : start + len(EXPECTED_NOTE)]
    assert note == EXPECTED_NOTE
    assert "verified" not in note and "correct" not in note and "true" not in note


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_cited_id_missing_from_the_evidence_set_is_listed_without_paper_fields(
    fmt: str,
) -> None:
    text = _plain(_render(_paper_ask(), "audit", fmt, None), fmt)
    assert CLAIM_ID in text and "record not in the evidence set" in text
    assert "DOI" not in text.replace("DOI outcomes", "")
    assert "source-verification gate" not in _flat(text)


# --- retraction stays read from the retraction table -------------------------------------------


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_a_cited_paper_item_whose_publication_is_retracted_raises_the_banner(
    style: str, fmt: str
) -> None:
    retracted = frozenset({publication_id_for_doi(DOI)})
    evidence = _evidence(_claim_item(), _value_item())
    flagged = _render(_paper_ask(), style, fmt, evidence, retracted=retracted)
    control = _render(_paper_ask(), style, fmt, evidence)
    assert "RETRACTION NOTICE" in flagged, (style, fmt)
    assert "RETRACTION NOTICE" not in control, (style, fmt)


# --- hostile content ---------------------------------------------------------------------------


def _hostile_constructed() -> PaperEvidence:
    """An item changed after validation (``model_copy`` does not validate), so every printed
    field carries hostile text. A reader that trusted a validated item would print it; the view
    must clean it anyway."""
    return _claim_item().model_copy(
        update={
            "doi": HOSTILE_DOI,
            "publication_id": HOSTILE_TEXT,
            "span_id": HOSTILE_TEXT,
            "sentence_hash": HOSTILE_TEXT,
            "retrieved_via": HOSTILE_TEXT,
        }
    )


def _assert_hostile_text_is_neutralised(text: str, style: str, fmt: str) -> None:
    assert CONTROL_SEQUENCES.search(text) is None, (style, fmt)
    # The words survive; the controls and the markup do not.
    assert "alert(1)" in text, (style, fmt)
    if fmt == "html":
        assert "<script" not in text.lower(), (style, fmt)
        assert "&lt;script&gt;" in text, (style, fmt)
    elif fmt == "md":
        assert "\\<script\\>" in text, (style, fmt)


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_a_hostile_doi_on_a_valid_item_is_cleaned_in_every_output(style: str, fmt: str) -> None:
    item = _claim_item(doi=HOSTILE_DOI)
    assert item.doi == HOSTILE_DOI  # the DOI contract admits it, so the render must clean it
    text = _render(_paper_ask(), style, fmt, _evidence(item, _value_item()))
    _assert_hostile_text_is_neutralised(text, style, fmt)


@pytest.mark.parametrize(("style", "fmt"), EVERY_FORMAT)
def test_hostile_text_in_every_printed_paper_field_is_cleaned_in_every_output(
    style: str, fmt: str
) -> None:
    text = _render(_paper_ask(), style, fmt, _evidence(_hostile_constructed(), _value_item()))
    _assert_hostile_text_is_neutralised(text, style, fmt)


# --- a result with no paper item renders as it did before the paper branch ----------------------

# sha256 of each render (standard and full verbosity) of the two database-only results above.
# The ``triage`` entries were captured from the renderer before the paper branch existed and are
# unchanged. The ``ask`` entries differ from that capture in one place only: the evidence list.
# The renderer used to number an answer's citations after it had built the list, so an ``ask``
# result listed no evidence at all ("Evidence cited (0)" under citations ``[1]``, ``[2]``); the
# list now holds the ids the answer cites, and nothing else on the page moved. A change to any
# entry means a database citation or another section now prints differently.
#
# The ``ask`` entries were captured again when an ``ask`` report stopped saying research ran. The
# only lines that moved: the scientist view's first heading ("Candidate shortlist" became "Answer
# report") and its empty "Shortlist" section went, and the coverage lead and scope line now read
# "Research did not run for this question" in both views. The ``triage`` entries are untouched.
GOLDEN: dict[tuple[str, str, str, str], str] = {
    ("ask", "full", "audit", "html"): (
        "0e32ea4fd392182b01a33a6f8023258fad022c3cc3f4b9b0034f63d947d16c81"
    ),
    ("ask", "full", "audit", "md"): (
        "a4d84df31c7acd267bfae26e95a2ff2c7cf1a459e1a820732c2d9c5575c63712"
    ),
    ("ask", "full", "audit", "terminal"): (
        "ccb2d22f0fc30b5dc789e3d242b065dd414823b96d612032cbd5e3f349818afa"
    ),
    ("ask", "full", "pi", "html"): (
        "4a2ca9a742cdd7a34a305d7116fd6545314fbc208090a302f8b5f6cd4cca1ad5"
    ),
    ("ask", "full", "pi", "md"): (
        "7f9142f4928bfd98f332ee5ce6d6fddd6ded115c12426d4fe9d7e1647845dced"
    ),
    ("ask", "full", "pi", "terminal"): (
        "2aae31b37547710d801c2dfb46f7d5cb25c6a827e162124754532f73db0d4a49"
    ),
    ("ask", "standard", "audit", "html"): (
        "e4c9f404b31fa39dd5af00c434c7c6efb9c8651e3d2611a69e6cd2c5440487a3"
    ),
    ("ask", "standard", "audit", "md"): (
        "68539769de13954f7223043d67982f9132deda5d8a52199532bc71e23452eb5c"
    ),
    ("ask", "standard", "audit", "terminal"): (
        "7b7d05f96afdb7d79b6f154c21ce5828326722e1b72c86d0c17c7bc84d7547c7"
    ),
    ("ask", "standard", "pi", "html"): (
        "4a2ca9a742cdd7a34a305d7116fd6545314fbc208090a302f8b5f6cd4cca1ad5"
    ),
    ("ask", "standard", "pi", "md"): (
        "7f9142f4928bfd98f332ee5ce6d6fddd6ded115c12426d4fe9d7e1647845dced"
    ),
    ("ask", "standard", "pi", "terminal"): (
        "2aae31b37547710d801c2dfb46f7d5cb25c6a827e162124754532f73db0d4a49"
    ),
    ("triage", "full", "audit", "html"): (
        "28a000d281989ea6e83902b33afd031aad0ddf2a3698a6721055127d2a2b9e15"
    ),
    ("triage", "full", "audit", "md"): (
        "ff3e18419557d16b477856d14f5e2d880045e45bdbeee70fa0bcd7603c3c5277"
    ),
    ("triage", "full", "audit", "terminal"): (
        "b2a8e927cbac8edaba17a4a03067b6db07fc07f06bc02f9e177e74127005261e"
    ),
    ("triage", "full", "pi", "html"): (
        "c1839a9e3e28da8942b76298850fa15453925dcfca0e22d17e1919402b5797ac"
    ),
    ("triage", "full", "pi", "md"): (
        "c21779efde01b7a79d1164b81d1372d259bb4e5723cfc71fb964965c8d71a45b"
    ),
    ("triage", "full", "pi", "terminal"): (
        "5c2e2af321cfd438926beb9a95367b7209b23b4c69fac5b5facdd2985c0c387f"
    ),
    ("triage", "standard", "audit", "html"): (
        "4512812e3233dfea7bc5e6d186b58026d1fa2ef72506e00193226962d6e0e899"
    ),
    ("triage", "standard", "audit", "md"): (
        "551d6a731797122aff410251fece3b10dea4641eb797b867684345e8a8dd49ed"
    ),
    ("triage", "standard", "audit", "terminal"): (
        "5e8cda35ceb7a81c999161ff30694940a9155c2c19239eab409df5ad73d39d81"
    ),
    ("triage", "standard", "pi", "html"): (
        "c1839a9e3e28da8942b76298850fa15453925dcfca0e22d17e1919402b5797ac"
    ),
    ("triage", "standard", "pi", "md"): (
        "c21779efde01b7a79d1164b81d1372d259bb4e5723cfc71fb964965c8d71a45b"
    ),
    ("triage", "standard", "pi", "terminal"): (
        "5c2e2af321cfd438926beb9a95367b7209b23b4c69fac5b5facdd2985c0c387f"
    ),
}


def _golden_inputs() -> dict[tuple[str, str, str, str], str]:
    results = {"triage": _triage_result(), "ask": _database_only_ask()}
    evidence: dict[str, EvidenceRecord | PaperEvidence] = {DB_ID: _db_record()}
    rendered: dict[tuple[str, str, str, str], str] = {}
    for name, result in results.items():
        for verbosity in ("standard", "full"):
            for style, fmt in EVERY_FORMAT:
                text = _render(result, style, fmt, evidence, verbosity=verbosity)
                rendered[(name, verbosity, style, fmt)] = hashlib.sha256(
                    text.encode("utf-8")
                ).hexdigest()
    return rendered


def test_a_result_with_no_paper_item_renders_byte_for_byte_as_before() -> None:
    assert _golden_inputs() == GOLDEN


def test_an_ask_answer_lists_the_database_evidence_it_cites() -> None:
    text = _render(_database_only_ask(), "audit", "terminal", {DB_ID: _db_record()})
    assert "Evidence cited (2)" in text
    assert f"[1] {DB_ID}" in text and "materials_project 2026.09.28; retrieved" in text
    assert f"[2] {UNKNOWN_DB_ID}" in text and "record not in the evidence set" in text


def test_a_retracted_paper_cited_only_by_an_answer_raises_the_banner() -> None:
    result = _ask_result(("The gap is reported as a wide-gap insulator.", [CLAIM_ID]))
    retracted = frozenset({publication_id_for_doi(DOI)})
    flagged = _render(result, "audit", "terminal", _evidence(_claim_item()), retracted=retracted)
    control = _render(result, "audit", "terminal", _evidence(_claim_item()))
    assert "RETRACTION NOTICE" in flagged
    assert "RETRACTION NOTICE" not in control

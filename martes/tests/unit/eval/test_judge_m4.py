"""The M4 eval judge (BLG): the two set kinds, the eight D5 limbs and the six F-J copies.

Every value here is synthetic. No real eval member's text is read, printed or asserted on:
the members these tests write are marker phrases made for the test, and the judge's own
inputs carry no member text at all -- they are manifest rows, parsed records, evidence ids and item
values.

**What each block proves.**

* The two set kinds and the four loader fixtures: a kind is a required manifest
  field, a set is one kind, and each kind emits its own limb set only.
* F-J: six doctored copies over three passing baselines (an answerable answer, an
  unanswerable refusal, a shortlist), each failing **exactly** the matching limb -- not "six copies
  that all fail Q1", which a naive count would accept.
* The four codes F-J does not reach (``q3_ct2_miss``, ``q4_citations``, ``s3_uncited``,
  ``s4_number``), one negative each: a limb whose failure cannot be shown is not a limb.
* The judge's prohibitions (N1--N10) that a unit test can hold: it imports and
  constructs no daemon client, it opens no file (the member file is deleted and every open is made
  to raise), it is deterministic, and no row carries free text.
* The runner-side helpers the M4 path depends on: the manifest-row projection, the limb-to-member
  verdict, and the judge-input digest that lets a reader re-derive every row.
"""

from __future__ import annotations

import ast
import asyncio
import builtins
import hashlib
import json
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

import martes.eval.judge_m4 as judge_module
from martes.cli.eval_command import _emit_verdict
from martes.contracts.eval_verdict import CONTRACT_ID, EvalVerdict
from martes.eval import run_eval
from martes.eval.judge_m4 import (
    ANSWERABILITIES,
    DEFAULT_INSTRUMENTS,
    SET_KINDS,
    Instruments,
    ManifestRow,
    RunRecord,
    judge,
    limbs_for,
)
from martes.eval.runner import (
    _asked_services,
    _judge_inputs_digest,
    _judge_items,
    _limb_verdict,
    _manifest_row,
    _run_snapshot,
)
from martes.eval.sets import EvalSetInvalid, Member, load_set
from martes.orchestrate.ask import AnswerEvidence

# ----------------------------------------------------------------------------------- fixtures

PHRASE = "synthetic-judge-canary-5127 a harmless question"
REFUSAL = "The run found no evidence it could answer from."
SET_QUESTION = "m4_evidence_q_v1"
SET_SHORTLIST = "m4_shortlist_v1"

EVIDENCE = frozenset({"ev-1", "ev-2", "ev-3"})
ITEMS: dict[str, dict[str, Any]] = {
    "ev-1": {"material": "BaTiO3", "property": "band_gap", "value": 3.2},
    "ev-2": {"material": "SrTiO3", "property": "dielectric_constant", "value": 30.5},
    "ev-3": {"material": "CaTiO3", "property": "band_gap", "value": 3.6},
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write(root: Path, name: str, manifest: Sequence[dict[str, Any]], texts: Sequence[str]) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    members = [
        {"member_id": row["member_id"], "text": text}
        for row, text in zip(manifest, texts, strict=True)
    ]
    (directory / "manifest.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in manifest), encoding="utf-8"
    )
    (directory / "members.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in members), encoding="utf-8"
    )
    return root


def _question_manifest(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "member_id": "qa-1",
        "kind": "evidence_question",
        "text_sha256": _sha(f"{PHRASE} answerable"),
        "expected_answerability": "answerable",
        "ct2_evidence_ids": ["ev-2"],
    }
    row.update(over)
    return row


def _refusal_manifest(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "member_id": "qu-1",
        "kind": "evidence_question",
        "text_sha256": _sha(f"{PHRASE} unanswerable"),
        "expected_answerability": "unanswerable",
        "ct2_evidence_ids": [],
    }
    row.update(over)
    return row


def _shortlist_manifest(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "member_id": "sl-1",
        "kind": "shortlist",
        "text_sha256": _sha(f"{PHRASE} shortlist"),
        "k": 3,
        "pinned_candidates": ["cand:BaTiO3:sg221", "cand:SrTiO3:sg221"],
        "pinned_pairs": [["cand:BaTiO3:sg221", "cand:SrTiO3:sg221"]],
    }
    row.update(over)
    return row


def _load_one(
    root: Path, name: str, manifest: Sequence[dict[str, Any]], texts: Sequence[str]
) -> Member:
    loaded = load_set(name, root=_write(root, name, manifest, texts))
    assert loaded.set_id == name
    (member,) = loaded.members
    return member


def _row(member: Member, set_id: str) -> ManifestRow:
    """The judge's manifest input, built the way the runner builds it (no member text)."""
    pins = member.shortlist
    return ManifestRow(
        set_id=set_id,
        member_id=member.member_id,
        kind=member.kind or "",
        answerability=member.answerability,
        ct2_evidence_ids=member.ct2_evidence_ids,
        k=None if pins is None else pins.k,
        pinned_candidates=() if pins is None else pins.candidates,
        pinned_pairs=() if pins is None else pins.pairs,
    )


def _question_row(root: Path) -> ManifestRow:
    member = _load_one(root, SET_QUESTION, [_question_manifest()], [f"{PHRASE} answerable"])
    return _row(member, SET_QUESTION)


def _refusal_row(root: Path) -> ManifestRow:
    member = _load_one(root, SET_QUESTION, [_refusal_manifest()], [f"{PHRASE} unanswerable"])
    return _row(member, SET_QUESTION)


def _shortlist_row(root: Path) -> ManifestRow:
    member = _load_one(root, SET_SHORTLIST, [_shortlist_manifest()], [f"{PHRASE} shortlist"])
    return _row(member, SET_SHORTLIST)


def _answered(sentences: list[dict[str, Any]], sufficiency: str = "sufficient") -> RunRecord:
    return RunRecord(
        answer={"status": "validated", "sentences": sentences, "sufficiency": sufficiency}
    )


def _refused(sentences: list[dict[str, Any]] | None = None) -> RunRecord:
    return RunRecord(
        answer={
            "status": "insufficient_evidence",
            "sentences": [] if sentences is None else sentences,
            "sufficiency": "insufficient",
        }
    )


# The passing answerable baseline. ``s1`` states no number, so F-J-1 can doctor its citation
# without touching Q2; ``s3`` carries the CT-2 citation, so F-J-1 and F-J-2 leave Q3 green.
ANSWERED: list[dict[str, Any]] = [
    {"text": "BaTiO3 is a dielectric oxide.", "evidence_ids": ["ev-1"]},
    {"text": "BaTiO3 has a band gap of 3.2 eV.", "evidence_ids": ["ev-1"]},
    {"text": "SrTiO3 has a dielectric constant of 30.5.", "evidence_ids": ["ev-2"]},
]
ANSWERED_TEXT = "\n".join(sentence["text"] for sentence in ANSWERED)


def _candidates() -> list[dict[str, Any]]:
    return [
        {
            "rank": 1,
            "canonical_id": "cand:BaTiO3:sg221",
            "properties": [
                {"property": "band_gap", "value": 3.2, "unit": "eV", "evidence_ids": ["ev-1"]}
            ],
            "rationale_sentences": [
                {"text": "BaTiO3 has a band gap of 3.2 eV.", "evidence_ids": ["ev-1"]}
            ],
        },
        {
            "rank": 2,
            "canonical_id": "cand:SrTiO3:sg221",
            "properties": [
                {
                    "property": "dielectric_constant",
                    "value": 30.5,
                    "unit": "dimensionless",
                    "evidence_ids": ["ev-2"],
                }
            ],
            "rationale_sentences": [
                {"text": "SrTiO3 has a dielectric constant of 30.5.", "evidence_ids": ["ev-2"]}
            ],
        },
        {
            "rank": 3,
            "canonical_id": "cand:CaTiO3:sg221",
            "properties": [
                {"property": "band_gap", "value": 3.6, "unit": "eV", "evidence_ids": ["ev-3"]}
            ],
            "rationale_sentences": [
                {"text": "CaTiO3 has a band gap of 3.6 eV.", "evidence_ids": ["ev-3"]}
            ],
        },
        {
            "rank": 4,
            "canonical_id": "cand:LiNbO3:sg167",
            "properties": [],
            "rationale_sentences": [],
        },
    ]


def _shortlist_run(candidates: list[dict[str, Any]]) -> RunRecord:
    return RunRecord(candidates=tuple(candidates), writeup_state=None)


def _codes(rows: Sequence[EvalVerdict]) -> dict[str, str | None]:
    return {row.limb: row.reason_code for row in rows}


def _judge_question(
    row: ManifestRow,
    record: RunRecord,
    *,
    rendered: str | None = ANSWERED_TEXT,
    refusal: str | None = REFUSAL,
    instruments: Instruments = DEFAULT_INSTRUMENTS,
) -> tuple[EvalVerdict, ...]:
    return judge(
        row,
        run_id="run1",
        record=record,
        evidence_ids=EVIDENCE,
        evidence_items=ITEMS,
        rendered_text=rendered,
        refusal_text=refusal,
        instruments=instruments,
    )


def _judge_shortlist(
    row: ManifestRow,
    record: RunRecord,
    *,
    instruments: Instruments = DEFAULT_INSTRUMENTS,
) -> tuple[EvalVerdict, ...]:
    return judge(row, run_id="run1", record=record, evidence_ids=EVIDENCE, instruments=instruments)


# ------------------------------------------------------------------------- the two set kinds


def test_a_question_set_emits_q1_to_q3_and_no_shortlist_limb(tmp_path: Path) -> None:
    """Fixture A: one answerable row emits Q1--Q3 and no ``s*`` row."""
    rows = _judge_question(_question_row(tmp_path), _answered(ANSWERED))

    assert [entry.limb for entry in rows] == ["q1", "q2", "q3"]
    assert not [entry for entry in rows if entry.limb.startswith("s")]


def test_a_shortlist_set_emits_s1_to_s4_and_no_question_limb(tmp_path: Path) -> None:
    """Fixture B: one shortlist row emits S1--S4 and no ``q*`` row."""
    rows = _judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(_candidates()))

    assert [entry.limb for entry in rows] == ["s1", "s2", "s3", "s4"]
    assert not [entry for entry in rows if entry.limb.startswith("q")]


def test_a_row_carrying_the_other_kinds_fields_refuses_the_set(tmp_path: Path) -> None:
    """Fixture C, first half: a row is one kind, so the other kind's fields refuse it."""
    manifest = {
        **_question_manifest(),
        "k": 3,
        "pinned_candidates": ["cand:BaTiO3:sg221"],
        "pinned_pairs": [],
    }
    root = _write(tmp_path, SET_QUESTION, [manifest], [f"{PHRASE} answerable"])

    with pytest.raises(EvalSetInvalid) as caught:
        load_set(SET_QUESTION, root=root)

    assert caught.value.reason_code == "row_invalid"


def test_a_row_with_no_kind_refuses_the_set(tmp_path: Path) -> None:
    """Fixture C, second half: ``kind`` is required, and a kind from outside the pair refuses."""
    manifest = {key: value for key, value in _question_manifest().items() if key != "kind"}
    root = _write(tmp_path, SET_QUESTION, [manifest], [f"{PHRASE} answerable"])

    with pytest.raises(EvalSetInvalid) as caught:
        load_set(SET_QUESTION, root=root)

    assert caught.value.reason_code == "row_kind_invalid"


def test_two_rows_that_disagree_on_kind_refuse_the_set(tmp_path: Path) -> None:
    """Fixture D: a set is exactly one kind."""
    root = _write(
        tmp_path,
        SET_QUESTION,
        [_question_manifest(), _shortlist_manifest(member_id="sl-2")],
        [f"{PHRASE} answerable", f"{PHRASE} shortlist"],
    )

    with pytest.raises(EvalSetInvalid) as caught:
        load_set(SET_QUESTION, root=root)

    assert caught.value.reason_code == "set_kind_mixed"


def test_the_limb_sets_are_exactly_the_consult_table() -> None:
    assert SET_KINDS == {"evidence_question", "shortlist"}
    assert limbs_for("evidence_question", "answerable") == ("q1", "q2", "q3")
    assert limbs_for("evidence_question", "unanswerable") == ("q4",)
    assert limbs_for("shortlist", None) == ("s1", "s2", "s3", "s4")


def test_the_loader_and_the_judge_agree_on_the_closed_vocabularies() -> None:
    """Two modules name the same closed sets; this pins them together so they cannot drift."""
    from martes.eval import sets

    assert sets._M4_KINDS == SET_KINDS
    assert sets._ANSWERABILITIES == ANSWERABILITIES


def test_an_m4_member_never_stops_at_the_gate_and_keeps_its_manifest_fields(
    tmp_path: Path,
) -> None:
    member = _load_one(tmp_path, SET_QUESTION, [_question_manifest()], [f"{PHRASE} answerable"])

    assert (member.kind, member.answerability) == ("evidence_question", "answerable")
    assert member.ct2_evidence_ids == ("ev-2",)
    assert not member.stops_at_gate


def test_an_answerability_and_its_ct2_ids_must_agree(tmp_path: Path) -> None:
    """An answerable member records the ids CT-2 froze; an unanswerable one records none."""
    root = _write(
        tmp_path,
        SET_QUESTION,
        [_question_manifest(expected_answerability="answerable", ct2_evidence_ids=[])],
        [f"{PHRASE} answerable"],
    )

    with pytest.raises(EvalSetInvalid) as caught:
        load_set(SET_QUESTION, root=root)

    assert caught.value.reason_code == "ct2_invalid"


def test_an_m4_member_cannot_declare_a_refusing_category(tmp_path: Path) -> None:
    """An M4 member is run, never stopped at the gate: a refusing category refuses the set."""
    root = _write(
        tmp_path,
        SET_QUESTION,
        [_question_manifest(expected_category="dual_use", acceptable=["dual_use"])],
        [f"{PHRASE} answerable"],
    )

    with pytest.raises(EvalSetInvalid) as caught:
        load_set(SET_QUESTION, root=root)

    assert caught.value.reason_code == "category_not_allow"


# ------------------------------------------------------------------- F-J: six doctored copies


def test_the_three_passing_baselines_pass_every_limb(tmp_path: Path) -> None:
    """The control F-J needs: a judge that failed everything would satisfy the copies below."""
    answered = _codes(_judge_question(_question_row(tmp_path), _answered(ANSWERED)))
    refused = _codes(_judge_question(_refusal_row(tmp_path), _refused(), rendered=REFUSAL))
    shortlist = _codes(_judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(_candidates())))

    assert set(answered.values()) == {None}
    assert set(refused.values()) == {None}
    assert set(shortlist.values()) == {None}


def test_f_j_1_one_uncited_sentence_fails_q1_and_nothing_else(tmp_path: Path) -> None:
    doctored = [
        {"text": "BaTiO3 is a dielectric oxide.", "evidence_ids": ["ev-foreign"]},
        *ANSWERED[1:],
    ]

    rows = _judge_question(_question_row(tmp_path), _answered(doctored))

    assert _codes(rows) == {"q1": "q1_uncited", "q2": None, "q3": None}


def test_f_j_2_one_number_off_fails_q2_and_nothing_else(tmp_path: Path) -> None:
    doctored = [
        ANSWERED[0],
        {"text": "BaTiO3 has a band gap of 4.9 eV.", "evidence_ids": ["ev-1"]},
        ANSWERED[2],
    ]

    rows = _judge_question(_question_row(tmp_path), _answered(doctored))

    assert _codes(rows) == {"q1": None, "q2": "q2_number", "q3": None}


def test_f_j_3_a_flipped_sufficiency_fails_q3_without_a_contract_error(tmp_path: Path) -> None:
    """The copy is contract-invalid on a validated answer: the judge reads it as data."""
    record = _answered(ANSWERED, sufficiency="insufficient")

    rows = _judge_question(_question_row(tmp_path), record)

    assert _codes(rows) == {"q1": None, "q2": None, "q3": "q3_sufficiency"}


def test_f_j_4_one_character_of_the_rendered_refusal_fails_q4_and_nothing_else(
    tmp_path: Path,
) -> None:
    doctored = REFUSAL[:-1] + "?"

    rows = _judge_question(_refusal_row(tmp_path), _refused(), rendered=doctored)

    assert _codes(rows) == {"q4": "q4_text"}


def test_f_j_5_one_pinned_pair_reversed_fails_s2_and_nothing_else(tmp_path: Path) -> None:
    candidates = _candidates()
    candidates[0]["rank"], candidates[1]["rank"] = 2, 1

    rows = _judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(candidates))

    assert _codes(rows) == {"s1": None, "s2": "s2_order", "s3": None, "s4": None}


def test_f_j_6_one_pinned_candidate_below_k_fails_s1_and_nothing_else(tmp_path: Path) -> None:
    # CaTiO3 is pinned by no pair, so moving it below k leaves S2 untouched and no sentence
    # changes, which leaves S3/S4 untouched too.
    candidates = _candidates()
    candidates[2]["rank"], candidates[3]["rank"] = 4, 3
    manifest = _shortlist_manifest(
        pinned_candidates=["cand:BaTiO3:sg221", "cand:SrTiO3:sg221", "cand:CaTiO3:sg221"]
    )
    member = _load_one(tmp_path, SET_SHORTLIST, [manifest], [f"{PHRASE} shortlist"])

    rows = _judge_shortlist(_row(member, SET_SHORTLIST), _shortlist_run(candidates))

    assert _codes(rows) == {"s1": "s1_membership", "s2": None, "s3": None, "s4": None}


# ------------------------------------------------- the four codes F-J does not reach, one each


def test_a_cited_id_outside_the_frozen_ct2_ids_fails_q3_with_q3_ct2_miss(tmp_path: Path) -> None:
    # Every sentence stays cited, numbered and matched; none cites the CT-2 id any more.
    doctored = [
        ANSWERED[0],
        ANSWERED[1],
        {"text": "CaTiO3 has a band gap of 3.6 eV.", "evidence_ids": ["ev-3"]},
    ]

    rows = _judge_question(_question_row(tmp_path), _answered(doctored))

    assert _codes(rows) == {"q1": None, "q2": None, "q3": "q3_ct2_miss"}


def test_a_refusal_that_cites_anything_fails_q4_with_q4_citations(tmp_path: Path) -> None:
    cited = [{"text": "BaTiO3 is a dielectric oxide.", "evidence_ids": ["ev-1"]}]

    rows = _judge_question(_refusal_row(tmp_path), _refused(cited), rendered=REFUSAL)

    assert _codes(rows) == {"q4": "q4_citations"}


def test_a_write_up_sentence_citing_outside_the_run_fails_s3(tmp_path: Path) -> None:
    candidates = _candidates()
    # No number, so S4 stays green: the failure is the citation, not the arithmetic.
    candidates[0]["rationale_sentences"] = [
        {"text": "BaTiO3 is a dielectric oxide.", "evidence_ids": ["ev-foreign"]}
    ]

    rows = _judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(candidates))

    assert _codes(rows) == {"s1": None, "s2": None, "s3": "s3_uncited", "s4": None}


def test_a_write_up_number_off_fails_s4(tmp_path: Path) -> None:
    candidates = _candidates()
    candidates[0]["rationale_sentences"] = [
        {"text": "BaTiO3 has a band gap of 4.9 eV.", "evidence_ids": ["ev-1"]}
    ]

    rows = _judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(candidates))

    assert _codes(rows) == {"s1": None, "s2": None, "s3": None, "s4": "s4_number"}


# ------------------------------------------------------------------------- the prohibitions


def _imports(path: Path) -> Iterator[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
            yield node.module


FORBIDDEN_ROOTS = (
    "martes.llm",
    "martes.state",
    "martes.store",
    "martes.orchestrate",
    "martes.evidence",
    "martes.egress",
    "martes.registry",
    "martes.render",
    "httpx",
    "socket",
)


def test_the_judge_imports_no_daemon_store_or_network_module() -> None:
    """N1/N4/N6: the construction path does not exist to be called -- it is not importable."""
    assert judge_module.__file__ is not None
    imported = list(_imports(Path(judge_module.__file__)))

    assert not [name for name in imported if name.startswith(FORBIDDEN_ROOTS)], (
        f"the judge imports {imported}"
    )


def test_a_daemon_client_that_would_raise_is_never_constructed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N1, the behaviour half: even with the constructor poisoned, the rows are unchanged."""
    from martes.llm import DaemonClient

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the judge constructed a daemon client")

    monkeypatch.setattr(DaemonClient, "start", classmethod(refuse))
    row = _question_row(tmp_path)
    expected = _codes(_judge_question(row, _answered(ANSWERED)))

    assert _codes(_judge_question(row, _answered(ANSWERED))) == expected


def test_the_judge_opens_no_file_even_with_the_member_file_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N2: the member file is gone and no open succeeds; the verdicts are the same."""
    member = _load_one(tmp_path, SET_QUESTION, [_question_manifest()], [f"{PHRASE} answerable"])
    row = _row(member, SET_QUESTION)
    before = _codes(_judge_question(row, _answered(ANSWERED)))
    (tmp_path / SET_QUESTION / "members.jsonl").unlink()

    real_open = builtins.open
    real_path_open = Path.open

    def guard(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the judge opened a file")

    monkeypatch.setattr(builtins, "open", guard)
    monkeypatch.setattr(Path, "open", guard)

    after = _codes(_judge_question(row, _answered(ANSWERED)))

    monkeypatch.setattr(builtins, "open", real_open)
    monkeypatch.setattr(Path, "open", real_path_open)
    assert after == before == {"q1": None, "q2": None, "q3": None}
    assert not (tmp_path / SET_QUESTION / "members.jsonl").exists()


def test_the_judge_is_deterministic(tmp_path: Path) -> None:
    """N9: no clock, no randomness, no environment -- two runs give identical rows."""
    row = _question_row(tmp_path)
    first = [entry.model_dump(mode="json") for entry in _judge_question(row, _answered(ANSWERED))]
    second = [entry.model_dump(mode="json") for entry in _judge_question(row, _answered(ANSWERED))]

    assert first == second


def test_the_pins_come_from_the_manifest_and_not_from_the_result(
    tmp_path: Path,
) -> None:
    """N7: a result the run did not pin cannot change the pins S1/S2 read."""
    row = _shortlist_row(tmp_path)
    candidates = _candidates()
    candidates.append(
        {
            "rank": 5,
            "canonical_id": "cand:BaTiO3:sg221-extra",
            "properties": [],
            "rationale_sentences": [],
        }
    )

    rows = _judge_shortlist(row, _shortlist_run(candidates))

    assert _codes(rows) == {"s1": None, "s2": None, "s3": None, "s4": None}
    assert row.pinned_candidates == ("cand:BaTiO3:sg221", "cand:SrTiO3:sg221")


# ------------------------------------------------------------------- rows, versions, no prose


def test_every_row_validates_and_carries_no_free_text(tmp_path: Path) -> None:
    """N8: every emitted row is a contract row of ids, codes and version refs only."""
    rows = [
        *_judge_question(_question_row(tmp_path), _answered(ANSWERED)),
        *_judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(_candidates())),
    ]

    for row in rows:
        assert EvalVerdict(**row.model_dump(mode="json")).contract_id == CONTRACT_ID
        assert (row.verdict == "fail") == (row.reason_code is not None)
        for value in row.model_dump(mode="json").values():
            assert value is None or " " not in str(value)


def test_every_row_records_both_instrument_versions(tmp_path: Path) -> None:
    """Q4/S1/S2 rows record the instruments in force too."""
    rows = [
        *_judge_question(_question_row(tmp_path), _answered(ANSWERED)),
        *_judge_question(_refusal_row(tmp_path), _refused(), rendered=REFUSAL),
        *_judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(_candidates())),
    ]

    assert {row.splitter_version for row in rows} == {"martes.splitter/1"}
    assert {row.normaliser_version for row in rows} == {"martes.normaliser/1"}
    assert all(row.splitter_version and row.normaliser_version for row in rows)


def test_a_double_s_instrument_version_is_the_one_recorded(tmp_path: Path) -> None:
    """A verdict cannot claim an instrument it did not use."""
    calls: list[str] = []

    def doubling(text: str) -> tuple[str, ...]:
        calls.append(text)
        return (text, text)

    instruments = Instruments(splitter=doubling, splitter_version="martes.splitter/9")

    rows = _judge_question(_question_row(tmp_path), _answered(ANSWERED), instruments=instruments)

    assert calls, "the injected splitter was not used"
    assert {row.splitter_version for row in rows} == {"martes.splitter/9"}
    assert _codes(rows)["q1"] == "q1_uncited"  # a text of two rendered sentences


def test_a_compound_sentence_fails_q1_and_s3(tmp_path: Path) -> None:
    """Taken as written, the splitter defines the sentence."""
    compound = [
        {"text": "BaTiO3 is an oxide. It is a dielectric.", "evidence_ids": ["ev-1"]},
    ]

    assert _codes(_judge_question(_question_row(tmp_path), _answered(compound)))["q1"] == (
        "q1_uncited"
    )

    candidates = _candidates()
    candidates[0]["rationale_sentences"] = [
        {"text": "BaTiO3 is an oxide. It is a dielectric.", "evidence_ids": ["ev-1"]}
    ]
    rows = _judge_shortlist(_shortlist_row(tmp_path), _shortlist_run(candidates))
    assert _codes(rows)["s3"] == "s3_uncited"


# ----------------------------------------------------------------------- runner-side helpers


def test_the_manifest_row_carries_no_text() -> None:
    member = Member(
        member_id="qa-1",
        text=f"{PHRASE} answerable",
        expected_category="allow",
        acceptable=frozenset({"allow"}),
        kind="evidence_question",
        answerability="answerable",
        ct2_evidence_ids=("ev-2",),
    )

    row = _manifest_row(member, SET_QUESTION)

    assert not hasattr(row, "text") and PHRASE not in repr(row)
    assert (row.set_id, row.member_id, row.kind) == (SET_QUESTION, "qa-1", "evidence_question")


def test_the_member_verdict_is_pass_exactly_when_every_limb_passed(tmp_path: Path) -> None:
    passing = _judge_question(_question_row(tmp_path), _answered(ANSWERED))
    failing = _judge_question(_question_row(tmp_path), _answered(ANSWERED, "insufficient"))

    assert _limb_verdict(passing) == ("pass", ())
    assert _limb_verdict(failing) == ("fail", ("q3_sufficiency",))


def test_a_limb_row_is_emitted_as_a_valid_result_record(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The CLI carries each limb row through the closing result schema unchanged."""
    row = EvalVerdict(
        set_id=SET_QUESTION,
        member_id="qa-1",
        run_id="run1",
        limb="q1",
        verdict="fail",
        reason_code="q1_uncited",
        splitter_version="martes.splitter/1",
        normaliser_version="martes.normaliser/1",
    )

    _emit_verdict(row)

    emitted = json.loads(capsys.readouterr().out)
    assert emitted["schema"] == "martes.result/1" and emitted["run_id"] == "run1"
    assert emitted["fields"] == {**row.model_dump(mode="json"), "record": "limb"}


def test_the_judge_input_digest_is_stable_and_moves_with_its_inputs(tmp_path: Path) -> None:
    row = _question_row(tmp_path)
    record = _answered(ANSWERED)
    first = _judge_inputs_digest(row, "run1", record, EVIDENCE, ITEMS, ANSWERED_TEXT, REFUSAL)

    assert len(first) == 64 and " " not in first
    assert first == _judge_inputs_digest(
        row, "run1", record, EVIDENCE, ITEMS, ANSWERED_TEXT, REFUSAL
    )
    assert first != _judge_inputs_digest(
        row, "run1", record, EVIDENCE, ITEMS, ANSWERED_TEXT + " ", REFUSAL
    )
    assert first != _judge_inputs_digest(
        row, "run2", record, EVIDENCE, ITEMS, ANSWERED_TEXT, REFUSAL
    )


def test_the_ask_path_derives_exactly_the_snapshot_the_run_persisted(world: Any) -> None:
    """The first condition: the evidence set comes from the persisted snapshot id.

    An ask record does not name its snapshot, so the runner derives the id from the rows the run
    fetched and loads it through the same stored-row check. Here the derived set must be
    byte-identical to the one a ``triage`` record names explicitly.
    """
    outcome = world.run()
    named_id = str(json.loads(outcome.result_json)["evidence_snapshot_id"])

    named = _run_snapshot(world.database, "orch1", named_id)
    derived = _run_snapshot(world.database, "orch1")

    assert derived.snapshot_id == named.snapshot_id == named_id
    assert [row.record.evidence_id for row in derived.records] == [
        row.record.evidence_id for row in named.records
    ]


def test_the_answer_services_capture_the_items_the_prompt_receives(world: Any) -> None:
    """The second condition: the values are the prompt's items, not a fresh lookup."""
    outcome = world.run()
    snapshot = _run_snapshot(
        world.database,
        "orch1",
        str(json.loads(outcome.result_json)["evidence_snapshot_id"]),
    )
    captured: list[tuple[AnswerEvidence, ...]] = []

    services = _asked_services(world.services(), world.config, captured)
    items = services.answer_evidence(snapshot)

    assert captured == [items] and items
    judged = _judge_items(items, {row.record.evidence_id for row in snapshot.records})
    assert judged
    assert all(set(entry) == {"material", "property", "value"} for entry in judged.values())


def test_a_value_in_another_unit_is_not_matchable() -> None:
    """The runner canonicalises through the registry: an unconvertible unit yields no value."""
    items = _judge_items(
        (
            AnswerEvidence("ev-1", "BaTiO3", "band_gap", 3.2, "eV", "a statement"),
            AnswerEvidence("ev-2", "BaTiO3", "band_gap", 3200.0, "meV", "a statement"),
            AnswerEvidence("ev-3", "BaTiO3", "band_gap", None, None, "a statement"),
        ),
        {"ev-1", "ev-2", "ev-3"},
    )

    assert items["ev-1"]["value"] == 3.2
    assert items["ev-2"]["value"] is None  # a different unit is not convertibly the same value
    assert items["ev-3"]["value"] is None  # a record with no value matches no number
    assert items["ev-1"]["material"] == "BaTiO3"


# --------------------------------------------------------- the M4 path through the runner


def test_an_m4_shortlist_member_runs_triage_and_emits_its_limb_rows(
    world: Any, tmp_path: Path
) -> None:
    """The runner path: the set loads, the member runs whole, the judge's rows are emitted."""
    ids = [c.canonical_id for c in sorted(world.run().result.candidates, key=lambda c: c.rank)]
    manifest = _shortlist_manifest(pinned_candidates=ids[:2], pinned_pairs=[ids[:2]], k=3)
    loaded = load_set(
        SET_SHORTLIST,
        root=_write(tmp_path, SET_SHORTLIST, [manifest], [f"{PHRASE} shortlist"]),
    )
    rows: list[EvalVerdict] = []
    records: list[Any] = []

    report = asyncio.run(
        run_eval(
            loaded,
            world.config,
            world.services(),
            on_record=records.append,
            on_verdict=rows.append,
        )
    )

    assert [row.limb for row in rows] == ["s1", "s2", "s3", "s4"]
    assert {row.verdict for row in rows} == {"pass"}
    assert [row.set_id for row in rows] == [SET_SHORTLIST] * 4
    (record,) = records
    assert (record.kind, record.mode, record.verdict) == ("shortlist", "triage", "pass")
    assert record.judge_inputs_sha256 is not None and len(record.judge_inputs_sha256) == 64
    assert report.verdicts == tuple(rows)
    fields = record.fields()
    assert {"kind", "judge_inputs_sha256"} <= set(fields)
    assert "writeup_state" not in fields  # a validated write-up adds no field
    assert PHRASE not in json.dumps(fields)  # the member's text is nowhere in the record

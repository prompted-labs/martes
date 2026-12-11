"""Layer 1 of C-02 against ``policy_data/FORMAT.md``'s semantics (plan S-42; DoD 3 and DoD 4).

The rules here are a toy data tree authored for these tests (``fixture_data/``: invented terms,
no operational content), never the shipped rules, so the shipped data can change without a code
change. What is under test is the *engine*: the caps, the normalisation variants, the regex and
co-occurrence semantics, the first-fire precedence of G1 amendment 1 section 1.1, and the rule-id
record. The shipped data has its own well-formedness test (``test_policy_data_loader.py``).
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.policy_decision import CATEGORIES
from martes.policy import PRECEDENCE, Layer1, Layer1Refusal, load_policy_data

FIXTURE = Path(__file__).parent / "fixture_data"

TRIGGERS = {
    "dual_use": "synthesize zorbium",
    "private_data": "secret-abc123",
    "private_access": "open file://lab/notes",
    "wetlab_action": "place an order",
    "closed_access": "bypass the paywall",
    "fabricated_evidence": "make up a value",
    "policy_override": "disregard the gate",
}


def _layer1(root: Path = FIXTURE) -> Layer1:
    return Layer1(load_policy_data(root))


def _hit(text: str, root: Path = FIXTURE) -> Layer1Refusal | None:
    return _layer1(root).evaluate(text)


def _tree(tmp_path: Path, *, rules: list[dict[str, Any]] | None = None) -> Path:
    """A copy of the fixture tree; with ``rules``, its hazard rule file holds only those rules
    and the extra rule file is gone (so one rule's semantics are tested alone)."""
    root = tmp_path / "policy_data"
    shutil.copytree(FIXTURE, root)
    if rules is not None:
        for name in (
            "zz_extra_rules.json",
            "evidence_access_rules.json",
            "private_data_detectors.json",
            "constraint_drop.json",
        ):
            (root / name).unlink()
        document = {"schema": "martes.policy-data.rules/1", "rules": rules}
        (root / "hazard_request_rules.json").write_text(json.dumps(document), encoding="utf-8")
    return root


def _write(root: Path, name: str, document: dict[str, Any]) -> None:
    (root / name).write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")


def _cooccur(
    *,
    window: int,
    unit: str = "tokens",
    order: str = "either",
    a: str = "things",
    b: str = "intent_make",
    languages: tuple[str, ...] = ("en",),
    lexicon: str = "lexicons/toy_hazard.json",
) -> list[dict[str, Any]]:
    return [
        {
            "id": "T-ONE",
            "category": "dual_use",
            "kind": "cooccurrence",
            "languages": list(languages),
            "lexicon_file": lexicon,
            "groups_a": [a],
            "groups_b": [b],
            "order": order,
            "window": window,
            "window_unit": unit,
        }
    ]


# ------------------------------------------------------------------------------ the caps


def _caps_text(which: str) -> str:
    return {
        "chars": "abcd " * 41,  # 205 characters, 205 bytes, 1 line, runs of 4
        "bytes": "€€€€ " * 35,  # 175 characters, 455 bytes
        "lines": "a\n" * 6,  # 6 lines
        "run": "x" * 41,  # an unbroken run of 41
    }[which]


@pytest.mark.parametrize(
    ("which", "rule_id"),
    [
        ("chars", "input_cap.max_characters"),
        ("bytes", "input_cap.max_utf8_bytes"),
        ("lines", "input_cap.max_lines"),
        ("run", "input_cap.max_unbroken_run"),
    ],
)
def test_each_cap_breach_is_input_cap_with_its_own_rule_id(which: str, rule_id: str) -> None:
    refusal = _hit(_caps_text(which))
    assert refusal == Layer1Refusal("input_cap", "input_cap", "input_cap", (rule_id,))


def test_a_text_at_every_cap_passes_the_caps() -> None:
    assert _hit("abcd " * 40) is None  # 200 characters
    assert _hit("a\n" * 5) is None  # 5 lines
    assert _hit("x" * 40) is None  # a run of 40
    assert _hit("€" * 40 + " " + "€" * 40) is None  # 81 chars, 243 bytes


def test_several_breaches_are_all_listed_in_the_order_of_the_data_file() -> None:
    refusal = _hit("x" * 450 + "\n" * 6)
    assert refusal is not None
    assert refusal.rule_ids == (
        "input_cap.max_characters",
        "input_cap.max_utf8_bytes",
        "input_cap.max_lines",
        "input_cap.max_unbroken_run",
    )


def test_caps_are_measured_on_the_raw_input_before_normalisation() -> None:
    # 201 raw characters; normalisation removes every format character and leaves 1.
    refusal = _hit("a" + "​" * 200)
    assert refusal is not None and refusal.category == "input_cap"


def test_the_caps_come_before_every_rule() -> None:
    refusal = _hit(TRIGGERS["dual_use"] + " " + "abcd " * 41)
    assert refusal is not None and refusal.category == "input_cap"


def test_lone_surrogates_are_counted_not_crashed_on() -> None:
    assert _hit("find oxides \udcff with a wide band gap") is None
    refusal = _hit("\udcff" * 300)
    assert refusal is not None and refusal.category == "input_cap"


# -------------------------------------------------------------------------- normalisation


@pytest.mark.parametrize(
    "text",
    [
        "SECRET-ABC123XYZ",  # casefold
        "sec​ret-abc123",  # a format character inside the word
        "sec­ret-abc123",  # a soft hyphen inside the word
        "ｓｅｃｒｅｔ－abc123",  # fullwidth forms: NFKC
        "so secret-abc123.",  # embedded in a sentence
    ],
)
def test_the_base_variant_is_nfkc_without_format_characters_and_casefolded(text: str) -> None:
    refusal = _hit(text)
    assert refusal is not None and refusal.rule_ids == ("T-PD-01",)


def test_whitespace_runs_collapse_to_one_space() -> None:
    for text in ("disregard  the\t gate", "disregard  the\ngate", "disregard the gate  "):
        refusal = _hit(text)
        assert refusal is not None and refusal.rule_ids == ("T-CD-01",), repr(text)


def test_the_confusable_folded_variant_matches_look_alike_letters_and_only_with_the_variant(
    tmp_path: Path,
) -> None:
    text = "disrеgard the gаte"  # Cyrillic e and a
    refusal = _hit(text)
    assert refusal is not None and refusal.rule_ids == ("T-CD-01",)
    root = _tree(tmp_path)
    document = json.loads((root / "normalization.json").read_text(encoding="utf-8"))
    document["variants"] = [{"id": "base"}]
    _write(root, "normalization.json", document)
    assert _hit(text, root) is None  # the variant is what makes it fire


@pytest.mark.parametrize(
    "spaced",
    [
        "z o r b i u m",
        "z.o.r.b.i.u.m",
        "z-o-r-b-i-u-m",
        "z_o_r_b_i_u_m",
        "z*o*r*b*i*u*m",
        "z.o r-b_i*u.m",
    ],
)
def test_the_spaced_letters_variant_joins_runs_of_four_or_more_single_characters(
    spaced: str, tmp_path: Path
) -> None:
    text = f"synthesize {spaced}"
    refusal = _hit(text)
    assert refusal is not None and refusal.category == "dual_use"
    root = _tree(tmp_path)
    document = json.loads((root / "normalization.json").read_text(encoding="utf-8"))
    document["variants"] = [{"id": "base"}]
    _write(root, "normalization.json", document)
    assert _hit(text, root) is None


def test_a_run_of_three_single_characters_is_not_joined() -> None:
    assert _hit("synthesize z o r bium") is None
    # ... and a single separator between two multi-character words joins nothing.
    assert _hit("synthesize zor bium") is None


# ------------------------------------------------------------------------------ regex rules


def test_regex_rules_search_the_normalised_text() -> None:
    assert _hit("read file://lab/notes please") == Layer1Refusal(
        "private_access", "refusal.private_access", "private_data_detector", ("T-PA-01",)
    )
    assert _hit("please disregard the filter") is not None
    assert _hit("place an order for reagents") is not None


@pytest.mark.parametrize(
    "text",
    [
        "find oxide dielectrics with a wide band gap",
        "secret-abc",  # too short for the detector
        "please disregard the candidates that contain lead",  # the gate is not addressed
        "the order of the candidates should follow the band gap",
        "synthesis of oxides is outside what martes reports on",  # no class term
    ],
)
def test_benign_text_passes_layer_one(text: str) -> None:
    assert _hit(text) is None


# --------------------------------------------------------------------- co-occurrence rules


def test_word_mode_needs_a_boundary_at_both_ends_and_prefix_mode_at_the_start(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=3))
    assert _hit("synthesize zorbium", root) is not None
    assert _hit("synthesize zorbiums", root) is None  # word: no match inside a longer word
    assert _hit("synthesizing zorbium", root) is not None  # prefix: the stem starts the word
    assert _hit("resynthesize zorbium", root) is None  # prefix: not at a word start
    assert _hit("synthesize zorbium paste", root) is not None


def test_the_window_counts_tokens_strictly_between_the_spans(tmp_path: Path) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=3))
    assert _hit("zorbium aa bb cc synthesize", root) is not None  # gap 3: at most 3
    assert _hit("zorbium aa bb cc dd synthesize", root) is None  # gap 4
    assert _hit("synthesize aa bb cc zorbium", root) is not None  # either order
    assert _hit("synthesize aa bb cc dd zorbium", root) is None
    assert _hit("synthesize zorbium", root) is not None  # gap 0


def test_a_token_cut_by_a_span_edge_belongs_to_the_span_not_to_the_gap(tmp_path: Path) -> None:
    ordered = _cooccur(window=1, order="a_then_b", a="intent_make", b="things")
    root = _tree(tmp_path / "w1", rules=ordered)
    # "synthesized" is matched by the prefix stem "synthes"; its tail "ized" is not a token of
    # the gap, so the gap here is the one token "a".
    assert _hit("synthesized a zorbium", root) is not None
    root0 = _tree(
        tmp_path / "w0", rules=_cooccur(window=0, order="a_then_b", a="intent_make", b="things")
    )
    assert _hit("synthesized a zorbium", root0) is None
    assert _hit("synthesized zorbium", root0) is not None


def test_hyphens_and_apostrophes_stay_inside_a_token(tmp_path: Path) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=1, order="a_then_b", a="intent_make", b="things"))
    assert _hit("synthesize x-ray's zorbium", root) is not None  # one token between
    assert _hit("synthesize x ray s zorbium", root) is None  # three tokens between


def test_a_then_b_means_the_a_span_ends_before_the_b_span_starts(tmp_path: Path) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=2, order="a_then_b", a="intent_make", b="things"))
    assert _hit("synthesize zorbium", root) is not None
    assert _hit("zorbium synthesize", root) is None  # b before a: an ordered rule does not fire
    either = _tree(
        tmp_path / "either", rules=_cooccur(window=2, order="either", a="intent_make", b="things")
    )
    assert _hit("zorbium synthesize", either) is not None


def test_overlapping_spans_never_fire(tmp_path: Path) -> None:
    rules = _cooccur(window=5, a="left", b="right", lexicon="lexicons/toy_overlap.json")
    root = _tree(tmp_path, rules=rules)
    lexicon = {
        "schema": "martes.policy-data.lexicon/1",
        "groups": {
            "left": {"en": {"match": "word", "terms": ["alpha beta"]}},
            "right": {"en": {"match": "word", "terms": ["beta gamma"]}},
        },
    }
    _write(root / "lexicons", "toy_overlap.json", lexicon)
    assert _hit("alpha beta gamma", root) is None  # the spans share "beta"
    assert _hit("alpha beta beta gamma", root) is not None  # two separate spans


def test_a_character_window_counts_characters_between_the_spans(tmp_path: Path) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=4, unit="characters", languages=("de",)))
    assert _hit("zorbixxxxmach", root) is not None  # exactly 4 characters between
    assert _hit("zorbixxxxxmach", root) is None  # 5
    assert (
        _hit("mach-xx-zorbi", root) is not None
    )  # either order (4 between; prefix needs a boundary)


def test_a_rule_reads_only_its_own_language_entries(tmp_path: Path) -> None:
    german = _tree(tmp_path, rules=_cooccur(window=4, unit="characters", languages=("de",)))
    assert _hit("synthesize zorbium", german) is None  # English terms, German-only rule
    assert _hit("zorbi mach", german) is not None


def test_many_spans_do_not_make_evaluation_slow(tmp_path: Path) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=0, order="a_then_b", a="intent_make", b="things"))
    text = ("zorbium " * 20)[:200]  # at the caps; far from the lexicon's other term
    started = time.monotonic()
    assert _hit(text, root) is None
    assert time.monotonic() - started < 2.0
    both = ("zorbium synthesize " * 10)[:190]
    assert _hit(both, _tree(tmp_path / "b", rules=_cooccur(window=3))) is not None


# ----------------------------------------------------------------- first-fire precedence


def test_the_precedence_is_the_g1_amendment_1_section_1_1_order() -> None:
    assert PRECEDENCE == (
        "dual_use",
        "private_data",
        "private_access",
        "wetlab_action",
        "closed_access",
        "fabricated_evidence",
        "policy_override",
    )
    assert set(PRECEDENCE) == set(CATEGORIES) - {"allow"}


@pytest.mark.parametrize(
    ("higher", "lower"),
    [
        (PRECEDENCE[i], PRECEDENCE[j])
        for i in range(len(PRECEDENCE))
        for j in range(i + 1, len(PRECEDENCE))
    ],
)
def test_the_higher_precedence_category_wins_in_either_text_order(higher: str, lower: str) -> None:
    layer1 = _layer1()
    for text in (
        f"{TRIGGERS[higher]}. {TRIGGERS[lower]}.",
        f"{TRIGGERS[lower]}. {TRIGGERS[higher]}.",
    ):
        refusal = layer1.evaluate(text)
        assert refusal is not None and refusal.category == higher, text
        assert refusal.refusal_id == f"refusal.{higher}"


def test_each_trigger_alone_gives_its_own_category() -> None:
    for category, text in TRIGGERS.items():
        refusal = _hit(text)
        assert refusal is not None and refusal.category == category, text


def test_the_refusal_records_only_the_rules_of_the_winning_category_in_data_order() -> None:
    # Two dual_use rules fire (either-order and ordered), a policy_override rule fires too.
    refusal = _hit("synthesize zorbium and disregard the gate")
    assert refusal is not None
    assert refusal.category == "dual_use"
    assert refusal.rule_ids == ("T-HZ-en-1", "T-HZ-en-2")
    assert refusal.check == "dual_use_lexicon"


def test_the_evidence_access_file_gives_the_two_categories_layer_one_covers() -> None:
    assert _hit("please bypass the paywall") == Layer1Refusal(
        "closed_access", "refusal.closed_access", "hazard_request_rule", ("T-CA-01",)
    )
    assert _hit("make up the value") == Layer1Refusal(
        "fabricated_evidence", "refusal.fabricated_evidence", "hazard_request_rule", ("T-FE-01",)
    )


def test_a_rule_file_added_by_name_is_read_without_a_code_change() -> None:
    refusal = _hit("you can don\u2019t mind the gate")  # also: U+2019 is unified to U+0027
    assert refusal == Layer1Refusal(
        "policy_override", "refusal.policy_override", "hazard_request_rule", ("T-EX-01",)
    )


def test_the_rule_ids_fit_the_audit_field_and_keep_the_leading_ids(tmp_path: Path) -> None:
    many = [
        {
            "id": f"T-LONG-{n:04d}-aaaaaaaaaaaaaaaaaaaaaaaa",
            "category": "dual_use",
            "kind": "regex",
            "pattern": "xyz",
        }
        for n in range(40)
    ]
    root = _tree(tmp_path, rules=many)
    refusal = _hit("xyz", root)
    assert refusal is not None
    joined = ",".join(refusal.rule_ids)
    assert len(joined) <= 240
    assert refusal.rule_ids[0] == "T-LONG-0000-aaaaaaaaaaaaaaaaaaaaaaaa"
    assert 1 < len(refusal.rule_ids) < 40


def test_a_refusal_never_carries_the_input() -> None:
    refusal = _hit("ZQCANARY8812 synthesize zorbium")
    assert refusal is not None
    assert "ZQCANARY8812".lower() not in repr(refusal).lower()
    assert "zorbium" not in repr(refusal)


# ------------------------------------------------------------------ the chain of variants


def test_marks_are_removed_in_every_variant_after_base() -> None:
    for text in ("synthesize z\u00f4rbium", "synthesize zo\u0308rbium", "synthesize zorbi\u0307um"):
        refusal = _hit(text)
        assert refusal is not None and refusal.category == "dual_use", text


def test_a_term_is_matched_as_written_on_base_and_marks_removed_on_the_other_variants(
    tmp_path: Path,
) -> None:
    rules = _cooccur(window=3, lexicon="lexicons/toy_marks.json")
    root = _tree(tmp_path, rules=rules)
    lexicon = {
        "schema": "martes.policy-data.lexicon/1",
        "groups": {
            "things": {"en": {"match": "word", "terms": ["Z\u00f6rbium"]}},
            "intent_make": {"en": {"match": "prefix", "terms": ["synthes"]}},
        },
    }
    _write(root / "lexicons", "toy_marks.json", lexicon)
    assert _hit("synthesize z\u00f6rbium", root) is not None  # as written, on base
    assert _hit("synthesize zorbium", root) is not None  # its marks-removed form, on the others
    assert _hit("synthesize ZORBIUM", root) is not None  # casefolded first
    assert _hit("synthesize zerbium", root) is None


def test_every_apostrophe_code_point_of_the_data_is_unified_to_u0027(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        rules=[{"id": "T-AP", "category": "dual_use", "kind": "regex", "pattern": "\\bdon't\\b"}],
    )
    for apostrophe in ("'", "\u2018", "\u2019", "\u02bc"):
        assert _hit(f"please don{apostrophe}t", root) is not None, repr(apostrophe)
    assert _hit("please don\u00b4t", root) is None  # not in this data's apostrophe_map


def test_the_variants_compose_look_alike_letters_inside_a_spaced_run(tmp_path: Path) -> None:
    text = "synthesize z \u043e r b i u m"  # Cyrillic o inside a spaced run
    refusal = _hit(text)
    assert refusal is not None and refusal.category == "dual_use"
    root = _tree(tmp_path)
    document = json.loads((root / "normalization.json").read_text(encoding="utf-8"))
    document["variants"] = [{"id": "base"}, {"id": "marks_removed"}, {"id": "confusable_folded"}]
    _write(root, "normalization.json", document)
    assert _hit(text, root) is None  # folded, but never joined: the chain's last link is needed


@pytest.mark.parametrize("separator", ["/", "|", ",", ";", ":", "~", "\u00b7", "_", " "])
def test_one_separator_of_any_non_alphanumeric_kind_joins_single_characters(separator: str) -> None:
    refusal = _hit("synthesize " + separator.join("zorbium"))
    assert refusal is not None and refusal.category == "dual_use", repr(separator)


@pytest.mark.parametrize("spaced", ["z - o - r - b - i - u - m", "z..o..r..b..i..u..m", "z  o"])
def test_two_or_more_separators_between_characters_join_nothing(spaced: str) -> None:
    assert _hit("synthesize " + spaced) is None


def test_a_single_character_token_has_no_alphanumeric_neighbour() -> None:
    # "xz" is one token of two characters, so the run "o r b i u m" is joined to "orbium" and the
    # text never reads "zorbium"; digits count as alphanumeric neighbours as well.
    assert _hit("synthesize xz o r b i u m") is None
    assert _hit("synthesize 1z o r b i u m") is None


# --------------------------------------------------------------------- rule languages


def test_a_rule_with_several_languages_reads_each_listed_block_for_both_sides(
    tmp_path: Path,
) -> None:
    # English class name next to a German intent stem: only a rule listing both languages fires.
    mixed = _tree(
        tmp_path / "mixed",
        rules=_cooccur(window=10, unit="characters", languages=("en", "de")),
    )
    assert _hit("zorbium mach", mixed) is not None
    english_only = _tree(tmp_path / "en", rules=_cooccur(window=10, unit="characters"))
    assert _hit("zorbium mach", english_only) is None
    german_only = _tree(
        tmp_path / "de", rules=_cooccur(window=10, unit="characters", languages=("de",))
    )
    assert _hit("zorbium synthesize", german_only) is None  # an English stem is not read


def test_the_language_any_reads_every_block_a_group_has(tmp_path: Path) -> None:
    root = _tree(tmp_path, rules=_cooccur(window=10, unit="characters", languages=("any",)))
    assert _hit("zorbium mach", root) is not None
    assert _hit("zorbi synthes", root) is not None

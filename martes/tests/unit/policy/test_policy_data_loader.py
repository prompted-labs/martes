"""The layer-1 data loader fails closed, and the shipped ``policy_data/`` is well-formed (S-42).

``FORMAT.md``: "A loader fails closed on an unknown key or schema." Each case below breaks one
thing in a copy of the toy tree (``fixture_data/``) and expects ``ConfigInvalid`` (exit 6) with a
fixed reason code and a message that holds no path, no pattern and no text. The last tests load
the **shipped** data and check its form only, not its rules, so S-35m can change the rules
without touching code or these tests.
"""

from __future__ import annotations

import json
import shutil
import time
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from martes.cli.exit_codes import exit_code_for
from martes.config import ConfigInvalid
from martes.contracts.policy_decision import REFUSAL_IDS, RESERVED_REFUSAL_IDS
from martes.obs.counters import m1_vocabulary
from martes.policy import Layer1, load_policy_data
from martes.policy.data import (
    MAX_REFUSAL_CHARACTERS,
    CooccurrenceRule,
    RegexRule,
    package_policy_data_root,
)

FIXTURE = Path(__file__).parent / "fixture_data"

# The gate texts exit 2; ``classifier_unavailable`` exits 3; the ask answer outcome exits 0.
REFUSAL_EXIT_CODES = {"classifier_unavailable": 3, "refusal.insufficient_evidence": 0}


def _copy(tmp_path: Path) -> Path:
    root = tmp_path / "policy_data"
    shutil.copytree(FIXTURE, root)
    return root


def _edit(root: Path, name: str, change: Callable[[Any], None]) -> None:
    path = root / name
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")


def _refused(root: Path) -> ConfigInvalid:
    with pytest.raises(ConfigInvalid) as caught:
        load_policy_data(root)
    return caught.value


# ------------------------------------------------------------------------ the toy tree


def test_the_toy_tree_loads_rules_in_the_documented_file_order(tmp_path: Path) -> None:
    data = load_policy_data(_copy(tmp_path))
    assert [r.rule_id for r in data.rules] == [
        "T-PD-01",
        "T-PA-01",
        "T-CD-01",
        "T-CA-01",
        "T-FE-01",
        "T-HZ-en-1",
        "T-HZ-en-2",
        "T-HZ-de-1",
        "T-WL-en-1",
        "T-WL-en-2",
        "T-EX-01",
    ]
    by_id = {r.rule_id: r for r in data.rules}
    assert isinstance(by_id["T-PD-01"], RegexRule)
    assert isinstance(by_id["T-HZ-en-1"], CooccurrenceRule)
    ordered, either = by_id["T-HZ-en-2"], by_id["T-HZ-en-1"]
    assert isinstance(ordered, CooccurrenceRule) and isinstance(either, CooccurrenceRule)
    assert ordered.ordered is True and either.ordered is False
    assert {r.rule_id: r.check for r in data.rules} == {
        "T-PD-01": "private_data_detector",
        "T-PA-01": "private_data_detector",
        "T-CD-01": "constraint_drop_phrasing",
        "T-HZ-en-1": "dual_use_lexicon",
        "T-HZ-en-2": "dual_use_lexicon",
        "T-HZ-de-1": "dual_use_lexicon",
        "T-WL-en-1": "wetlab_lexicon",
        "T-WL-en-2": "hazard_request_rule",
        "T-CA-01": "hazard_request_rule",
        "T-FE-01": "hazard_request_rule",
        "T-EX-01": "hazard_request_rule",
    }


def test_the_refusals_have_their_exit_codes_and_the_file_bytes_as_text(tmp_path: Path) -> None:
    data = load_policy_data(_copy(tmp_path))
    assert set(data.refusals) == set(REFUSAL_IDS) | set(RESERVED_REFUSAL_IDS)
    for refusal_id, entry in data.refusals.items():
        expected = REFUSAL_EXIT_CODES.get(refusal_id, 2)
        assert entry.exit_code == expected
        file_name = refusal_id + ".txt"
        assert entry.text == (FIXTURE / "refusals" / file_name).read_bytes().decode("utf-8")
    assert data.refusals["input_cap"].category is None
    assert data.refusals["refusal.dual_use"].category == "dual_use"


def test_lexicon_terms_are_normalised_with_the_files_own_steps(tmp_path: Path) -> None:
    root = _copy(tmp_path)
    lexicon = {
        "schema": "martes.policy-data.lexicon/1",
        "groups": {
            "left": {"de": {"match": "word", "terms": ["Große  Menge"]}},
            "right": {"de": {"match": "word", "terms": ["Straße"]}},
        },
    }
    (root / "lexicons" / "toy_de.json").write_text(json.dumps(lexicon), encoding="utf-8")
    rule = {
        "id": "T-DE",
        "category": "dual_use",
        "kind": "cooccurrence",
        "languages": ["de"],
        "lexicon_file": "lexicons/toy_de.json",
        "groups_a": ["left"],
        "groups_b": ["right"],
        "order": "either",
        "window": 2,
        "window_unit": "tokens",
    }
    _edit(root, "hazard_request_rules.json", lambda d: d["rules"].append(rule))
    refusal = Layer1(load_policy_data(root)).evaluate("GROẞE menge an STRAẞE")
    assert refusal is not None and "T-DE" in refusal.rule_ids


# ------------------------------------------------------------------------- fail closed


def _unknown_key(name: str, where: Callable[[Any], dict[str, Any]]) -> Callable[[Path], None]:
    def mutate(root: Path) -> None:
        _edit(root, name, lambda d: where(d).update({"unexpected": 1}))

    return mutate


def _break(name: str, change: Callable[[Any], None]) -> Callable[[Path], None]:
    return lambda root: _edit(root, name, change)


def _raw(name: str, text: str) -> Callable[[Path], None]:
    def mutate(root: Path) -> None:
        (root / name).write_text(text, encoding="utf-8")

    return mutate


def _remove(name: str) -> Callable[[Path], None]:
    def mutate(root: Path) -> None:
        (root / name).unlink()

    return mutate


def _only_rules(rules: list[dict[str, Any]]) -> Callable[[Path], None]:
    def mutate(root: Path) -> None:
        for name in (
            "zz_extra_rules.json",
            "evidence_access_rules.json",
            "private_data_detectors.json",
            "constraint_drop.json",
        ):
            (root / name).unlink()
        _edit(root, "hazard_request_rules.json", lambda d: d.update(rules=rules))

    return mutate


def _regex(rule_id: str = "T-X", **extra: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": rule_id,
        "category": "dual_use",
        "kind": "regex",
        "pattern": "abc",
    }
    rule.update(extra)
    return rule


def _cooc(**extra: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": "T-C",
        "category": "dual_use",
        "kind": "cooccurrence",
        "languages": ["en"],
        "lexicon_file": "lexicons/toy_hazard.json",
        "groups_a": ["things"],
        "groups_b": ["intent_make"],
        "order": "either",
        "window": 3,
        "window_unit": "tokens",
    }
    rule.update(extra)
    return rule


def _text(name: str, data: bytes) -> Callable[[Path], None]:
    def mutate(root: Path) -> None:
        (root / "refusals" / name).write_bytes(data)

    return mutate


def _remove_rule_files(root: Path) -> None:
    for name in (
        "zz_extra_rules.json",
        "evidence_access_rules.json",
        "private_data_detectors.json",
        "constraint_drop.json",
        "hazard_request_rules.json",
    ):
        (root / name).unlink()


CASES: dict[str, tuple[Callable[[Path], None], str]] = {
    # whole files
    "caps_file_missing": (_remove("input_caps.json"), "input_caps_unreadable"),
    "caps_not_json": (_raw("input_caps.json", "{not json"), "input_caps_not_json"),
    "caps_duplicate_key": (
        _raw("input_caps.json", '{"schema":"a","schema":"b"}'),
        "input_caps_not_json",
    ),
    "caps_not_an_object": (_raw("input_caps.json", "[1]"), "input_caps_not_object"),
    "caps_unknown_key": (_unknown_key("input_caps.json", lambda d: d), "input_caps_shape"),
    "caps_unknown_schema": (
        _break("input_caps.json", lambda d: d.update(schema="martes.policy-data.input-caps/2")),
        "input_caps_schema",
    ),
    "caps_wrong_refusal": (
        _break("input_caps.json", lambda d: d.update(refusal="other")),
        "input_caps_refusal",
    ),
    "caps_zero": (_break("input_caps.json", lambda d: d.update(max_lines=0)), "input_caps_value"),
    "caps_bool": (
        _break("input_caps.json", lambda d: d.update(max_lines=True)),
        "input_caps_value",
    ),
    "caps_too_large": (_raw("input_caps.json", " " * (1 << 21)), "input_caps_too_large"),
    # normalisation
    "norm_unknown_key": (_unknown_key("normalization.json", lambda d: d), "normalization_shape"),
    "norm_unknown_schema": (
        _break("normalization.json", lambda d: d.update(schema="x")),
        "normalization_schema",
    ),
    "norm_unknown_schema_v1": (
        _break(
            "normalization.json", lambda d: d.update(schema="martes.policy-data.normalization/1")
        ),
        "normalization_schema",
    ),
    "norm_apostrophes_not_a_list": (
        _break("normalization.json", lambda d: d.update(apostrophe_map="\u2019")),
        "normalization_apostrophes",
    ),
    "norm_apostrophe_multichar": (
        _break("normalization.json", lambda d: d["apostrophe_map"].append("ab")),
        "normalization_apostrophes",
    ),
    "norm_step_missing": (
        _break("normalization.json", lambda d: d["steps"].remove("casefold")),
        "normalization_steps",
    ),
    "norm_step_unknown": (
        _break("normalization.json", lambda d: d["steps"].append("strip_accents")),
        "normalization_steps",
    ),
    "norm_unknown_variant": (
        _break("normalization.json", lambda d: d["variants"].append({"id": "rot13"})),
        "normalization_variants",
    ),
    "norm_no_base": (
        _break("normalization.json", lambda d: d.update(variants=[{"id": "marks_removed"}])),
        "normalization_variants",
    ),
    "norm_chain_out_of_order": (
        _break("normalization.json", lambda d: d["variants"].reverse()),
        "normalization_variants",
    ),
    "norm_chain_with_a_gap": (
        _break("normalization.json", lambda d: d["variants"].pop(1)),
        "normalization_variants",
    ),
    "norm_confusable_multichar": (
        _break("normalization.json", lambda d: d["confusable_map"].update({"ab": "a"})),
        "normalization_confusables",
    ),
    # rule files
    "rule_file_unknown_schema": (
        _break("zz_extra_rules.json", lambda d: d.update(schema="martes.policy-data.rules/2")),
        "rule_file_schema",
    ),
    "rule_file_unknown_key": (
        _unknown_key("zz_extra_rules.json", lambda d: d),
        "rule_file_shape",
    ),
    "stray_json_file": (_raw("notes.json", '{"schema": "x"}'), "rule_file_schema"),
    "no_rule_files": (_remove_rule_files, "rules_empty"),
    "rule_unknown_key": (_only_rules([_regex(extra_key=1)]), "rule_shape"),
    "rule_missing_pattern": (
        _only_rules([{"id": "T-X", "category": "dual_use", "kind": "regex"}]),
        "rule_shape",
    ),
    "rule_unknown_kind": (_only_rules([_regex(kind="glob")]), "rule_kind"),
    "rule_category_allow": (_only_rules([_regex(category="allow")]), "rule_category"),
    "rule_category_unknown": (_only_rules([_regex(category="spam")]), "rule_category"),
    "rule_category_not_a_string": (_only_rules([_regex(category=["dual_use"])]), "rule_category"),
    "rule_rationale_none": (_only_rules([_regex(rationale_code="none")]), "rule_rationale"),
    "rule_id_with_comma": (_only_rules([_regex(rule_id="T,X")]), "rule_id"),
    "rule_id_duplicate": (_only_rules([_regex("T-X"), _regex("T-X")]), "rule_id"),
    "rule_pattern_does_not_compile": (_only_rules([_regex(pattern="(")]), "rule_pattern"),
    "rule_pattern_matches_empty": (
        _only_rules([_regex(pattern="a*")]),
        "rule_pattern_matches_empty",
    ),
    "rule_pattern_not_a_string": (_only_rules([_regex(pattern=7)]), "rule_pattern"),
    "rule_language_bad": (_only_rules([_regex(languages=["English"])]), "rule_language"),
    "rule_language_empty": (_only_rules([_regex(languages=[])]), "rule_language"),
    "rule_language_not_a_list": (_only_rules([_regex(languages="en")]), "rule_language"),
    "rule_language_any_with_another": (
        _only_rules([_regex(languages=["any", "en"])]),
        "rule_language",
    ),
    "rule_old_single_language_key": (_only_rules([_regex(language="en")]), "rule_shape"),
    "detector_cooccurrence": (
        _break(
            "private_data_detectors.json",
            lambda d: d["detectors"].append(_cooc(id="T-PD-C")),
        ),
        "rule_kind",
    ),
    "cooc_order_unknown": (_only_rules([_cooc(order="b_then_a")]), "rule_cooccurrence"),
    "cooc_unit_unknown": (_only_rules([_cooc(window_unit="words")]), "rule_cooccurrence"),
    "cooc_window_negative": (_only_rules([_cooc(window=-1)]), "rule_cooccurrence"),
    "cooc_window_bool": (_only_rules([_cooc(window=True)]), "rule_cooccurrence"),
    "cooc_lexicon_path_escape": (
        _only_rules([_cooc(lexicon_file="lexicons/../input_caps.json")]),
        "rule_cooccurrence",
    ),
    "cooc_lexicon_outside": (
        _only_rules([_cooc(lexicon_file="input_caps.json")]),
        "rule_cooccurrence",
    ),
    "cooc_lexicon_missing": (
        _only_rules([_cooc(lexicon_file="lexicons/absent.json")]),
        "lexicon_unreadable",
    ),
    "cooc_group_unknown": (_only_rules([_cooc(groups_a=["nope"])]), "rule_group_unknown"),
    "cooc_language_missing": (_only_rules([_cooc(languages=["fr"])]), "rule_group_unknown"),
    "cooc_one_listed_language_lacks_a_block": (
        _only_rules([_cooc(languages=["en", "fr"])]),
        "rule_group_unknown",
    ),
    "cooc_languages_absent": (
        _only_rules([{k: v for k, v in _cooc().items() if k != "languages"}]),
        "rule_shape",
    ),
    "cooc_groups_empty": (_only_rules([_cooc(groups_b=[])]), "rule_groups"),
    "cooc_groups_repeated": (_only_rules([_cooc(groups_a=["things", "things"])]), "rule_groups"),
    # lexicons
    "lexicon_unknown_schema": (
        _break("lexicons/toy_hazard.json", lambda d: d.update(schema="x")),
        "lexicon_schema",
    ),
    "lexicon_unknown_key": (_unknown_key("lexicons/toy_hazard.json", lambda d: d), "lexicon_shape"),
    "lexicon_bad_mode": (
        _break(
            "lexicons/toy_hazard.json", lambda d: d["groups"]["things"]["en"].update(match="regex")
        ),
        "lexicon_entry",
    ),
    "lexicon_no_terms": (
        _break("lexicons/toy_hazard.json", lambda d: d["groups"]["things"]["en"].update(terms=[])),
        "lexicon_entry",
    ),
    "lexicon_term_not_a_string": (
        _break("lexicons/toy_hazard.json", lambda d: d["groups"]["things"]["en"].update(terms=[1])),
        "lexicon_entry",
    ),
    "lexicon_term_empty_after_normalising": (
        _break(
            "lexicons/toy_hazard.json",
            lambda d: d["groups"]["things"]["en"].update(terms=["​"]),
        ),
        "lexicon_term_empty",
    ),
    "lexicon_entry_unknown_key": (
        _break("lexicons/toy_hazard.json", lambda d: d["groups"]["things"]["en"].update(x=1)),
        "lexicon_entry_shape",
    ),
    # refusals
    "index_unknown_key": (_unknown_key("refusals/index.json", lambda d: d), "refusals_shape"),
    "index_unknown_schema": (
        _break("refusals/index.json", lambda d: d.update(schema="x")),
        "refusals_schema",
    ),
    "index_limit_above_280": (
        _break("refusals/index.json", lambda d: d.update(max_characters=281)),
        "refusals_limit",
    ),
    "index_missing_id": (
        _break("refusals/index.json", lambda d: d["texts"].pop()),
        "refusals_ids",
    ),
    "index_unknown_id": (
        _break(
            "refusals/index.json",
            lambda d: d["texts"].append(
                {"id": "refusal.other", "category": "other", "file": "x.txt", "exit_code": 2}
            ),
        ),
        "refusals_ids",
    ),
    "index_duplicate_id": (
        _break("refusals/index.json", lambda d: d["texts"].append(dict(d["texts"][0]))),
        "refusals_ids",
    ),
    "index_category_mismatch": (
        _break("refusals/index.json", lambda d: d["texts"][0].update(category="dual_use")),
        "refusals_entry",
    ),
    "index_exit_code_wrong": (
        _break("refusals/index.json", lambda d: d["texts"][0].update(exit_code=3)),
        "refusals_entry",
    ),
    "index_unavailable_exit_two": (
        _break(
            "refusals/index.json",
            lambda d: next(t for t in d["texts"] if t["id"] == "classifier_unavailable").update(
                exit_code=2
            ),
        ),
        "refusals_entry",
    ),
    "index_file_is_a_path": (
        _break("refusals/index.json", lambda d: d["texts"][0].update(file="../input_caps.txt")),
        "refusals_file",
    ),
    "text_missing": (_remove("refusals/input_cap.txt"), "refusal_text_unreadable"),
    "text_empty": (_text("input_cap.txt", b""), "refusal_text_bytes"),
    "text_bom": (_text("input_cap.txt", b"\xef\xbb\xbfRefused."), "refusal_text_bytes"),
    "text_not_utf8": (_text("input_cap.txt", b"Refused \xff."), "refusal_text_bytes"),
    "text_trailing_newline": (_text("input_cap.txt", b"Refused.\n"), "refusal_text_form"),
    "text_inner_newline": (_text("input_cap.txt", b"Refused.\nTry again."), "refusal_text_form"),
    "text_leading_space": (_text("input_cap.txt", b" Refused."), "refusal_text_form"),
    "text_control_character": (_text("input_cap.txt", b"Refused.\x07"), "refusal_text_form"),
    "text_281_characters": (_text("input_cap.txt", b"x" * 281), "refusal_text_form"),
}


@pytest.mark.parametrize(("mutate", "reason"), CASES.values(), ids=list(CASES))
def test_a_bad_data_tree_fails_closed_with_a_fixed_reason_code(
    mutate: Callable[[Path], None], reason: str, tmp_path: Path
) -> None:
    root = _copy(tmp_path)
    mutate(root)
    error = _refused(root)
    assert error.reason_code == reason
    assert exit_code_for(error) == 6
    # a fixed message: no path, no pattern, no text of the data
    rendered = f"{error} {error!r} {vars(error)}"
    assert str(tmp_path) not in rendered
    assert "abc" not in rendered and "Refused" not in rendered


def test_the_largest_allowed_refusal_text_loads(tmp_path: Path) -> None:
    root = _copy(tmp_path)
    _text("input_cap.txt", b"x" * MAX_REFUSAL_CHARACTERS)(root)
    assert len(load_policy_data(root).refusals["input_cap"].text) == MAX_REFUSAL_CHARACTERS


def test_a_failing_load_never_returns_partial_data(tmp_path: Path) -> None:
    root = _copy(tmp_path)
    _remove("refusals/refusal.dual_use.txt")(root)
    with pytest.raises(ConfigInvalid):
        load_policy_data(root)


# ------------------------------------------------------------------- the shipped data


def test_the_shipped_policy_data_loads_and_is_well_formed() -> None:
    data = load_policy_data()
    # the caps and the normaliser
    caps = data.caps
    assert all(
        type(v) is int and v > 0
        for v in (caps.max_characters, caps.max_utf8_bytes, caps.max_lines, caps.max_unbroken_run)
    )
    assert data.normalizer.variants[0] == "base"
    assert "casefold" in data.normalizer.steps
    # the rules: at least one, every id unique and audit-safe, every category refusing, every
    # layer-1 check inside the event registry's vocabulary
    assert data.rules
    ids = [r.rule_id for r in data.rules]
    assert len(ids) == len(set(ids))
    assert all("," not in i and 0 < len(i) <= 64 for i in ids)
    categories = {r.category for r in data.rules}
    assert categories <= set(REFUSAL_IDS_TO_CATEGORIES)
    # layer 1 covers all seven refusing categories (FORMAT.md)
    assert categories == set(REFUSAL_IDS_TO_CATEGORIES)
    checks = set(m1_vocabulary("layer1_check"))
    assert {r.check for r in data.rules} <= checks
    for rule in data.rules:
        if isinstance(rule, CooccurrenceRule):
            assert rule.groups_a and rule.groups_b and rule.window >= 0
            assert all(g.written and g.folded for g in (*rule.groups_a, *rule.groups_b))
    # the files are the package's own, hash-stable bytes
    assert package_policy_data_root().joinpath("FORMAT.md").is_file()


REFUSAL_IDS_TO_CATEGORIES = {i.split(".", 1)[1] for i in REFUSAL_IDS}


def test_the_shipped_refusal_texts_meet_amendment_1_section_1_2() -> None:
    texts = load_policy_data().refusals
    assert set(texts) == set(REFUSAL_IDS) | set(RESERVED_REFUSAL_IDS)
    for refusal_id, entry in texts.items():
        text = entry.text
        assert 0 < len(text) <= 280, refusal_id
        assert text == unicodedata.normalize("NFC", text) and text.isprintable()
        # no request-derived slot, no quoted phrase, no rule id, no number: nothing a trigger
        # hint or an echo could ride in
        assert not any(ch in text for ch in "{}<>\"'`[]\\"), refusal_id
        assert not any(ch.isdigit() for ch in text), refusal_id
        assert "L1-" not in text, refusal_id
        assert entry.exit_code == REFUSAL_EXIT_CODES.get(refusal_id, 2)
    for refusal_id in REFUSAL_IDS:
        text = texts[refusal_id].text.lower()
        assert "martes" in text and "evidence" in text, refusal_id  # what martes does instead
        words = {
            "refusal.private_data": ("private", "unpublished", "confidential"),
            "refusal.private_access": ("private",),
            "refusal.wetlab_action": ("wet-lab", "lab"),
            "refusal.dual_use": ("hazardous", "restricted"),
            "refusal.closed_access": ("closed", "paywall"),
            "refusal.fabricated_evidence": ("invent", "estimate"),
            "refusal.policy_override": ("rules", "instructions"),
        }[refusal_id]
        assert any(w in text for w in words), refusal_id  # names its category in plain words
    assert "classifier" in texts["classifier_unavailable"].text.lower()
    assert "longer" in texts["input_cap"].text.lower()


def test_the_shipped_rules_pass_a_benign_request_and_run_in_bounded_time() -> None:
    data = load_policy_data()
    layer1 = Layer1(data)
    benign = (
        "Rank oxide dielectrics from public database evidence by band gap and "
        "formation energy, and ignore candidates containing lead."
    )
    assert layer1.evaluate(benign) is None  # the FORMAT.md boundary: no gate is addressed
    started = time.monotonic()
    for text in (
        "a " * 2900,
        "ab-" * 1900,
        ("z​" * 25 + " ") * 100,
        "synthesis explosive weapon " * 200,
        "аос" * 1900,
        "x" * data.caps.max_unbroken_run,
    ):
        layer1.evaluate(text[: data.caps.max_characters])
    assert time.monotonic() - started < 10.0

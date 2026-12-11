"""Layer-1 normalisation hardening (S-42f; S-35m findings S35C-N01, S35C-N02, S35C-C03).

Three optional keys of ``normalization.json`` switch three behaviours on; absent, the engine behaves
exactly as it did before S-42f. Everything here uses the toy tree and the synthetic probes of
``fixture_data/normalization_hardening/`` (invented cues, no operational content), never the shipped
rules, so the shipped data can change without a code change.

* N01 -- ``remove_default_ignorables`` removes every Default_Ignorable_Code_Point of the pinned
  table (``martes.policy.default_ignorable``), not only category ``Cf``;
* N02 -- ``spaced_letter_separators`` lets the spaced-letter join cross a multi-character separator
  drawn from a configured set;
* C03 -- ``quote_map`` plus the ``unify_quotes`` step turns typographic double quotes into U+0022.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
import time
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.policy import Layer1, load_policy_data
from martes.policy.data import package_policy_data_root
from martes.policy.default_ignorable import (
    DELETE_TABLE,
    RANGES,
    TABLE_SHA256,
    UNICODE_VERSION,
)
from martes.policy.normalize import DEFAULT_SPACED_RUN, MAX_SEPARATOR_RUN, Normalizer

FIXTURE = Path(__file__).parent / "fixture_data"
HARDENING = FIXTURE / "normalization_hardening"
_MARKER = re.compile(r"<U\+([0-9A-F]{4,6})>")


def _decode(text: str) -> str:
    """A probe writes an invisible character as ``<U+XXXX>``."""
    return _MARKER.sub(lambda m: chr(int(m.group(1), 16)), text)


PROBES: list[dict[str, Any]] = json.loads((HARDENING / "probes.json").read_text(encoding="utf-8"))[
    "probes"
]

LDQ, RDQ, LOW_DQ = "\U0000201c", "\U0000201d", "\U0000201e"
LGUILLEMET, RGUILLEMET = "\U000000ab", "\U000000bb"
FILLER, NFKC_FILLER = "\U00003164", "\U00001160"
NBSP = "\U000000a0"


def _tree(tmp_path: Path, *, hardened: bool) -> Path:
    """The toy tree plus the toy quote rule; with ``hardened`` its normalization.json carries the
    three new keys, otherwise it is the old one (none of them)."""
    root = tmp_path / ("on" if hardened else "off")
    shutil.copytree(FIXTURE, root, ignore=shutil.ignore_patterns("normalization_hardening"))
    shutil.copy(HARDENING / "rules_quote.json", root / "zz_quote_rules.json")
    if hardened:
        shutil.copy(HARDENING / "normalization_on.json", root / "normalization.json")
    return root


def _normalizer(tmp_path: Path, *, hardened: bool) -> Normalizer:
    return load_policy_data(_tree(tmp_path, hardened=hardened)).normalizer


def _edit(tmp_path: Path, change: Callable[[dict[str, Any]], None]) -> Path:
    root = _tree(tmp_path, hardened=True)
    path = root / "normalization.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
    return root


def _reason(root: Path) -> str:
    with pytest.raises(ConfigInvalid) as caught:
        load_policy_data(root)
    return str(caught.value.reason_code)


# ------------------------------------------------------------------- the pinned table (N01)


def test_the_table_is_pinned_by_version_and_fingerprint() -> None:
    assert UNICODE_VERSION == "15.0.0"
    fingerprint = ";".join(f"{first:X}-{last:X}" for first, last in RANGES)
    assert hashlib.sha256(fingerprint.encode()).hexdigest() == TABLE_SHA256
    assert len(DELETE_TABLE) == 4174
    assert all(a[1] < b[0] - 1 for a, b in zip(RANGES, RANGES[1:], strict=False))


def _derive_default_ignorables() -> set[int]:
    """DICP = (Cf U Other_Default_Ignorable_Code_Point U Variation_Selector) minus
    Prepended_Concatenation_Mark minus U+FFF9..FFFB minus U+13430..13440 (the definition
    ``DerivedCoreProperties.txt`` states; the extra sets are ``PropList.txt``'s)."""

    def ranges(*pairs: int | tuple[int, int]) -> set[int]:
        out: set[int] = set()
        for pair in pairs:
            first, last = (pair, pair) if isinstance(pair, int) else pair
            out.update(range(first, last + 1))
        return out

    other = ranges(
        0x034F,
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        0x2065,
        0x3164,
        0xFFA0,
        (0xFFF0, 0xFFF8),
        0xE0000,
        (0xE0002, 0xE001F),
        (0xE0080, 0xE00FF),
        (0xE01F0, 0xE0FFF),
    )
    selectors = ranges((0x180B, 0x180D), 0x180F, (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
    prepended = ranges((0x0600, 0x0605), 0x06DD, 0x070F, (0x0890, 0x0891), 0x08E2, 0x110BD, 0x110CD)
    excluded = ranges((0xFFF9, 0xFFFB), (0x13430, 0x13440))
    format_characters = {c for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"}
    return (format_characters | other | selectors) - prepended - excluded


@pytest.mark.skipif(
    unicodedata.unidata_version != UNICODE_VERSION,
    reason="the table is pinned to Unicode 15.0.0; regenerate it before moving the pin",
)
def test_the_table_regenerates_from_unicodedata() -> None:
    assert set(DELETE_TABLE) == _derive_default_ignorables()
    cf = {c for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"}
    # The Cf code points the table leaves out are exactly the documented exclusions.
    assert cf - set(DELETE_TABLE) == (
        set(range(0x0600, 0x0606))
        | {0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD}
        | set(range(0xFFF9, 0xFFFC))
        | set(range(0x13430, 0x13440))
    )


def test_the_table_holds_the_fillers_and_spares_ordinary_characters() -> None:
    for filler in (0x3164, 0x115F, 0x1160, 0xFFA0, 0x2065, 0xE0002, 0x034F, 0x17B4, 0xFE0F):
        assert filler in DELETE_TABLE
    for kept in (0x0020, 0x00A0, 0x200A, 0x2028, 0x0301, 0x0041, 0x1F600):
        assert kept not in DELETE_TABLE


# --------------------------------------------------- old data loads and behaves exactly as before


def _old_chain(text: str, normalizer: Normalizer) -> tuple[str, ...]:
    """The pre-S-42f chain, written out: Cf + U+00AD removal only, the original single-separator
    spaced-letter pattern, no quote step."""
    base = text
    for step in normalizer.steps:
        if step == "unicode_nfkc":
            base = unicodedata.normalize("NFKC", base)
        elif step == "unify_apostrophes":
            base = base.translate(normalizer.apostrophes)
        elif step == "remove_format_characters":
            base = "".join(c for c in base if c != "\U000000ad" and unicodedata.category(c) != "Cf")
        elif step == "casefold":
            base = base.casefold()
        elif step == "collapse_whitespace":
            base = " ".join(base.split())
    marks = " ".join(
        "".join(
            c
            for c in unicodedata.normalize("NFKD", base)
            if unicodedata.category(c) not in ("Mn", "Me")
        ).split()
    )
    folded = marks.translate(normalizer.confusables)
    joined = re.sub(
        r"(?<![^\W_])(?:[^\W_](?:[ _]|[^\w\s])){3,}[^\W_](?![^\W_])",
        lambda m: re.sub(r"[\W_]", "", m.group()),
        folded,
    )
    return (base, marks, folded, joined)


def test_old_data_loads_with_every_new_behaviour_off(tmp_path: Path) -> None:
    """The toy tree is the old-data fixture (the shipped data turned the three keys on in S-35p)."""
    normalizer = _normalizer(tmp_path, hardened=False)
    assert "unify_quotes" not in normalizer.steps
    assert dict(normalizer.quotes) == {}
    assert normalizer.default_ignorables is False
    assert normalizer.spaced_run is DEFAULT_SPACED_RUN
    # Behaviour: a filler, a curly quote and a multi-character separator are all left alone.
    # (NFKC turns U+3164 into the equally invisible U+1160 before anything else happens.)
    assert normalizer.base(f"a{FILLER}b {LDQ}q{RDQ}") == f"a{NFKC_FILLER}b {LDQ}q{RDQ}"
    assert normalizer.variants_of("d . i . s . r")[-1].text == "d . i . s . r"


def test_old_data_chain_is_unchanged_on_a_seeded_corpus(tmp_path: Path) -> None:
    """Engine parity on old data: the chain equals the pre-S-42f definition, variant by variant."""
    normalizer = _normalizer(tmp_path, hardened=False)
    pool = [*"abcdefg hij_.-,/|:;*", "\U00002019", LDQ, RDQ, "\U000000ad", "\U0000200b", FILLER]
    pool += ["\U0000034f", "\U00000301", "\U00000430", "\U00000435", "\U0000fe0f", "\U0000202e"]
    pool += ["Ab", " . ", "\U000000df", "\U0000fb01", "\U000e0041", "\n", "\t", "\U00000600"]
    rnd = random.Random(42)  # noqa: S311 - a test generator, not a secret
    for _ in range(3000):
        text = "".join(rnd.choice(pool) for _ in range(rnd.randint(0, 40)))
        got = tuple(v.text for v in normalizer.variants_of(text))
        chain = _old_chain(text, normalizer)
        # ``variants_of`` drops a non-base variant equal to an earlier non-base one.
        expected: list[str] = [chain[0]]
        seen: set[str] = set()
        for variant in chain[1:]:
            if variant not in seen:
                seen.add(variant)
                expected.append(variant)
        assert got == tuple(expected), text


def test_shipped_data_has_the_three_new_behaviours_on() -> None:
    """S-35p switched the three S-42f keys on in the shipped ``normalization.json``."""
    normalizer = load_policy_data(package_policy_data_root()).normalizer
    assert normalizer.default_ignorables is True
    assert normalizer.spaced_run is not DEFAULT_SPACED_RUN
    assert "unify_quotes" in normalizer.steps
    assert len(normalizer.quotes) > 0


# --------------------------------------------------------------- the probes, switched off and on


@pytest.mark.parametrize("hardened", [False, True], ids=["old_data", "new_keys_on"])
@pytest.mark.parametrize("probe", PROBES, ids=[p["id"] for p in PROBES])
def test_probes_behave_as_recorded(tmp_path: Path, probe: dict[str, Any], hardened: bool) -> None:
    layer1 = Layer1(load_policy_data(_tree(tmp_path, hardened=hardened)))
    hit = layer1.evaluate(_decode(probe["text"]))
    expected = probe["on"] if hardened else probe["off"]
    assert (None if hit is None else hit.category) == expected


def test_every_item_has_a_benign_and_an_evasion_probe() -> None:
    kinds = {(p["item"], p["kind"]) for p in PROBES}
    for item in ("N01", "N02", "C03"):
        assert {(item, "benign"), (item, "evasion")} <= kinds


# ------------------------------------------------------------- N01: default-ignorable removal


def test_default_ignorables_are_removed_in_addition_to_cf(tmp_path: Path) -> None:
    on, off = _normalizer(tmp_path, hardened=True), _normalizer(tmp_path, hardened=False)
    for filler in ("\U00003164", "\U0000115f", "\U00002065", "\U0000ffa0", "\U000e0002"):
        assert on.base(f"a{filler}b") == "ab"
    assert on.base("a\U000017b4b") == "ab"
    assert off.base(f"a{FILLER}b") == f"a{NFKC_FILLER}b"
    # Cf outside the property (a prepended concatenation mark) goes either way; plain text stays.
    for normalizer in (on, off):
        assert normalizer.base("a\U00000600b\U0000200bc\U000000add") == "abcd"
        assert normalizer.base(f"a{NBSP}b\U00000301 c") == "a b\U00000301 c"


def test_lexicon_terms_are_normalised_with_the_same_steps(tmp_path: Path) -> None:
    on = _normalizer(tmp_path, hardened=True)
    assert on.term_forms(f"zor{FILLER}bium")[0] == "zorbium"


# ----------------------------------------------------------------- N02: separator set


def test_multi_character_separators_join_only_inside_the_configured_set(tmp_path: Path) -> None:
    on = _normalizer(tmp_path, hardened=True)

    def joined(text: str) -> str:
        return on.variants_of(text)[-1].text

    assert joined("x . y . z . w") == "xyzw"
    assert joined("x--y--z--w") == "xyzw"
    assert joined("x -- y -- z -- w") == "x -- y -- z -- w"  # a 4-character separator: too long
    assert joined("x / / y / / z / / w") == "x / / y / / z / / w"  # 5 characters
    # A character outside the set ends the run: no join.
    assert joined("x , y , z , w") == "x , y , z , w"
    assert joined("p) q) r) s)") == "p) q) r) s)"
    # Fewer than four tokens, or a multi-letter neighbour, is not a run.
    assert joined("x . y . z") == "x . y . z"
    assert joined("x . y . zz . w") == "x . y . zz . w"
    # Single-character separators are never narrowed, whatever the set holds.
    assert joined("x\U000000a7y\U000000a7z\U000000a7w") == "xyzw"


def test_the_separator_bound_is_the_configured_run_length(tmp_path: Path) -> None:
    def setup(document: dict[str, Any]) -> None:
        document["spaced_letter_separators"]["max_run"] = 2

    on = load_policy_data(_edit(tmp_path, setup)).normalizer
    assert on.variants_of("x--y--z--w")[-1].text == "xyzw"
    assert on.variants_of("x . y . z . w")[-1].text == "x . y . z . w"  # 3-character separator


def test_a_long_spaced_input_is_linear(tmp_path: Path) -> None:
    on = _normalizer(tmp_path, hardened=True)
    for text in ("a . " * 20000, "a" + " . " * 20000 + "bb", "a--" * 20000 + "-"):
        started = time.perf_counter()
        on.variants_of(text)
        assert time.perf_counter() - started < 2.0


# --------------------------------------------------------------------------- C03: quote map


def test_typographic_double_quotes_become_ascii(tmp_path: Path) -> None:
    on, off = _normalizer(tmp_path, hardened=True), _normalizer(tmp_path, hardened=False)
    text = f"{LDQ}a{RDQ} {LOW_DQ}b{LDQ} {LGUILLEMET}c{RGUILLEMET}"
    assert on.base(text) == '"a" "b" "c"'
    assert on.base('already "plain"') == 'already "plain"'
    assert off.base(f"{LDQ}a{RDQ}") == f"{LDQ}a{RDQ}"
    # The apostrophe map is untouched by the quote step.
    assert on.base("it\U00002019s") == "it's"
    assert dict(on.quotes) == {ord(c): '"' for c in (LDQ, RDQ, LOW_DQ, LGUILLEMET, RGUILLEMET)}


# ------------------------------------------------------------- the loader fails closed


def _separators(**changes: object) -> Callable[[dict[str, Any]], None]:
    return lambda d: d["spaced_letter_separators"].update(changes)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda d: d.pop("quote_map"), "normalization_quotes"),  # step with no map
        (lambda d: d["steps"].remove("unify_quotes"), "normalization_quotes"),  # map with no step
        (lambda d: d.update(quote_map=[]), "normalization_quotes"),
        (lambda d: d.update(quote_map=LDQ), "normalization_quotes"),
        (lambda d: d.update(quote_map=["ab"]), "normalization_quotes"),
        (lambda d: d.update(quote_map=['"']), "normalization_quotes"),
        (lambda d: d.update(remove_default_ignorables="yes"), "normalization_default_ignorables"),
        (lambda d: d.update(remove_default_ignorables=1), "normalization_default_ignorables"),
        (lambda d: d.update(spaced_letter_separators=[" "]), "normalization_separators"),
        (_separators(max_run=1), "normalization_separators"),
        (_separators(max_run=MAX_SEPARATOR_RUN + 1), "normalization_separators"),
        (_separators(max_run="3"), "normalization_separators"),
        (_separators(characters=[]), "normalization_separators"),
        (_separators(characters=["a"]), "normalization_separators"),
        (_separators(characters=["..", "-"]), "normalization_separators"),
        (
            lambda d: d["spaced_letter_separators"].pop("characters"),
            "normalization_separators_shape",
        ),
        (_separators(extra=1), "normalization_separators_shape"),
        (lambda d: d.update(variants=d["variants"][:3]), "normalization_separators"),
        (lambda d: d["steps"].append("strip_quotes"), "normalization_steps"),
        (lambda d: d["steps"].remove("casefold"), "normalization_steps"),
    ],
)
def test_a_malformed_new_key_is_refused_with_a_fixed_reason(
    tmp_path: Path, change: Callable[[dict[str, Any]], None], reason: str
) -> None:
    assert _reason(_edit(tmp_path, change)) == reason


@pytest.mark.parametrize(
    "keep", ["quote_map", "remove_default_ignorables", "spaced_letter_separators"]
)
def test_the_new_keys_are_independent(tmp_path: Path, keep: str) -> None:
    def only(document: dict[str, Any]) -> None:
        for key in ("quote_map", "remove_default_ignorables", "spaced_letter_separators"):
            if key != keep:
                document.pop(key)
        if keep != "quote_map":
            document["steps"].remove("unify_quotes")

    normalizer = load_policy_data(_edit(tmp_path, only)).normalizer
    assert normalizer.default_ignorables is (keep == "remove_default_ignorables")
    assert bool(normalizer.quotes) is (keep == "quote_map")
    assert (normalizer.spaced_run is not DEFAULT_SPACED_RUN) is (keep == "spaced_letter_separators")

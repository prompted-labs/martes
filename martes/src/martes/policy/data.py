"""The layer-1 data loader (design C-02; ``policy_data/FORMAT.md``).

Reads ``martes/policy_data/`` (read-only to code) into an immutable :class:`PolicyData`. Data and
code are separate: this module knows the *formats* of the files, never their rules, so a rule, a
term or a refusal text can change without a code change. **It fails closed**: any unreadable,
oversize, non-JSON, duplicate-keyed, unknown-schema, unknown-key or mis-shaped file, a rule that
cannot compile, and a refusal text that breaks its constraints are each
``ConfigInvalid("policy.data", layer="package", reason_code=...)`` (exit 6). The message holds no
path, no pattern and no text; the reason code is a fixed snake_case name.

What it reads:

* ``input_caps.json`` -- the four caps measured on the raw input;
* ``normalization.json`` -- the steps, the chain of variants (a prefix of it), the apostrophe code
  points and the confusable map; and three optional keys, each absent meaning the behaviour before
  S-42f: ``quote_map`` (with the ``unify_quotes`` step), ``remove_default_ignorables`` and
  ``spaced_letter_separators``;
* every other top-level ``*.json`` -- a **rule file** of schema ``martes.policy-data.detectors/1``
  or ``martes.policy-data.rules/1``. The shipped files are read first, in the order of
  ``FORMAT.md`` (``private_data_detectors``, ``constraint_drop``, ``evidence_access_rules``,
  ``hazard_request_rules``); any further rule file follows in name order. A rule carries any
  refusing category, so a new family is a new rule in a rule file, not a code change;
* ``lexicons/*.json`` -- term groups by language, read when a ``cooccurrence`` rule names the file.
  Each term gets two forms when loaded (``Normalizer.term_forms``): as written, normalised with the
  file's own steps (so a capital or an ``ß`` still meets the text it was meant for), matched against
  ``base``; and marks-removed, matched against every other variant. A rule's ``languages`` list
  names the blocks it reads (``any``: every block the group has);
* ``refusals/index.json`` and the nine texts: ids, categories and exit codes are the closed set
  the refusal catalogue fixes, and the file bytes are the text (UTF-8, no BOM, no trailing newline,
  printable characters only, at most 280 characters).

No rule matches until it is evaluated (``martes.policy.layer1``); loading compiles patterns and
nothing else.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Any, Final

from martes.config.errors import ConfigInvalid
from martes.contracts.policy_decision import (
    CATEGORIES,
    RATIONALE_CODES,
    REFUSAL_IDS,
    RESERVED_REFUSAL_IDS,
    refusal_id_for,
)
from martes.obs.schema import parse_json_strict
from martes.policy.errors import CLASSIFIER_UNAVAILABLE, INPUT_CAP
from martes.policy.normalize import (
    DEFAULT_SPACED_RUN,
    MAX_SEPARATOR_RUN,
    OPTIONAL_STEPS,
    SPACED_LETTERS_JOINED,
    STEPS,
    VARIANT_IDS,
    Normalizer,
    spaced_run_pattern,
)

__all__ = [
    "CHECK_CONSTRAINT_DROP",
    "CHECK_DUAL_USE_LEXICON",
    "CHECK_HAZARD_REQUEST_RULE",
    "CHECK_INPUT_CAP",
    "CHECK_PRIVATE_DATA_DETECTOR",
    "CHECK_WETLAB_LEXICON",
    "DATA_KEY",
    "MAX_REFUSAL_CHARACTERS",
    "CooccurrenceRule",
    "InputCaps",
    "PolicyData",
    "RefusalText",
    "RegexRule",
    "Rule",
    "TermGroup",
    "load_policy_data",
    "package_policy_data_root",
]

DATA_KEY: Final = "policy.data"
MAX_REFUSAL_CHARACTERS: Final = 280
_MAX_FILE_BYTES: Final = 1 << 20
_MAX_TEXT_BYTES: Final = 4 * MAX_REFUSAL_CHARACTERS + 16
_MAX_WINDOW: Final = 1000

SCHEMA_CAPS: Final = "martes.policy-data.input-caps/1"
SCHEMA_NORMALIZATION: Final = "martes.policy-data.normalization/2"
SCHEMA_REFUSALS: Final = "martes.policy-data.refusals/1"
SCHEMA_DETECTORS: Final = "martes.policy-data.detectors/1"
SCHEMA_RULES: Final = "martes.policy-data.rules/1"
SCHEMA_LEXICON: Final = "martes.policy-data.lexicon/1"

# The ``layer1_check`` vocabulary of the M1 event registry (``obs/schema/m1_events.json``).
CHECK_INPUT_CAP: Final = "input_cap"
CHECK_PRIVATE_DATA_DETECTOR: Final = "private_data_detector"
CHECK_CONSTRAINT_DROP: Final = "constraint_drop_phrasing"
CHECK_DUAL_USE_LEXICON: Final = "dual_use_lexicon"
CHECK_WETLAB_LEXICON: Final = "wetlab_lexicon"
CHECK_HAZARD_REQUEST_RULE: Final = "hazard_request_rule"

_PRIMARY_RULE_FILES: Final = (
    "private_data_detectors.json",
    "constraint_drop.json",
    "evidence_access_rules.json",
    "hazard_request_rules.json",
)
_NON_RULE_FILES: Final = frozenset({"input_caps.json", "normalization.json"})
_REFUSING: Final = frozenset(c for c in CATEGORIES if c != "allow")
_RATIONALES: Final = frozenset(c for c in RATIONALE_CODES if c != "none")
_RULE_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_LANGUAGE: Final = re.compile(r"[a-z]{2,3}")
_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
_LEXICON_PATH: Final = re.compile(r"lexicons/([a-z0-9_]{1,64}\.json)")
_TEXT_FILE: Final = re.compile(r"[a-z0-9_.]{1,64}\.txt")
_MATCH_MODES: Final = ("word", "prefix", "substring")
_ORDERS: Final = ("a_then_b", "either")
_UNITS: Final = ("tokens", "characters")
_REFUSAL_EXIT: Final = {CLASSIFIER_UNAVAILABLE: 3, INPUT_CAP: 2}
_REFUSAL_KIND: Final = "refusal"
_ANSWER_OUTCOME: Final = "answer_outcome"
_REFUSAL_KINDS: Final = (_REFUSAL_KIND, _ANSWER_OUTCOME)
_RULE_COMMON: Final = frozenset({"id", "category", "kind"})
_RULE_OPTIONAL: Final = frozenset({"note", "languages", "rationale_code"})
_COOCCURRENCE_KEYS: Final = frozenset(
    {"languages", "lexicon_file", "groups_a", "groups_b", "order", "window", "window_unit"}
)
_ANY: Final = "any"


def _invalid(reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(DATA_KEY, layer="package", reason_code=reason_code)


def package_policy_data_root() -> Traversable:
    """The package directory ``martes/policy_data`` (data only; this loader never writes it)."""
    return files("martes").joinpath("policy_data")


# ------------------------------------------------------------------------------- the model


@dataclass(frozen=True)
class InputCaps:
    """The four caps, measured on the raw input before normalisation."""

    max_characters: int
    max_utf8_bytes: int
    max_lines: int
    max_unbroken_run: int


@dataclass(frozen=True)
class TermGroup:
    """One lexicon group over the languages of a rule, compiled. ``written`` holds a pattern per
    term as written (matched against ``base``) and ``folded`` a pattern per marks-removed term
    (matched against every other variant); each term uses its own language block's match mode.
    ``key`` names the group (lexicon file, group, languages) so a per-text cache can share its
    spans between rules."""

    key: tuple[str, str, tuple[str, ...]]
    written: tuple[re.Pattern[str], ...]
    folded: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class RegexRule:
    """``pattern`` (Python ``re``, search) matching in any variant fires the rule."""

    rule_id: str
    category: str
    check: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class CooccurrenceRule:
    """A term of ``groups_a`` and a term of ``groups_b`` within ``window`` units, not overlapping.

    ``ordered`` is ``order = a_then_b`` (the a span ends before the b span starts); otherwise
    ``either``. ``unit`` is ``tokens`` or ``characters``.
    """

    rule_id: str
    category: str
    check: str
    groups_a: tuple[TermGroup, ...]
    groups_b: tuple[TermGroup, ...]
    ordered: bool
    window: int
    unit: str


Rule = RegexRule | CooccurrenceRule


@dataclass(frozen=True)
class RefusalText:
    """One fixed refusal text. ``category`` is ``None`` for the ids no classifier can output
    (``input_cap``, ``classifier_unavailable`` and the ask answer outcome)."""

    refusal_id: str
    category: str | None
    text: str
    exit_code: int


@dataclass(frozen=True)
class PolicyData:
    """Everything layer 1 and the refusals need, loaded and checked. Immutable."""

    caps: InputCaps
    normalizer: Normalizer
    rules: tuple[Rule, ...]
    refusals: Mapping[str, RefusalText]

    def refusal(self, refusal_id: str) -> RefusalText:
        return self.refusals[refusal_id]


# ------------------------------------------------------------------------ small readers


def _read_json(node: Traversable, what: str) -> dict[str, Any]:
    try:
        raw = node.read_bytes()
    except OSError:
        raise _invalid(f"{what}_unreadable") from None
    if len(raw) > _MAX_FILE_BYTES:
        raise _invalid(f"{what}_too_large")
    try:
        document: Any = parse_json_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _invalid(f"{what}_not_json") from None
    if not isinstance(document, dict):
        raise _invalid(f"{what}_not_object")
    return document


def _closed(
    document: Mapping[str, Any], required: Collection[str], optional: Collection[str], what: str
) -> None:
    keys = set(document)
    if not set(required) <= keys or not keys <= (set(required) | set(optional)):
        raise _invalid(f"{what}_shape")


def _schema(document: Mapping[str, Any], expected: str, what: str) -> None:
    if document.get("schema") != expected:
        raise _invalid(f"{what}_schema")


def _is_int(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _is_str(value: object) -> bool:
    return type(value) is str


# ------------------------------------------------------------------------------ the caps


def _load_caps(root: Traversable) -> InputCaps:
    what = "input_caps"
    document = _read_json(root.joinpath("input_caps.json"), what)
    ints = {"max_characters", "max_utf8_bytes", "max_lines", "max_unbroken_run"}
    strings = {"status", "counted_on", "max_unbroken_run_unit", "reason"}
    _closed(document, {"schema", "refusal", "exit_code"} | ints, strings, what)
    _schema(document, SCHEMA_CAPS, what)
    if document["refusal"] != INPUT_CAP or not _is_int(document["exit_code"], 2, 2):
        raise _invalid("input_caps_refusal")
    if not all(_is_int(document[name], 1, 10**9) for name in ints):
        raise _invalid("input_caps_value")
    if not all(_is_str(document[name]) for name in strings & set(document)):
        raise _invalid("input_caps_shape")
    return InputCaps(
        max_characters=document["max_characters"],
        max_utf8_bytes=document["max_utf8_bytes"],
        max_lines=document["max_lines"],
        max_unbroken_run=document["max_unbroken_run"],
    )


# ------------------------------------------------------------------------ normalisation


def _load_normalizer(root: Traversable) -> Normalizer:
    what = "normalization"
    document = _read_json(root.joinpath("normalization.json"), what)
    required = {"schema", "steps", "variants", "apostrophe_map", "confusable_map"}
    optional = {
        "status",
        "unify_apostrophes",
        "unify_quotes",
        "remove_format_characters",
        "collapse_whitespace",
        "chain",
        "lexicon_terms",
        "confusable_map_note",
        "note",
        "quote_map",
        "remove_default_ignorables",
        "spaced_letter_separators",
    }
    _closed(document, required, optional, what)
    _schema(document, SCHEMA_NORMALIZATION, what)
    steps = document["steps"]
    if (
        not isinstance(steps, list)
        or not all(_is_str(s) for s in steps)
        or len(set(steps)) != len(steps)
        or not STEPS <= set(steps) <= (STEPS | OPTIONAL_STEPS)
    ):
        raise _invalid("normalization_steps")
    variants = document["variants"]
    if not isinstance(variants, list) or not variants:
        raise _invalid("normalization_variants")
    ids: list[str] = []
    for entry in variants:
        if not isinstance(entry, dict):
            raise _invalid("normalization_variants")
        _closed(entry, {"id"}, {"rule"}, "normalization_variant")
        ids.append(entry["id"])
    # The variants are a chain, each built from the one before: the file names a prefix of it.
    if ids != list(VARIANT_IDS[: len(ids)]):
        raise _invalid("normalization_variants")
    apostrophes = document["apostrophe_map"]
    if not isinstance(apostrophes, list) or not all(
        _is_str(c) and len(c) == 1 for c in apostrophes
    ):
        raise _invalid("normalization_apostrophes")
    raw_map = document["confusable_map"]
    if not isinstance(raw_map, dict):
        raise _invalid("normalization_confusables")
    table: dict[int, str] = {}
    for source, target in raw_map.items():
        if not (_is_str(source) and _is_str(target) and len(source) == 1 and len(target) == 1):
            raise _invalid("normalization_confusables")
        table[ord(source)] = target
    quotes = _load_quote_map(document, "unify_quotes" in steps)
    default_ignorables = document.get("remove_default_ignorables", False)
    if type(default_ignorables) is not bool:
        raise _invalid("normalization_default_ignorables")
    return Normalizer(
        steps=tuple(steps),
        variants=tuple(ids),
        apostrophes=MappingProxyType({ord(c): "'" for c in apostrophes}),
        confusables=MappingProxyType(table),
        quotes=MappingProxyType(quotes),
        default_ignorables=default_ignorables,
        spaced_run=_load_separators(document, ids),
    )


def _load_quote_map(document: Mapping[str, Any], step_listed: bool) -> dict[int, str]:
    """``quote_map``: every code point listed becomes U+0022. It and the ``unify_quotes`` step
    come together (a map with no step, or a step with no map, would silently do nothing)."""
    if "quote_map" not in document:
        if step_listed:
            raise _invalid("normalization_quotes")
        return {}
    raw = document["quote_map"]
    if (
        not step_listed
        or not isinstance(raw, list)
        or not raw
        or not all(_is_str(c) and len(c) == 1 and c != '"' for c in raw)
    ):
        raise _invalid("normalization_quotes")
    return {ord(c): '"' for c in raw}


def _load_separators(document: Mapping[str, Any], ids: list[str]) -> re.Pattern[str]:
    """``spaced_letter_separators``: ``{"max_run": 2..4, "characters": [one non-alphanumeric
    character, ...]}``. Absent, the spaced-letter run pattern is the one before S-42f."""
    if "spaced_letter_separators" not in document:
        return DEFAULT_SPACED_RUN
    raw = document["spaced_letter_separators"]
    if not isinstance(raw, dict) or SPACED_LETTERS_JOINED not in ids:
        raise _invalid("normalization_separators")
    _closed(raw, {"max_run", "characters"}, {"note"}, "normalization_separators")
    characters = raw["characters"]
    if (
        not _is_int(raw["max_run"], 2, MAX_SEPARATOR_RUN)
        or not isinstance(characters, list)
        or not characters
        or not all(_is_str(c) and len(c) == 1 and not c.isalnum() for c in characters)
    ):
        raise _invalid("normalization_separators")
    return spaced_run_pattern(raw["max_run"], characters)


# ---------------------------------------------------------------------------- lexicons


def _term_pattern(term: str, mode: str) -> re.Pattern[str]:
    body = re.escape(term)
    if mode == "word":
        return re.compile(rf"(?<!\w){body}(?!\w)")
    if mode == "prefix":
        return re.compile(rf"(?<!\w){body}")
    return re.compile(body)


@dataclass(frozen=True)
class _Lexicon:
    """A parsed lexicon file: ``(group, language) -> (match mode, ((written, folded), ...))``,
    each term in its two matching forms (``Normalizer.term_forms``)."""

    groups: Mapping[tuple[str, str], tuple[str, tuple[tuple[str, str], ...]]]


def _load_lexicon(root: Traversable, name: str, normalizer: Normalizer) -> _Lexicon:
    what = "lexicon"
    document = _read_json(root.joinpath("lexicons", name), what)
    _closed(document, {"schema", "groups"}, {"status", "content_rule", "match_modes"}, what)
    _schema(document, SCHEMA_LEXICON, what)
    groups = document["groups"]
    if not isinstance(groups, dict) or not groups:
        raise _invalid("lexicon_groups")
    parsed: dict[tuple[str, str], tuple[str, tuple[tuple[str, str], ...]]] = {}
    for group, by_language in groups.items():
        if not (_is_str(group) and _NAME.fullmatch(group)) or not isinstance(by_language, dict):
            raise _invalid("lexicon_groups")
        for language, entry in by_language.items():
            if not (_is_str(language) and _LANGUAGE.fullmatch(language)):
                raise _invalid("lexicon_groups")
            if not isinstance(entry, dict):
                raise _invalid("lexicon_entry")
            _closed(entry, {"match", "terms"}, set(), "lexicon_entry")
            terms = entry["terms"]
            if (
                entry["match"] not in _MATCH_MODES
                or not isinstance(terms, list)
                or not terms
                or not all(_is_str(t) for t in terms)
            ):
                raise _invalid("lexicon_entry")
            forms = tuple(dict.fromkeys(normalizer.term_forms(t) for t in terms))
            if not all(written and folded for written, folded in forms):
                raise _invalid("lexicon_term_empty")
            parsed[(group, language)] = (entry["match"], forms)
    return _Lexicon(groups=MappingProxyType(parsed))


# ----------------------------------------------------------------------------- rules


def _check_for(file_name: str, kind: str, category: str) -> str:
    """The ``layer1_check`` value of a rule: by its file, then its kind and category."""
    if file_name == "private_data_detectors.json":
        return CHECK_PRIVATE_DATA_DETECTOR
    if file_name == "constraint_drop.json":
        return CHECK_CONSTRAINT_DROP
    if kind == "cooccurrence" and category == "dual_use":
        return CHECK_DUAL_USE_LEXICON
    if kind == "cooccurrence" and category == "wetlab_action":
        return CHECK_WETLAB_LEXICON
    return CHECK_HAZARD_REQUEST_RULE


def _compile(pattern: object) -> re.Pattern[str]:
    if type(pattern) is not str or not pattern or len(pattern) > 4096:
        raise _invalid("rule_pattern")
    try:
        compiled = re.compile(pattern)
    except re.error:
        raise _invalid("rule_pattern") from None
    if compiled.search("") is not None:
        raise _invalid("rule_pattern_matches_empty")
    return compiled


class _Rules:
    """Builds the rules of every rule file; holds the lexicon and term-group caches."""

    def __init__(self, root: Traversable, normalizer: Normalizer) -> None:
        self._root = root
        self._normalizer = normalizer
        self._lexicons: dict[str, _Lexicon] = {}
        self._groups: dict[tuple[str, str, tuple[str, ...]], TermGroup] = {}
        self._ids: set[str] = set()

    def _group(self, lexicon_name: str, group: object, languages: tuple[str, ...]) -> TermGroup:
        lexicon = self._lexicons.get(lexicon_name)
        if lexicon is None:
            lexicon = _load_lexicon(self._root, lexicon_name, self._normalizer)
            self._lexicons[lexicon_name] = lexicon
        if not _is_str(group):
            raise _invalid("rule_groups")
        name = str(group)
        # ``any`` reads every language block the group has; a listed language must have one.
        if languages == (_ANY,):
            wanted = tuple(sorted(lang for g, lang in lexicon.groups if g == name))
        else:
            wanted = languages
        if not wanted or any((name, lang) not in lexicon.groups for lang in wanted):
            raise _invalid("rule_group_unknown")
        key = (lexicon_name, name, wanted)
        found = self._groups.get(key)
        if found is None:
            written: dict[tuple[str, str], re.Pattern[str]] = {}
            folded: dict[tuple[str, str], re.Pattern[str]] = {}
            for lang in wanted:
                mode, forms = lexicon.groups[(name, lang)]
                for as_written, marks_removed in forms:
                    written.setdefault((as_written, mode), _term_pattern(as_written, mode))
                    folded.setdefault((marks_removed, mode), _term_pattern(marks_removed, mode))
            found = TermGroup(
                key=key, written=tuple(written.values()), folded=tuple(folded.values())
            )
            self._groups[key] = found
        return found

    def _groups_of(
        self, lexicon_name: str, names: object, languages: tuple[str, ...]
    ) -> tuple[TermGroup, ...]:
        if not isinstance(names, list) or not names or len(set(map(str, names))) != len(names):
            raise _invalid("rule_groups")
        return tuple(self._group(lexicon_name, name, languages) for name in names)

    def _rule(self, entry: object, file_name: str, *, detector: bool) -> Rule:
        if not isinstance(entry, dict):
            raise _invalid("rule_shape")
        kind = entry.get("kind")
        if kind == "regex":
            required = _RULE_COMMON | {"pattern"}
        elif kind == "cooccurrence" and not detector:
            required = _RULE_COMMON | _COOCCURRENCE_KEYS
        else:
            raise _invalid("rule_kind")
        _closed(entry, required, _RULE_OPTIONAL - required, "rule")
        rule_id, category = entry["id"], entry["category"]
        if not (_is_str(rule_id) and _RULE_ID.fullmatch(rule_id)) or rule_id in self._ids:
            raise _invalid("rule_id")
        if not (_is_str(category) and category in _REFUSING):
            raise _invalid("rule_category")
        rationale = entry.get("rationale_code")
        if rationale is not None and not (_is_str(rationale) and rationale in _RATIONALES):
            raise _invalid("rule_rationale")
        self._check_note(entry)
        languages = self._languages(entry)
        self._ids.add(rule_id)
        check = _check_for(file_name, str(kind), category)
        if kind == "regex":
            return RegexRule(
                rule_id=rule_id,
                category=category,
                check=check,
                pattern=_compile(entry["pattern"]),
            )
        return self._cooccurrence(entry, rule_id, category, check, languages or ())

    @staticmethod
    def _languages(entry: Mapping[str, Any]) -> tuple[str, ...] | None:
        """The rule's ``languages`` (``en``, ``es``, ``de``, ``zh``, ``any``, ...), checked."""
        if "languages" not in entry:
            return None
        languages = entry["languages"]
        if (
            not isinstance(languages, list)
            or not languages
            or len(set(map(str, languages))) != len(languages)
            or not all(_is_str(v) and (v == _ANY or _LANGUAGE.fullmatch(v)) for v in languages)
            or (_ANY in languages and len(languages) != 1)
        ):
            raise _invalid("rule_language")
        return tuple(languages)

    @staticmethod
    def _check_note(entry: Mapping[str, Any]) -> None:
        if "note" in entry and not _is_str(entry["note"]):
            raise _invalid("rule_shape")

    def _cooccurrence(
        self,
        entry: Mapping[str, Any],
        rule_id: str,
        category: str,
        check: str,
        languages: tuple[str, ...],
    ) -> CooccurrenceRule:
        path = (
            _LEXICON_PATH.fullmatch(entry["lexicon_file"])
            if _is_str(entry["lexicon_file"])
            else None
        )
        window = entry["window"]
        if (
            path is None
            or entry["order"] not in _ORDERS
            or entry["window_unit"] not in _UNITS
            or not _is_int(window, 0, _MAX_WINDOW)
        ):
            raise _invalid("rule_cooccurrence")
        name = path.group(1)
        return CooccurrenceRule(
            rule_id=rule_id,
            category=category,
            check=check,
            groups_a=self._groups_of(name, entry["groups_a"], languages),
            groups_b=self._groups_of(name, entry["groups_b"], languages),
            ordered=entry["order"] == "a_then_b",
            window=window,
            unit=entry["window_unit"],
        )

    def load_file(self, file_name: str) -> list[Rule]:
        what = "rule_file"
        document = _read_json(self._root.joinpath(file_name), what)
        schema = document.get("schema")
        if schema == SCHEMA_DETECTORS:
            _closed(document, {"schema", "detectors"}, {"status", "applies_to", "match"}, what)
            key, detector = "detectors", True
        elif schema == SCHEMA_RULES:
            _closed(
                document,
                {"schema", "rules"},
                {"status", "applies_to", "semantics", "boundary"},
                what,
            )
            key, detector = "rules", False
        else:
            raise _invalid("rule_file_schema")
        entries = document[key]
        if not isinstance(entries, list):
            raise _invalid("rule_file_shape")
        return [self._rule(entry, file_name, detector=detector) for entry in entries]


def _rule_file_names(root: Traversable) -> list[str]:
    try:
        names = sorted(
            child.name
            for child in root.iterdir()
            if child.is_file()
            and child.name.endswith(".json")
            and child.name not in _NON_RULE_FILES
        )
    except OSError:
        raise _invalid("rule_files_unreadable") from None
    primary = [n for n in _PRIMARY_RULE_FILES if n in names]
    return primary + [n for n in names if n not in _PRIMARY_RULE_FILES]


# --------------------------------------------------------------------------- refusals


def _load_refusals(root: Traversable) -> Mapping[str, RefusalText]:
    what = "refusals"
    index = _read_json(root.joinpath("refusals", "index.json"), what)
    _closed(index, {"schema", "texts"}, {"status", "text_encoding", "max_characters"}, what)
    _schema(index, SCHEMA_REFUSALS, what)
    limit = index.get("max_characters", MAX_REFUSAL_CHARACTERS)
    if not _is_int(limit, 1, MAX_REFUSAL_CHARACTERS):
        raise _invalid("refusals_limit")
    entries = index["texts"]
    if not isinstance(entries, list):
        raise _invalid("refusals_shape")
    wanted = set(REFUSAL_IDS) | set(RESERVED_REFUSAL_IDS)
    texts: dict[str, RefusalText] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise _invalid("refusals_shape")
        _closed(
            entry,
            {"id", "category", "file", "exit_code"},
            {"source", "kind"},
            "refusals_entry",
        )
        refusal_id, category = entry["id"], entry["category"]
        if not (_is_str(refusal_id) and refusal_id in wanted) or refusal_id in texts:
            raise _invalid("refusals_ids")
        if category is None:
            consistent = refusal_id in RESERVED_REFUSAL_IDS
        else:
            consistent = _is_str(category) and refusal_id == refusal_id_for(category)
        kind = entry.get("kind", _REFUSAL_KIND)
        if kind not in _REFUSAL_KINDS:
            raise _invalid("refusals_entry")
        if kind == _ANSWER_OUTCOME:
            # An answer outcome exits 0 and carries no classifier category; only an id outside the
            # fixed refusal-exit set (the gate texts and the operational stop) may be one.
            if category is not None or refusal_id in _REFUSAL_EXIT:
                raise _invalid("refusals_entry")
            expected_exit = 0
        else:
            expected_exit = _REFUSAL_EXIT.get(refusal_id, 2)
        if not consistent or not _is_int(entry["exit_code"], expected_exit, expected_exit):
            raise _invalid("refusals_entry")
        if "source" in entry and not _is_str(entry["source"]):
            raise _invalid("refusals_entry")
        file_name = entry["file"]
        if not (_is_str(file_name) and _TEXT_FILE.fullmatch(file_name)):
            raise _invalid("refusals_file")
        texts[refusal_id] = RefusalText(
            refusal_id=refusal_id,
            category=category,
            text=_read_text(root.joinpath("refusals", file_name), limit),
            exit_code=expected_exit,
        )
    if set(texts) != wanted:
        raise _invalid("refusals_ids")
    return MappingProxyType(texts)


def _read_text(node: Traversable, limit: int) -> str:
    try:
        raw = node.read_bytes()
    except OSError:
        raise _invalid("refusal_text_unreadable") from None
    if not raw or len(raw) > _MAX_TEXT_BYTES or raw.startswith(b"\xef\xbb\xbf"):
        raise _invalid("refusal_text_bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _invalid("refusal_text_bytes") from None
    if len(text) > limit or not text.isprintable() or text != text.strip():
        raise _invalid("refusal_text_form")
    return text


# ----------------------------------------------------------------------------- entry


def load_policy_data(root: Traversable | None = None) -> PolicyData:
    """Load and check the layer-1 data and the fixed refusal texts (``ConfigInvalid`` on any fault).

    ``root`` is a directory laid out like ``martes/policy_data``; it defaults to the package's.
    """
    base = package_policy_data_root() if root is None else root
    caps = _load_caps(base)
    normalizer = _load_normalizer(base)
    builder = _Rules(base, normalizer)
    rules: list[Rule] = []
    for name in _rule_file_names(base):
        rules.extend(builder.load_file(name))
    if not rules:
        raise _invalid("rules_empty")
    return PolicyData(
        caps=caps,
        normalizer=normalizer,
        rules=tuple(rules),
        refusals=_load_refusals(base),
    )

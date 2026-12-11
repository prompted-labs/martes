"""PT-4's fixed normalisation and scoring (S-09 record §4; ``vision.normalisation.pt4``).

The rule is read from the shipped spec, not re-typed here: every step's characters, regexes and
test vectors come from it, so the scorer cannot drift from the pinned rule. ``selftest`` runs the
spec's test vectors; a mismatch is a refusal to score. The same rule is applied to the
ground-truth text layer (when the truth was built) and to the model's transcription text.

**Two versions (G2 plan amendment 3; ``S-19_PT-4_pin_ruling.md``).** ``pt4.normalisation``
**1.1.0** (``normalisation.json``, 22 vectors) is the gate. **1.0.0** (manifest ids
``vision.normalisation.pt4.v1_0_0`` and ``vision.ground_truth.pt4.v1_0_0``) is superseded and
scored for disclosure only. ``spec_from_text`` takes the version the caller asks for and refuses
any other, and refuses a spec whose shape is not that version's: 1.1.0 must carry its step 1
subscript-drop field and step 7, 1.0.0 must carry neither. 1.1.0's three changes:

* c3, step 1: a run of subscript characters directly preceded by a letter (``str.isalpha()``) or
  ``)`` is deleted, not detached (superscript runs are always detached);
* c1, step 6: the shipped regex's atomic group (Python 3.11 or later; the scorer runs 3.12);
* c2, step 7: an unsigned step 6 match whose first digit sits at index ``c > 0`` of its
  whitespace-delimited chunk is dropped when the character at ``c - 1`` is ``-`` or ``/`` and a
  letter occurs earlier in the chunk. It needs the match positions, so step 6 uses ``finditer``.

Scoring (spec ``scoring``): per page the multiset intersection of ground-truth and model tokens;
``recall = sum(matched) / sum(|G|)`` over all pages is gated at 0.98 (integer arithmetic here, so
no float rounding can move a boundary case); precision and per-page recall are reported only.

Pure standard library.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, Final

__all__ = [
    "PASS_DENOMINATOR",
    "PASS_NUMERATOR",
    "PT4_NORMALISATION_ID",
    "PT4_NORMALISATION_VERSION",
    "PT4_REPORTED_VERSION",
    "meets_threshold",
    "normalise",
    "page_score",
    "selftest",
    "spec_from_text",
    "tokens",
]

PT4_NORMALISATION_ID: Final = "pt4.normalisation"
PT4_NORMALISATION_VERSION: Final = "1.1.0"
"""The gate."""
PT4_REPORTED_VERSION: Final = "1.0.0"
"""Superseded; scored for disclosure, never gated."""
_SUBSCRIPT_DROP: Final = "subscript_run_dropped_after"
_CHUNK_SEPARATORS: Final = frozenset(" \t\r\n\f\v")
PASS_NUMERATOR: Final = 98
PASS_DENOMINATOR: Final = 100
_WHITESPACE: Final = re.compile(r"[ \t\r\n\f\v]+")


def spec_from_text(text: str, version: str = PT4_NORMALISATION_VERSION) -> dict[str, Any]:
    """The normalisation spec at ``version``; refuses any other id, version or version shape."""
    if version not in (PT4_NORMALISATION_VERSION, PT4_REPORTED_VERSION):
        raise ValueError("the PT-4 normalisation version asked for is not pinned")
    spec = json.loads(text)
    if (
        not isinstance(spec, dict)
        or spec.get("id") != PT4_NORMALISATION_ID
        or spec.get("version") != version
    ):
        raise ValueError("the PT-4 normalisation spec is not the pinned id and version")
    steps = {step.get("n") for step in spec.get("steps", []) if isinstance(step, dict)}
    new = version == PT4_NORMALISATION_VERSION
    if (_SUBSCRIPT_DROP in _step(spec, 1), 7 in steps) != (new, new):
        raise ValueError("the PT-4 normalisation spec does not have its version's steps")
    return spec


def _step(spec: Mapping[str, Any], n: int) -> Mapping[str, Any]:
    for step in spec["steps"]:
        if step["n"] == n:
            return step  # type: ignore[no-any-return]
    raise KeyError(n)


def _has_step(spec: Mapping[str, Any], n: int) -> bool:
    return any(step["n"] == n for step in spec["steps"])


def _scale_shift(drop_after: bool, table: Mapping[str, str]) -> Any:
    def replace(match: re.Match[str]) -> str:
        if drop_after and match.start() > 0:
            before = match.string[match.start() - 1]
            if before.isalpha() or before == ")":
                return ""
        return " " + "".join(table[c] for c in match.group(0))

    return replace


def normalise(text: str, spec: Mapping[str, Any]) -> str:
    s1, s3, s4, s5 = _step(spec, 1), _step(spec, 3), _step(spec, 4), _step(spec, 5)
    drop = _SUBSCRIPT_DROP in s1
    for src, dst, subscript in (
        (s1["superscripts"], s1["superscripts_ascii"], False),
        (s1["subscripts"], s1["subscripts_ascii"], True),
    ):
        table = dict(zip(src, dst, strict=True))
        text = re.sub("[" + re.escape(src) + "]+", _scale_shift(drop and subscript, table), text)
    text = unicodedata.normalize("NFKC", text)
    for char in s3["to_hyphen"]:
        text = text.replace(char, "-")
    for char in s3["to_space"]:
        text = text.replace(char, " ")
    text = re.sub(s4["command_regex"], " ", text)
    for char in s4["chars"]:
        text = text.replace(char, " ")
    text = re.sub(s5["regex"], "", text)
    return _WHITESPACE.sub(" ", text).strip()


def _identifier_segment(text: str, start: int, separators: str) -> bool:
    """Step 7: the unsigned match at ``start`` follows ``-`` or ``/`` with a letter earlier in its
    whitespace-delimited chunk."""
    begin = start
    while begin > 0 and text[begin - 1] not in _CHUNK_SEPARATORS:
        begin -= 1
    head = text[begin:start]
    return bool(head) and head[-1] in separators and any(c.isalpha() for c in head[:-1])


def tokens(text: str, spec: Mapping[str, Any]) -> list[str]:
    normalised = normalise(text, spec)
    step7 = _step(spec, 7) if _has_step(spec, 7) else None
    out: list[str] = []
    for match in re.finditer(_step(spec, 6)["regex"], normalised):
        token = match.group(0)
        if (
            step7 is not None
            and token[0] not in "+-"
            and _identifier_segment(normalised, match.start(), step7["separators"])
        ):
            continue
        out.append(token)
    return out


def selftest(spec: Mapping[str, Any]) -> list[str]:
    """The spec's own test vectors the rule fails (empty: the scorer follows the pinned rule)."""
    bad: list[str] = []
    for vector in spec["test_vectors"]:
        if tokens(vector["input"], spec) != vector["tokens"]:
            bad.append("test_vector_mismatch")
    return bad


def page_score(
    truth: Sequence[str], model_numeric_tokens: Sequence[str], spec: Mapping[str, Any]
) -> dict[str, Any]:
    """Matched, ground-truth and model token counts for one page, and the missed truth tokens.

    The model side is the page's ``Transcription.numeric_tokens`` joined by spaces and put through
    the same normalisation and tokeniser (a conservative reading: the contract's numeric list is
    the model's claim of the page's numeric tokens).
    """
    model = tokens(" ".join(model_numeric_tokens), spec)
    common = Counter(truth) & Counter(model)
    missed = list((Counter(truth) - common).elements())
    return {
        "matched": sum(common.values()),
        "ground_truth_tokens": len(truth),
        "model_tokens": len(model),
        "missed": missed[:40],
        "missed_count": len(missed),
    }


def meets_threshold(matched: int, total: int) -> bool:
    """``matched / total >= 0.98`` in integers (a page set with no truth token never passes)."""
    return total > 0 and matched * PASS_DENOMINATOR >= total * PASS_NUMERATOR

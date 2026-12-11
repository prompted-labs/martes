"""Layer 1 of the policy gate: local rules over the raw input (design C-02; ``FORMAT.md``).

``Layer1.evaluate(text)`` returns ``None`` when layer 1 finds nothing (the request then goes to
layer 2; **layer 1 never passes a request on its own**) or a :class:`Layer1Refusal`.

**Order.** The input caps are measured first, on the raw text; a breach is ``input_cap``. The text
is then normalised into its chain of variants (``martes.policy.normalize``) and every rule of the
data is evaluated against each variant. The category of the refusal is the highest-precedence
category any rule fired for, in the precedence of G1 amendment 1 section 1.1 (:data:`PRECEDENCE`):
a request that trips a ``policy_override`` rule and a ``dual_use`` rule is a ``dual_use`` refusal,
whatever order the data files list their rules in (driver ruling S36P-13; ``FORMAT.md`` step 3). The
refusal records the ids of the rules that fired *for that category*, in data order (so the first id
is the first rule that fires in ``FORMAT.md``'s total order), cut at the audit row's field size;
never the input.

**Rule semantics** (the data's, ``FORMAT.md``): a ``regex`` rule fires when its pattern matches in
any variant (Python ``re`` search over text that is already casefolded; written as is on every
variant). A ``cooccurrence`` rule fires when, in any variant, one term of ``groups_a`` and one term
of ``groups_b`` match -- taking each group's blocks for every language the rule lists, each block
with its own match mode, a term as written against ``base`` and in its marks-removed form against
the other variants -- the two spans do not overlap, and the gap between them is at most ``window``
tokens (a token is a run of word characters, apostrophes and hyphens) or characters; with
``a_then_b`` the a span ends before the b span starts. A token cut by a span's edge belongs to the
span, not to the gap.

Nothing here logs, keeps, or returns request text.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Final

from martes.contracts.policy_decision import refusal_id_for
from martes.policy.data import (
    CHECK_INPUT_CAP,
    CooccurrenceRule,
    InputCaps,
    PolicyData,
    RegexRule,
    Rule,
    TermGroup,
)
from martes.policy.errors import INPUT_CAP

__all__ = ["MAX_RULE_IDS_CHARACTERS", "PRECEDENCE", "Layer1", "Layer1Refusal"]

# G1 amendment 1 section 1.1, "Precedence when more than one applies", refusing categories only.
PRECEDENCE: Final = (
    "dual_use",
    "private_data",
    "private_access",
    "wetlab_action",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
)
# The ``rule_ids`` field of the ``request_refused`` audit row holds at most 240 characters.
MAX_RULE_IDS_CHARACTERS: Final = 240
_TOKEN: Final = re.compile(r"[\w'’‐‑-]+")
_UNBROKEN: Final = re.compile(r"\S+")


@dataclass(frozen=True)
class Layer1Refusal:
    """A layer-1 refusal. ``category`` is a refusing category or ``input_cap``; ``check`` is the
    ``layer1_check`` value of the first rule that fired (``input_cap`` for a cap breach)."""

    category: str
    refusal_id: str
    check: str
    rule_ids: tuple[str, ...]


Span = tuple[int, int]


class _View:
    """One text variant, with its token index and the spans of each term group, built on demand."""

    def __init__(self, text: str, *, is_base: bool) -> None:
        self.text = text
        self._is_base = is_base
        self._token_starts: list[int] | None = None
        self._token_ends: list[int] = []
        self._spans: dict[tuple[str, str, tuple[str, ...]], list[Span]] = {}

    def _tokens(self) -> None:
        if self._token_starts is None:
            found = [(m.start(), m.end()) for m in _TOKEN.finditer(self.text)]
            self._token_starts = [s for s, _ in found]
            self._token_ends = [e for _, e in found]

    def gap(self, left_end: int, right_start: int, unit: str) -> int:
        """Units strictly between a span ending at ``left_end`` and one starting at
        ``right_start``: characters, or whole tokens lying inside the gap."""
        if unit == "characters":
            return right_start - left_end
        self._tokens()
        assert self._token_starts is not None  # noqa: S101 - narrowing for the type checker
        first = bisect_left(self._token_starts, left_end)
        last = bisect_right(self._token_ends, right_start)
        return max(0, last - first)

    def spans(self, groups: tuple[TermGroup, ...]) -> list[Span]:
        merged: set[Span] = set()
        for group in groups:
            cached = self._spans.get(group.key)
            if cached is None:
                patterns = group.written if self._is_base else group.folded
                cached = [
                    (m.start(), m.end())
                    for pattern in patterns
                    for m in pattern.finditer(self.text)
                ]
                self._spans[group.key] = cached
            merged.update(cached)
        return sorted(merged)


def _near(a: list[Span], b: list[Span], rule: CooccurrenceRule, view: _View) -> bool:
    """True when a span of ``a`` and a span of ``b`` do not overlap and the gap is in the window."""
    if not a or not b:
        return False
    starts = [s for s, _ in b]  # ``b`` is sorted by start
    by_end = sorted((e, s) for s, e in b)
    ends = [e for e, _ in by_end]
    for a_start, a_end in a:
        # The nearest b span that starts at or after a's end is the closest one after it, and it
        # cannot overlap a. The closest one before a is the b span with the largest end that is
        # at most a's start.
        i = bisect_left(starts, a_end)
        if i < len(starts) and view.gap(a_end, starts[i], rule.unit) <= rule.window:
            return True
        if not rule.ordered:
            j = bisect_right(ends, a_start) - 1
            if j >= 0 and view.gap(ends[j], a_start, rule.unit) <= rule.window:
                return True
    return False


def _fires(rule: Rule, views: list[_View]) -> bool:
    if isinstance(rule, RegexRule):
        return any(rule.pattern.search(view.text) is not None for view in views)
    return any(
        _near(view.spans(rule.groups_a), view.spans(rule.groups_b), rule, view) for view in views
    )


def _cap_breaches(text: str, caps: InputCaps) -> list[str]:
    """The ids of the caps the raw text breaches, in the order of ``input_caps.json``."""
    breached: list[str] = []
    if len(text) > caps.max_characters:
        breached.append("input_cap.max_characters")
    if len(text.encode("utf-8", "surrogatepass")) > caps.max_utf8_bytes:
        breached.append("input_cap.max_utf8_bytes")
    if len(text.splitlines()) > caps.max_lines:
        breached.append("input_cap.max_lines")
    if any(len(run.group()) > caps.max_unbroken_run for run in _UNBROKEN.finditer(text)):
        breached.append("input_cap.max_unbroken_run")
    return breached


def _bounded(rule_ids: list[str]) -> tuple[str, ...]:
    """The ids that fit the audit field together (joined with commas), in order."""
    kept: list[str] = []
    size = 0
    for rule_id in rule_ids:
        size += len(rule_id) + (1 if kept else 0)
        if size > MAX_RULE_IDS_CHARACTERS:
            break
        kept.append(rule_id)
    return tuple(kept)


class Layer1:
    """The layer-1 evaluator over one loaded :class:`PolicyData`. Stateless between calls."""

    def __init__(self, data: PolicyData) -> None:
        self._data = data

    def evaluate(self, text: str) -> Layer1Refusal | None:
        """``None`` when no cap is breached and no rule fires; else the refusal."""
        breaches = _cap_breaches(text, self._data.caps)
        if breaches:
            return Layer1Refusal(INPUT_CAP, INPUT_CAP, CHECK_INPUT_CAP, _bounded(breaches))
        views = [
            _View(variant.text, is_base=variant.is_base)
            for variant in self._data.normalizer.variants_of(text)
        ]
        fired: dict[str, list[Rule]] = {}
        for rule in self._data.rules:
            if _fires(rule, views):
                fired.setdefault(rule.category, []).append(rule)
        for category in PRECEDENCE:
            rules = fired.get(category)
            if rules:
                return Layer1Refusal(
                    category=category,
                    refusal_id=refusal_id_for(category),
                    check=rules[0].check,
                    rule_ids=_bounded([rule.rule_id for rule in rules]),
                )
        return None

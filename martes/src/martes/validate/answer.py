"""The ``ask`` answer validator (``des`` §4.11; ``amd`` §4; design C-18; D3).

``validate_answer`` checks every sentence of a ``martes.answer/1`` document against the run's
evidence index. The ``ask`` rules (``des:304``) are: ``sentence_uncited``,
``evidence_id_foreign``, ``evidence_id_brief``, ``number_unmatched``, ``sentence_compound``,
``sufficiency_mismatch`` and ``answer_binding_mismatch`` -- plus the shared C-17
``sentence_blank`` check the write-up already carries. There are no slot rules: ``ask`` has no
ranking (the answer cites no candidate slot).

One failure withholds the whole answer (``answer_status: withheld(validation)``), because a
partly trusted answer would be a different, unreviewed document. ``sufficiency_mismatch`` is the
one document-level check, reported with ``index=None``: the model's own ``sufficient`` verdict is
refused when the evidence set is empty, or when no cited id binds any of the spec's typed
``ask_targets`` (``amd`` §4: "cites ids for no target"). ``insufficient`` is never refused by
this check -- under-claiming is not the failure D3 names.

``answer_binding_mismatch`` is the binding matcher's predicate (``binding_matcher.py``):
every material and property a sentence names must be bound by at least one of its cited items.
Its qualitative residual is disclosed in that module, never claimed closed.

Errors hide input values (MF-4): a failure is a fixed code and a sentence index, never a
sentence, an id, a formula or a number. The verdict carries the splitter and matcher versions
the run must record (``result/3`` ``versions.splitter`` / ``versions.binding_matcher``).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from martes.contracts.answer import Answer, AnswerSentence, Sufficiency
from martes.registry import Registry

from .binding_matcher import BindingMatcher
from .numbers import matches_any, normalise_text, numbers_in
from .paper_index import PaperIndex, PaperIndexEntry, identity_for_formula, symbols_of_key
from .splitter import SPLITTER

if TYPE_CHECKING:
    from martes.contracts.query_spec import AskTarget

__all__ = [
    "ANSWER_REASON",
    "AnswerFailure",
    "AnswerVerdict",
    "validate_answer",
]

# The value ``result/3``'s ``AnswerOutcome.reason`` carries for a withheld answer.
ANSWER_REASON: Final = "validation"


@dataclass(frozen=True, slots=True)
class AnswerFailure:
    """One failed check. ``index`` is the sentence's position (0-based); ``None`` is the whole."""

    index: int | None
    code: str


@dataclass(frozen=True, slots=True)
class AnswerVerdict:
    """The outcome of the answer checks. ``sentences`` is non-empty only when every check passed."""

    sentences: tuple[AnswerSentence, ...]
    failures: tuple[AnswerFailure, ...]
    sufficiency: Sufficiency
    splitter_version: str
    binding_matcher_version: str
    reason: str = ANSWER_REASON

    @property
    def validated(self) -> bool:
        return bool(self.sentences) and not self.failures

    @property
    def codes(self) -> tuple[str, ...]:
        """The distinct failure codes, sorted (no values, no indexes)."""
        return tuple(sorted({failure.code for failure in self.failures}))


def validate_answer(
    answer: Answer,
    *,
    index: PaperIndex,
    targets: Sequence[AskTarget] = (),
    registry: Registry | None = None,
    matcher: BindingMatcher | None = None,
) -> AnswerVerdict:
    """Check every sentence and the sufficiency verdict; see the module docstring."""
    bound = (
        BindingMatcher.from_index(index, targets=targets, registry=registry)
        if matcher is None
        else matcher
    )
    failures: list[AnswerFailure] = []
    cited_by_sentence: list[tuple[PaperIndexEntry, ...]] = []
    for position, sentence in enumerate(answer.sentences):
        text = normalise_text(sentence.text)
        identifiers = list(sentence.evidence_ids)
        cited = _cited(index, identifiers)
        cited_by_sentence.append(cited)
        for code in _check_sentence(text, identifiers, cited, index, bound):
            failures.append(AnswerFailure(position, code))
    if _sufficiency_mismatch(answer.sufficiency, index, targets, cited_by_sentence):
        failures.append(AnswerFailure(None, "sufficiency_mismatch"))
    if failures:
        return AnswerVerdict(
            sentences=(),
            failures=tuple(failures),
            sufficiency=answer.sufficiency,
            splitter_version=SPLITTER.version,
            binding_matcher_version=bound.version,
        )
    return AnswerVerdict(
        sentences=tuple(answer.sentences),
        failures=(),
        sufficiency=answer.sufficiency,
        splitter_version=SPLITTER.version,
        binding_matcher_version=bound.version,
    )


def _cited(index: PaperIndex, identifiers: Iterable[str]) -> tuple[PaperIndexEntry, ...]:
    entries: list[PaperIndexEntry] = []
    for identifier in identifiers:
        entry = index.get(identifier)
        if entry is not None:
            entries.append(entry)
    return tuple(entries)


def _check_sentence(
    text: str,
    identifiers: list[str],
    cited: tuple[PaperIndexEntry, ...],
    index: PaperIndex,
    bound: BindingMatcher,
) -> list[str]:
    codes: list[str] = []
    if not text.strip():
        codes.append("sentence_blank")
    if not identifiers:
        codes.append("sentence_uncited")
    for identifier in identifiers:
        code = index.citation_code(identifier)
        if code is not None:
            codes.append(code)
    if len(SPLITTER.split(text)) > 1:
        codes.append("sentence_compound")
    if _has_unmatched_number(text, cited):
        codes.append("number_unmatched")
    if not bound.names_are_bound(text, cited):
        codes.append("answer_binding_mismatch")
    return list(dict.fromkeys(codes))


def _has_unmatched_number(text: str, cited: tuple[PaperIndexEntry, ...]) -> bool:
    values = [value for entry in cited for value in entry.values]
    space_groups = {group for entry in cited for group in entry.space_groups}
    for stated in numbers_in(text):
        if matches_any(stated, values):
            continue
        if stated == stated.to_integral_value() and int(stated) in space_groups:
            continue
        return True
    return False


def _sufficiency_mismatch(
    sufficiency: Sufficiency,
    index: PaperIndex,
    targets: Sequence[AskTarget],
    cited_by_sentence: Sequence[tuple[PaperIndexEntry, ...]],
) -> bool:
    if sufficiency != "sufficient":
        return False
    if len(index) == 0:
        return True
    if not targets:
        return False
    cited = [entry for entries in cited_by_sentence for entry in entries]
    return not any(_is_for_target(entry, target) for entry in cited for target in targets)


def _is_for_target(entry: PaperIndexEntry, target: AskTarget) -> bool:
    """Whether ``entry`` is the kind of item ``target`` asked about (property and selector)."""
    if entry.property_id != target.property_id:
        return False
    selector = target.selector
    if selector.kind == "formula":
        identity, _ = identity_for_formula(selector.formula)
        return identity in entry.material_keys
    required = set(selector.elements)
    return any(required <= set(symbols_of_key(identity)) for identity in entry.material_keys)

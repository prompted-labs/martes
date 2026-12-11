"""The C-17 sentence splitter (``des`` §4.10 bullet 2; proposal §3.9).

Version ``martes.splitter/1``, recorded on the run (``result/3`` ``versions.splitter``).

A write-up or answer sentence is one *rendered* sentence. The model's own segmentation is not
evidence of that, so each structured sentence's text is split again with this deterministic,
rule-based splitter; a structured sentence that yields more than one part is refused
``sentence_compound`` (§4.10). This is what makes "every sentence" mean the rendered sentence.

**Rule.** A break is terminal punctuation followed by whitespace, and only when the next
non-space character opens a new sentence (an uppercase letter, a digit, or an opening bracket or
quote). No model, no clock, no randomness. Protect the forms a naive split would cut:

* decimals -- the punctuation there is followed by a digit, never whitespace, so it is already
  not a break (``0.5``, ``1.5e-3``);
* abbreviations whose period is internal -- ``e.g.``, ``i.e.``, ``et al.``, ``vs.``, ``Fig.``, and
  the unit abbreviations that precede a formula or a unit symbol (``wt.``, ``at.``, ``mol.``);
* a single-letter name initial (``J. Smith``), except after a number, where a single letter is a
  unit (``0.5 C``);
* chemical formulas -- a formula's internal decimal point is a digit-followed-by-digit period,
  and a formula that ends a sentence still breaks normally (``... LiFePO4. The next ...``).

The M3 parser's own splitter (``martes.parse.worker.split_sentences``) is a different instrument
for a different job -- it segments a PDF line for evidence spans. This module does not import it:
the two rules are pinned by different versions (``martes.split/1`` and ``martes.splitter/1``) and
must be free to move independently, which a shared implementation would not allow.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Final

__all__ = ["SPLITTER", "SPLITTER_VERSION", "SentenceSplitter", "split_sentences"]

SPLITTER_VERSION: Final = "martes.splitter/1"

# Terminal punctuation with trailing whitespace: a break candidate, decided below.
_BREAK: Final = re.compile(r"(?<=[.!?])\s+")
# Periods that are internal to a token, not the end of a sentence. ``al`` covers ``et al.``;
# ``wt``/``at``/``mol``/``vol`` cover a unit abbreviation before a formula or a symbol.
_ABBREVIATIONS: Final = frozenset(
    {
        "al", "approx", "ar", "at", "ca", "cf", "dept", "dr", "e.g", "eq", "eqs", "et",
        "fig", "figs", "i.e", "mol", "mr", "mrs", "ms", "no", "nos", "p", "pp", "prof",
        "ref", "refs", "resp", "sec", "st", "suppl", "tab", "univ", "vol", "vs", "wt",
    }
)  # fmt: skip
_STRIP: Final = ".,;:()[]"


def normalise(text: str) -> str:
    """NFKC, then every whitespace run collapsed to one space and the ends stripped."""
    return " ".join(unicodedata.normalize("NFKC", text).split())


def _is_protected(head: str) -> bool:
    """Whether the final period of ``head`` is internal to a token, not a sentence end."""
    words = head.split()
    if not words or not head.endswith("."):
        return False
    token = words[-1].rstrip(_STRIP).casefold()
    if token in _ABBREVIATIONS:
        return True
    # A one-letter token is a name initial -- except after a number, where it is a unit
    # (``0.5 C``): the previous word ending in a digit is the number it belongs to.
    if len(token) == 1 and token.isalpha():
        previous = words[-2] if len(words) > 1 else ""
        return not (previous and previous[-1].isdigit())
    return False


class SentenceSplitter:
    """The ``martes.splitter/1`` rule as an object, so the port (``m4_ports.Splitter``) binds it."""

    version: Final = SPLITTER_VERSION

    def split(self, text: str) -> tuple[str, ...]:
        """``text``'s rendered sentences, in order; one part means it was a single sentence."""
        cleaned = normalise(text)
        if not cleaned:
            return ()
        parts: list[str] = []
        start = 0
        for match in _BREAK.finditer(cleaned):
            head = cleaned[start : match.start()].strip()
            if not head:
                start = match.end()
                continue
            following = cleaned[match.end() : match.end() + 1]
            if not (following.isupper() or following.isdigit() or following in "([{\"'"):
                continue
            if _is_protected(head):
                continue
            parts.append(head)
            start = match.end()
        tail = cleaned[start:].strip()
        if tail:
            parts.append(tail)
        return tuple(parts)

    def __call__(self, text: str) -> tuple[str, ...]:
        return self.split(text)


SPLITTER: Final = SentenceSplitter()


def split_sentences(text: str) -> tuple[str, ...]:
    """The module-level call, for callers that do not need the object."""
    return SPLITTER.split(text)

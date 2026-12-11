"""The one canonical form the DOI record and the parser's page-1 text are reduced to (S29).

C-09 step 6 compares the parser's first-page title/abstract with the DOI record. A byte
comparison cannot work: Crossref's ``message.title``/``message.abstract`` carry JATS markup
and differ in case, punctuation and word order from the text the parser emits. Both sides
are therefore reduced to one **canonical token multiset** -- NFC, casefold, markup and
punctuation stripped, whitespace collapsed, tokens sorted with duplicates kept -- and hashed.

Nothing here persists a string: a caller hashes the canonical form and drops the text. The
persisted ``martes.parse/1`` ``title_sha256``/``abstract_sha256`` keep their own meaning
(``sha256(normalise(...))``); the compare canonicalises in memory at compare time from the
markdown the parser already emits, so no persisted parse field changes meaning.

``normalise_doi`` (``orchestrate/ingest.py``) is a different canonicaliser -- a DOI's shape --
and is deliberately not folded into this module; that duplicate is FU-M4-02 (plan S30).
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from typing import Final

# A JATS/HTML tag: a name follows the optional slash, so a bare ``p < 0.05`` comparison is
# text, not markup. Markup is stripped but its inner text is kept.
_TAG: Final = re.compile(r"</?[A-Za-z][^<>]*>")
# Anything that is not a word character: punctuation, symbols and whitespace alike. ``\W``
# also lets the split below collapse runs; the underscore is punctuation here, not a token.
_NON_TOKEN: Final = re.compile(r"[\W_]+")


def canonical_text(text: str) -> str:
    """The token multiset of ``text``, joined in sorted order (duplicates kept)."""
    folded = unicodedata.normalize("NFC", text).casefold()
    unescaped = html.unescape(folded)
    unmarked = _TAG.sub(" ", unescaped)
    return " ".join(sorted(_NON_TOKEN.sub(" ", unmarked).split()))


def canonical_digest(text: str | None) -> str | None:
    """``sha256(canonical_text(text))`` as hex, or ``None`` when ``text`` carries no token.

    ``None`` for an absent or tokenless input keeps "the record has no title" distinct from
    "the title canonicalises to the empty string": only the former is a missing value a caller
    may report as absent, and neither may silently become a digest that can never match.
    """
    if text is None:
        return None
    canonical = canonical_text(text)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest() if canonical else None

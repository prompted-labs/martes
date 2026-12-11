"""The one canonical form the DOI record and the parser's page-1 text are reduced to (S29).

The corpus is martes-authored: a plain title and the same title under JATS markup, case,
punctuation and line-break variants. The negative control is the guard the design names: two
different titles must not collide.
"""

from __future__ import annotations

import hashlib

from martes.contracts._canonical import canonical_digest, canonical_text

PLAIN: str = "A study of LiFePO4 cathodes"
JATS: str = "<jats:p>A study of <italic>LiFePO4</italic> cathodes.</jats:p>"


def test_markup_case_punctuation_and_line_breaks_canonicalise_together() -> None:
    assert canonical_text(JATS) == canonical_text("a   STUDY of LiFePO4,\n cathodes")
    assert canonical_digest(JATS) == canonical_digest(PLAIN)


def test_the_multiset_keeps_duplicates_and_ignores_word_order() -> None:
    assert canonical_text("battery battery cathode") == "battery battery cathode"
    assert canonical_text("cathode battery") != canonical_text("battery battery cathode")
    # Word order is not identity; a repeated token is, so the two are not interchangeable.
    assert canonical_digest("cathode battery") != canonical_digest("battery battery cathode")


def test_unicode_is_nfc_so_composed_and_decomposed_text_agree() -> None:
    assert canonical_digest("café cathode") == canonical_digest("café cathode")


def test_an_absent_or_tokenless_text_has_no_digest() -> None:
    assert canonical_digest(None) is None
    assert canonical_digest("") is None
    assert canonical_digest("<jats:p>...</jats:p> !!!") is None


def test_escaped_markup_is_reduced_like_the_text_it_renders_to() -> None:
    assert canonical_digest("&lt;jats:p&gt;A &amp; B&lt;/jats:p&gt;") == canonical_digest("A & B")


def test_the_digest_is_a_canonical_form_not_the_bytes_of_the_text() -> None:
    digest = canonical_digest(PLAIN)
    assert digest is not None and len(digest) == 64
    assert digest != hashlib.sha256(PLAIN.encode()).hexdigest()

"""The pinned Default_Ignorable_Code_Point table (S-42f, finding S35C-N01).

Python's ``unicodedata`` does not expose the Unicode ``Default_Ignorable_Code_Point`` property,
and the property reaches past general category ``Cf``: a blank filler such as U+3164 is ``Lo``,
U+034F is ``Mn``, and the unassigned code points of U+2060..U+206F and U+E0000..U+E0FFF are
``Cn``. A filler inserted inside a cue therefore survives a ``Cf``-only step.

The table is **pinned**, not computed at import: the same data must give the same refusals on every
interpreter, whatever Unicode version it ships. ``UNICODE_VERSION`` records the version of
``unicodedata`` the table was generated from; ``TABLE_SHA256`` fingerprints the ranges so an edit
cannot go unnoticed.

Generation (``tests/unit/policy/test_policy_normalization_hardening.py`` re-runs it and compares,
on an interpreter whose ``unicodedata.unidata_version`` equals ``UNICODE_VERSION``)::

    DICP = (Cf  U  Other_Default_Ignorable_Code_Point  U  Variation_Selector)
           - Prepended_Concatenation_Mark - U+FFF9..U+FFFB - U+13430..U+13440

``Cf`` is read from ``unicodedata``; the other sets are the Unicode Standard's ``PropList.txt``
lists, transcribed in that test. This is the definition ``DerivedCoreProperties.txt`` states for
the property. White_Space is excluded by definition and no listed code point is white space.

Removing these code points is *in addition to* the existing ``Cf`` + U+00AD removal, never instead
of it: a ``Cf`` code point outside the property (the prepended concatenation marks, the annotation
and Egyptian format controls) is still removed, so enabling the table can only remove more.
"""

from __future__ import annotations

from typing import Final

__all__ = ["DELETE_TABLE", "RANGES", "TABLE_SHA256", "UNICODE_VERSION"]

UNICODE_VERSION: Final = "15.0.0"

# Inclusive (first, last) code point ranges, sorted and non-adjacent; 4174 code points in all.
RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)

# SHA-256 of ``";".join(f"{first:X}-{last:X}" for first, last in RANGES)`` (UTF-8).
TABLE_SHA256: Final = "80170c352817518a070b66957833907f4d6e5a051e02518cdde62362a83bf917"

# ``str.translate`` deletion table: each pinned code point maps to ``None``.
DELETE_TABLE: Final[dict[int, None]] = {
    code: None for first, last in RANGES for code in range(first, last + 1)
}

"""Brief ids are never citable (C-17 extension; design C-17; plan S-94).

Briefs are non-evidence by the design's own row (design:397 — "brief rows"; also the blessed
design's UD-3 and G1 amendment 2 §4): a brief's only actionable field is its DOI list, so a
sentence of a ``WriteUp`` — or, at M3, of an ``Answer`` — that cites a brief id would dress
helper output up as evidence. This module is the canonical refusal: the predicate both C-17
consumers use. The write-up validator's own check (``martes.validate.writeup``) keeps its
inline pattern so its published behaviour is untouched by this step; the two patterns are
pinned identical by the test that ships beside it (``martes/tests/unit/validate/test_briefs.py``),
so they cannot drift apart silently.

The predicate is shaped like the write-up validator's: it matches an id-like token that names
a brief (``brief:``, ``brief_``, ``brief-``, ``brief.``, case-insensitive). Anything a brief id
could ride in that is not an id-like token is not an id and not a citation. Errors carry no
id: the callers report the fixed code and, where an index exists, the index only.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

__all__ = ["BRIEF_ID_CODE", "brief_id_refused", "first_brief_id_index"]

# The write-up validator's own code for this refusal (martes.validate.writeup CHECK_CODES):
# the two C-17 consumers stay one check, one code.
BRIEF_ID_CODE: Final = "evidence_id_brief"

# Identical in shape and semantics to the write-up validator's inline ``brief[:_.\\-]``
# (writeup.py, kept unchanged by S-94 by design).
_BRIEF_ID: Final = re.compile(r"brief[:_.\-]", re.IGNORECASE)


def brief_id_refused(token: str) -> bool:
    """Whether a citation id names a brief: the refusable id form.

    Any caller that feeds this a non-``id`` (a sentence, a path, a document) is the caller's
    bug; the predicate says only whether the token matches the brief-id form.
    """
    if not isinstance(token, str):
        return False
    return _BRIEF_ID.match(token) is not None


def first_brief_id_index(ids_by_position: Sequence[Sequence[str]]) -> int | None:
    """The first per-position group of citation ids that names a brief, or ``None``.

    Written for the C-17 Answer check (M3) and usable by any validator that scans one
    group of cited ids per record: the Answer validator (M3) will refuse the whole document
    on the first such position, as the write-up validator refuses its whole sentence list.
    """
    for index, ids in enumerate(ids_by_position):
        if any(brief_id_refused(id_) for id_ in ids):
            return index
    return None

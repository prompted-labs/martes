"""F2: ``PassContentRefused`` as a typed outcome on the remote-call leg set.

the plan record item 2 (c), ``pin9_ruling.md`` section 2. The **remote-call leg set** is every
file under ``martes/tests/proving/cases/`` that invokes a remote-role model call, through
``DaemonClient.chat`` or a ``LedgeredModel``-backed agent. The members, and the search command
that found them, are recorded in the run record.

The product's model layer raises ``PassContentRefused`` (``martes.llm.model``) when an outbound
request element is not bound to the pass. It is an internal error (exit 70 in the product), so a
member that let it escape would end its process with exit 1 (a leg that raised). Instead, every
member records it as **data**:

* ``outcome``: ``REFUSED_OUTCOME``;
* ``pass_content_code``: the refusal's ``pass_content_*`` reason code (anything else is recorded as
  ``UNNAMED``, never as text);
* ``error_type`` and ``reason_code``: ``PassContentRefused`` and the same code, so the judges that
  read those fields keep counting the call as failed.

The engine programs import only ``martes`` and the standard library, so ``engine/prog_pt0.py``
writes the same fields itself; ``selftest/test_cases_f2.py`` holds it to these constants.

**Counting rule (binds every judge).** A refused call that a criterion needs is a failed or
not-sent limb with its code recorded: never a pass, never removed from a denominator. PT-1 (b)
and PT-2 count it as invalid; PT-0's refused chat send is ``canary_leg_not_sent``; PT-1 (c)
counts every POST actually sent, admitted retries included (a refused attempt sends nothing, so
it adds to no term). ``refusal_tally`` gives the judges the count and the codes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Final

__all__ = [
    "CODE_FIELD",
    "REFUSED_OUTCOME",
    "UNNAMED",
    "pass_content_code",
    "refusal_tally",
    "refused_code",
    "refused_fields",
]

REFUSED_OUTCOME: Final = "pass_content_refused"
"""The typed outcome a member records for a refused call."""
CODE_FIELD: Final = "pass_content_code"
UNNAMED: Final = "pass_content_unnamed"
_CODE: Final = re.compile(r"pass_content_[a-z0-9]+(_[a-z0-9]+)*", re.ASCII)


def pass_content_code(exc: BaseException) -> str | None:
    """The ``pass_content_*`` code of a ``PassContentRefused``; ``None`` for any other error.

    The product class is imported here, not at module level: ``replynames`` (which uses this) is
    also imported on the host, which never loads the product's model layer for it."""
    from martes.llm.errors import PassContentRefused

    if not isinstance(exc, PassContentRefused):
        return None
    code = getattr(exc, "reason_code", None)
    return code if isinstance(code, str) and _CODE.fullmatch(code) else UNNAMED


def refused_fields(exc: BaseException) -> dict[str, Any]:
    """The typed outcome of a refused call (empty for any other error)."""
    code = pass_content_code(exc)
    if code is None:
        return {}
    return {
        "outcome": REFUSED_OUTCOME,
        CODE_FIELD: code,
        "error_type": "PassContentRefused",
        "reason_code": code,
    }


def refused_code(fields: Mapping[str, Any] | None) -> str | None:
    """The recorded code when ``fields`` is a refused call's typed outcome, else ``None``."""
    if not isinstance(fields, Mapping) or fields.get("outcome") != REFUSED_OUTCOME:
        return None
    code = fields.get(CODE_FIELD)
    return code if isinstance(code, str) and _CODE.fullmatch(code) else UNNAMED


def refusal_tally(entries: Iterable[Mapping[str, Any] | None]) -> dict[str, Any]:
    """How many recorded calls were refused, and their codes (sorted, each once)."""
    codes = [c for c in (refused_code(e) for e in entries) if c is not None]
    return {"pass_content_refused": len(codes), "pass_content_codes": sorted(set(codes))}

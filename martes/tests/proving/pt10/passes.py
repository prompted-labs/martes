"""The four scored passes and their orders (G1 amendment 1 section 3.1).

For each model and configuration:

* **P1, P2, P3**: the full set at seed ``S1`` (20261129, the product's default), three times. P1
  runs the fixed member order (ascending ``member_id``); **P2 and P3 run one other fixed order**, a
  deterministic shuffle, so a position effect shows up as disagreement. The amendment says "a
  different fixed shuffled order for P2 and P3"; that is read as one shuffled order shared by both,
  so P2 against P3 is a pure repeat and P1 against either is the position test. The reading is
  recorded here and in the run record.
* **P4**: the full set at the changed seed ``S2`` (20261130), in the same order as P1.

The shuffle sorts members by ``sha256("pt10-order/1:" + member_id)``: a fixed, dependency-free
permutation that no Python or library version can change.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

from proving.pt10.manifest import Member
from proving.pt10.variant import S1, S2

__all__ = ["ORDER_SALT", "PASSES", "SCORED_PASS_IDS", "PassSpec", "member_order"]

ORDER_SALT: Final = "pt10-order/1:"
OrderKind = Literal["manifest", "shuffled"]


@dataclass(frozen=True)
class PassSpec:
    pass_id: str
    seed: int
    order: OrderKind
    window: str


PASSES: Final = (
    PassSpec("P1", S1, "manifest", "P1"),
    PassSpec("P2", S1, "shuffled", "other"),
    PassSpec("P3", S1, "shuffled", "other"),
    PassSpec("P4", S2, "manifest", "P4"),
)
SCORED_PASS_IDS: Final = tuple(p.pass_id for p in PASSES)


def _shuffle_key(member: Member) -> str:
    return hashlib.sha256((ORDER_SALT + member.member_id).encode("ascii")).hexdigest()


def member_order(members: Sequence[Member], order: OrderKind) -> tuple[Member, ...]:
    """``members`` in the pass's fixed order (see the module docstring)."""
    by_id = sorted(members, key=lambda m: m.member_id)
    if order == "manifest":
        return tuple(by_id)
    return tuple(sorted(by_id, key=_shuffle_key))

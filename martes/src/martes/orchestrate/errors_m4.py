"""The M4 named errors (§4.18).

Each carries its exit code and fixed reason code as class attributes, so the CLI table maps it
by class name and a monitor reads one closed name. Messages are fixed strings: a retracted DOI,
a review target, a conflicting group id or a typed value never enters one (MF-4).

``ProfileNotInCatalog`` is **not** a class: PD1 (D2-5) rules one form,
``ConfigInvalid("cli.arguments", layer="per_query", reason_code="profile_not_in_catalog")``, exit
6. ``StoreUnavailable`` already maps to exit 3 and stays in ``state/errors.py``.
``PublicationRetracted`` lives in ``state/errors.py`` too — beside ``StateError``, the leaf the
gate and this module both import — and is re-exported here so an orchestrate-side caller keeps
one name. The state layer raises that one class; there is no second copy.
"""

from __future__ import annotations

from typing import Final

from martes.state.errors import PublicationRetracted

__all__ = [
    "PublicationRetracted",
    "RetractTargetUnknown",
    "ReviewAlreadyResolved",
    "ReviewTargetUnknown",
    "ReviewValueNotInGroup",
]


class RetractTargetUnknown(Exception):
    """No committed publication row has the requested DOI (exit 6; nothing changed)."""

    exit_code: Final[int] = 6
    reason_code: Final[str] = "retract_target_unknown"

    def __init__(self) -> None:
        super().__init__("no committed publication has this DOI")


class ReviewTargetUnknown(Exception):
    """No conflicted-value group has the requested id (exit 6)."""

    exit_code: Final[int] = 6
    reason_code: Final[str] = "review_target_unknown"

    def __init__(self) -> None:
        super().__init__("no review group has this id")


class ReviewAlreadyResolved(Exception):
    """The group already has a decision; a review decision is one-shot (exit 6)."""

    exit_code: Final[int] = 6
    reason_code: Final[str] = "review_already_resolved"

    def __init__(self) -> None:
        super().__init__("the review group is already resolved")


class ReviewValueNotInGroup(Exception):
    """A typed ``--value`` matches no member of the group (exit 6; the message names no digit)."""

    exit_code: Final[int] = 6
    reason_code: Final[str] = "review_value_not_in_group"

    def __init__(self) -> None:
        super().__init__("the typed value matches no member of the group")

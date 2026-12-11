"""The read-only daemon observer (plan S-52a). Test code only; imported as ``proving.observer``.

``ReadOnlyObserver`` makes the four allowlisted reads (``GET /api/tags``, ``GET /api/version``,
``GET /api/ps``, ``POST /api/show`` for the named tags) and refuses every other route.
"""

from proving.observer.readonly import (
    ALLOWED_ROUTES,
    PsEntry,
    ReadOnlyObserver,
    ShowFacts,
    TagFacts,
)

__all__ = ["ALLOWED_ROUTES", "PsEntry", "ReadOnlyObserver", "ShowFacts", "TagFacts"]

"""The record predicates the stages share: which values a later stage builds from.

One home for the ``disposition == "asserted"`` reading. The graph, the vocabulary and the
publication row's ``value_count`` all count the same values, so the count the extract stage
persists is selected by the same predicate the later stages read.
"""

from __future__ import annotations

from martes.contracts.extraction import ExtractedValue, Extraction

__all__ = ["asserted_items"]


def asserted_items(extraction: Extraction) -> list[ExtractedValue]:
    """The values whose ``disposition`` is ``asserted``; ``disputed`` and ``duplicate`` drop."""
    return [item for item in extraction.items if item.disposition == "asserted"]

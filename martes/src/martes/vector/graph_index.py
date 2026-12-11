"""The graph half of the point contract: does a point's node exist, with the right type? (D7)

A Qdrant point is written only when its ``graph_node_id`` resolves in the publication's Oxigraph
graph as the kind the point claims. The check is the shipped template pair S15 landed —
``claim_node`` and ``crop_node`` both bind ``?node`` and project it, so the query is
``ASK``-shaped as a projection and returns one row exactly when the node has that RDF type in
that publication graph. No text is built here; ``GraphStore.query_template`` owns that surface.

Wrong type is therefore two distinct refusals, and both are real: the contract's IRI pattern
refuses a claim point whose IRI is a crop IRI (or the reverse) before this module is reached, and
a node of the right IRI shape but the other RDF type returns no row here. The store treats a
``False`` as ``PointGraphMismatch`` and writes nothing.

The publication scoping is the store's default-graph argument: a node IRI from another
publication's graph is simply not in this graph, so it returns no row. A foreign node cannot pass
by naming a publication the caller does not own.
"""

from __future__ import annotations

from typing import Protocol

from pyoxigraph import NamedNode, Variable

from martes.contracts.vector_point import PointKind
from martes.graph.store import GraphStore

__all__ = ["GraphNodeIndex", "OxigraphNodeIndex"]

_TEMPLATE_BY_KIND: dict[PointKind, str] = {"claim": "claim_node", "crop": "crop_node"}
_NODE: Variable = Variable("node")


class GraphNodeIndex(Protocol):
    """The one question the store asks the graph before a write."""

    def contains(self, *, kind: PointKind, graph_node_id: str, publication_id: str) -> bool: ...


class OxigraphNodeIndex:
    """``GraphNodeIndex`` over the S15 ``GraphStore``, using the shipped node templates."""

    def __init__(self, store: GraphStore) -> None:
        self._store = store

    def contains(self, *, kind: PointKind, graph_node_id: str, publication_id: str) -> bool:
        rows = self._store.query_template(
            _TEMPLATE_BY_KIND[kind],
            {_NODE: NamedNode(graph_node_id)},
            publication_id=publication_id,
        )
        return bool(rows)

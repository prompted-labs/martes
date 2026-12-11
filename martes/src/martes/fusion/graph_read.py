"""Graph reads for query-time fusion: the values and claims published papers state (§4.3).

Three shipped templates do the reading, each across every paper graph in one query:

* ``m4.values_by_property`` -- the asserted values one registry property has;
* ``m4.claims_by_property`` -- the claim nodes one registry property has;
* ``m4.claim_by_id`` -- one claim node, found by its claim id.

**The published set is a parameter.** Each reader takes the ids of the publications a caller may
see and returns rows of those publications only. A cross-graph template projects the paper's
graph name, and the filter runs here on that name, because a substitution binds one term and
never a list. A reader never resolves the set itself and never reads a publication outside it; an
empty set returns nothing without a query. Resolving the set (and failing closed when it cannot
be resolved) is the published-set resolver's job.

**Bindings are typed values.** The property is a registry id and nothing else: a string that is
not a registry property is refused before any query. The claim id must be a claim id. Both are
bound through the store's substitution mechanism, so no caller text becomes query text, and this
module holds no query text at all, only template ids.

**Rows are as stored.** A reader reports what the graph holds. A claim's value and unit are read
from that claim's own node and from no other row. A claim that states only a value, or only a
unit, comes back with the other half absent; deciding what to do with a half pair is the item
builder's job, not a reason to hide the claim here. A row with no material formula is returned
with no key; whether it can be joined to a candidate is also decided later.

A typed literal the store holds that cannot be read back as its type means the store is not what
its writers wrote; that is ``StoreUnavailable("graph")``, never a guess.

Nothing here logs or counts: the readers keep no per-call record (the store-query log is not
built), and the counted drops belong to the steps that resolve provenance and claim hits.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from typing import Final

from pydantic import TypeAdapter, ValidationError
from pyoxigraph import Literal, QuerySolution, Variable

from martes.contracts._types import ClaimId
from martes.graph.iri import (
    GRAPH_IRI_PATTERN,
    claim_iri,
    publication_graph_iri,
    validate_publication_id,
)
from martes.graph.store import GraphStore
from martes.registry import package_registry
from martes.state.errors import StoreUnavailable

__all__ = [
    "CLAIMS_BY_PROPERTY",
    "CLAIM_BY_ID",
    "VALUES_BY_PROPERTY",
    "GraphClaimRow",
    "GraphReadRefused",
    "GraphValueRow",
    "claim_by_id",
    "claim_node_iri",
    "claims_by_property",
    "values_by_property",
]

VALUES_BY_PROPERTY: Final = "m4.values_by_property"
CLAIMS_BY_PROPERTY: Final = "m4.claims_by_property"
CLAIM_BY_ID: Final = "m4.claim_by_id"

_PROPERTY_ID: Final = Variable("property_id")
_CLAIM_ID: Final = Variable("claim_id")
_CLAIM_ID_TYPE: Final = TypeAdapter(ClaimId)

_REASON_MESSAGES: Final = {
    "property_not_in_registry": "a property binding is a registry property id",
    "claim_id_invalid": "a claim binding is a claim id",
    "published_set_invalid": "the published set is a collection of publication ids",
}


class GraphReadRefused(ValueError):
    """A binding or the published set was refused before any query. ``reason_code`` names it."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _REASON_MESSAGES:
            raise ValueError("unknown graph read reason code")
        super().__init__(_REASON_MESSAGES[reason_code])
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class GraphValueRow:
    """One asserted value of one published paper, as its graph stores it.

    ``chain_sentence_hash``, ``doi`` and ``markdown_sha256`` are the value's own provenance
    chain (value to sentence node to sentence hash, and the publication's DOI and document
    hash); any of them is ``None`` when the graph does not carry it.
    """

    publication_id: str
    value_id: str
    property_id: str
    material_entity_id: str | None
    material_key: str | None
    value: float
    unit: str
    span_id: str
    page: int
    sentence_hash: str
    chain_sentence_hash: str | None
    doi: str | None
    markdown_sha256: str | None


@dataclass(frozen=True, slots=True)
class GraphClaimRow:
    """One published claim node of one paper, as its graph stores it (no claim text)."""

    publication_id: str
    claim_id: str
    property_id: str
    material_entity_id: str | None
    material_key: str | None
    value: float | None
    unit: str | None
    span_id: str
    page: int
    sentence_hash: str


def claim_node_iri(row: GraphClaimRow) -> str:
    """The claim node's IRI in its paper's graph, built from the row and never read from it."""
    return claim_iri(publication_graph_iri(row.publication_id), row.claim_id)


def values_by_property(
    store: GraphStore, property_id: str, published: Collection[str]
) -> tuple[GraphValueRow, ...]:
    """The asserted values of one registry property, from the published papers only."""
    allowed = _published(published)
    prop = _registry_property(property_id)
    if not allowed:
        return ()
    rows = store.query_template(VALUES_BY_PROPERTY, {_PROPERTY_ID: Literal(prop)})
    return tuple(
        _value_row(publication, row)
        for row in rows
        if (publication := _publication_of(row, allowed)) is not None
    )


def claims_by_property(
    store: GraphStore, property_id: str, published: Collection[str]
) -> tuple[GraphClaimRow, ...]:
    """The claim nodes of one registry property, from the published papers only."""
    allowed = _published(published)
    prop = _registry_property(property_id)
    if not allowed:
        return ()
    rows = store.query_template(CLAIMS_BY_PROPERTY, {_PROPERTY_ID: Literal(prop)})
    return tuple(
        _claim_row(publication, row)
        for row in rows
        if (publication := _publication_of(row, allowed)) is not None
    )


def claim_by_id(
    store: GraphStore, claim_id: str, published: Collection[str]
) -> GraphClaimRow | None:
    """One claim node, or ``None`` when no published paper's graph holds it.

    A claim id found only in a paper outside the published set is not found.
    """
    allowed = _published(published)
    try:
        wanted = _CLAIM_ID_TYPE.validate_python(claim_id, strict=True)
    except ValidationError:
        raise GraphReadRefused("claim_id_invalid") from None
    if not allowed:
        return None
    rows = store.query_template(CLAIM_BY_ID, {_CLAIM_ID: Literal(wanted)})
    for row in rows:
        publication = _publication_of(row, allowed)
        if publication is not None:
            return _claim_row(publication, row)
    return None


# ---------------------------------------------------------------------------------- bindings


def _published(published: object) -> frozenset[str]:
    """The published ids as a validated set; a bare string is not a collection of ids."""
    if isinstance(published, str | bytes) or not isinstance(published, Collection):
        raise GraphReadRefused("published_set_invalid")
    return frozenset(validate_publication_id(member) for member in published)


def _registry_property(value: object) -> str:
    """The id, if and only if it names a registry property; checked before any query."""
    if type(value) is not str or value not in package_registry().property_ids:
        raise GraphReadRefused("property_not_in_registry")
    return value


# ---------------------------------------------------------------------------------- row decoding


def _publication_of(row: QuerySolution, allowed: frozenset[str]) -> str | None:
    """The publication a row came from if it is one of the published ones, else ``None``."""
    graph = row["g"]
    if graph is None or GRAPH_IRI_PATTERN.fullmatch(graph.value) is None:
        return None
    publication = graph.value.rsplit("/", 1)[-1]
    return publication if publication in allowed else None


def _text(row: QuerySolution, name: str) -> str | None:
    term = row[name]
    return None if term is None else str(term.value)


def _required(row: QuerySolution, name: str) -> str:
    text = _text(row, name)
    if text is None or not text:
        raise StoreUnavailable("graph")
    return text


def _optional(row: QuerySolution, name: str) -> str | None:
    text = _text(row, name)
    return text if text else None


def _number(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        raise StoreUnavailable("graph") from None


def _integer(text: str) -> int:
    try:
        return int(text)
    except ValueError:
        raise StoreUnavailable("graph") from None


def _value_row(publication: str, row: QuerySolution) -> GraphValueRow:
    return GraphValueRow(
        publication_id=publication,
        value_id=_required(row, "value_id"),
        property_id=_required(row, "property_id"),
        material_entity_id=_optional(row, "material_entity_id"),
        material_key=_optional(row, "material_key"),
        value=_number(_required(row, "value")),
        unit=_required(row, "unit"),
        span_id=_required(row, "span_id"),
        page=_integer(_required(row, "page")),
        sentence_hash=_required(row, "sentence_hash"),
        chain_sentence_hash=_optional(row, "chain_sentence_hash"),
        doi=_optional(row, "doi"),
        markdown_sha256=_optional(row, "markdown_sha256"),
    )


def _claim_row(publication: str, row: QuerySolution) -> GraphClaimRow:
    value = _optional(row, "value")
    return GraphClaimRow(
        publication_id=publication,
        claim_id=_required(row, "claim_id"),
        property_id=_required(row, "property_id"),
        material_entity_id=_optional(row, "material_entity_id"),
        material_key=_optional(row, "material_key"),
        value=None if value is None else _number(value),
        unit=_optional(row, "unit"),
        span_id=_required(row, "span_id"),
        page=_integer(_required(row, "page")),
        sentence_hash=_required(row, "sentence_hash"),
    )

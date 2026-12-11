"""Provenance resolution for paper evidence: does an item's chain reach its source? (§4.3)

A paper item is citable only when its chain resolves:

* a **claim** resolves through the paper's provenance read (the shipped ``provenance_chain``
  template, one single-graph query per publication): the claim node, its sentence node's hash,
  its page, the document hash and the DOI must all be there, and the sentence hash and page must be
  the same ones the item was built from. The same read returns the claim's statement text;
* a **value** carries its chain in its own row (its sentence node's hash, the publication's DOI
  and document hash), and the same completeness and agreement rules apply.

A publication with no DOI (a document-origin paper) has no ``provenance_chain`` row, so none of its
claims resolve; the item contract names a DOI, so such an item is not built. That is a drop, not a
silent skip: the caller counts it.

**The statement is returned, never kept.** ``ClaimProvenance.statement`` is the claim's text, for
the one caller that must show it to the answer model. It is hidden from ``repr``, it is not part
of any item, and nothing in this module logs, counts or persists it.

This module only reads and compares. Dropping and counting an unresolved item is the item
builder's decision, so the count is made once, where the item is dropped.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final

from pyoxigraph import NamedNode, QuerySolution, Variable

from martes.fusion.graph_read import GraphClaimRow, GraphValueRow
from martes.graph.iri import claim_iri, publication_graph_iri
from martes.graph.store import GraphStore
from martes.state.errors import StoreUnavailable

__all__ = [
    "PROVENANCE_CHAIN",
    "ClaimProvenance",
    "claim_chain_resolves",
    "read_claim_provenance",
    "value_chain_doi",
]

PROVENANCE_CHAIN: Final = "provenance_chain"
_CLAIM: Final = Variable("claim")


@dataclass(frozen=True, slots=True)
class ClaimProvenance:
    """One claim's resolved chain, with its statement text carried for the answer step only."""

    publication_id: str
    claim_id: str
    doi: str
    page: int
    sentence_hash: str
    markdown_sha256: str
    statement: str = field(repr=False)


def read_claim_provenance(
    store: GraphStore, wanted: Iterable[tuple[str, str]]
) -> Mapping[tuple[str, str], ClaimProvenance]:
    """The resolved chain of each ``(publication_id, claim_id)`` that has one.

    A claim whose chain does not resolve is simply absent from the result; the caller decides
    what that means. Each wanted claim is looked up with its own node bound, so a publication's
    other claims are not read.
    """
    found: dict[tuple[str, str], ClaimProvenance] = {}
    for publication_id, claim_id in sorted(set(wanted)):
        node = NamedNode(claim_iri(publication_graph_iri(publication_id), claim_id))
        rows = store.query_template(PROVENANCE_CHAIN, {_CLAIM: node}, publication_id=publication_id)
        for row in rows:
            chain = _chain(publication_id, claim_id, row)
            if chain is not None:
                found[(publication_id, claim_id)] = chain
                break
    return found


def claim_chain_resolves(row: GraphClaimRow, chain: ClaimProvenance | None) -> bool:
    """Whether ``chain`` is the resolved chain of the very claim ``row`` describes.

    The chain must exist and agree with the row on publication, claim, sentence hash and page: a
    chain that resolves to a different sentence or page is not this claim's chain.
    """
    return (
        chain is not None
        and chain.publication_id == row.publication_id
        and chain.claim_id == row.claim_id
        and chain.sentence_hash == row.sentence_hash
        and chain.page == row.page
    )


def value_chain_doi(row: GraphValueRow) -> str | None:
    """The DOI of a value whose own chain is complete and agrees with the row, else ``None``."""
    if row.doi is None or row.markdown_sha256 is None:
        return None
    if row.chain_sentence_hash != row.sentence_hash:
        return None
    return row.doi


def _chain(publication_id: str, claim_id: str, row: QuerySolution) -> ClaimProvenance | None:
    texts = {
        name: (None if row[name] is None else str(row[name].value))
        for name in (
            "claimId",
            "claimText",
            "sentenceHash",
            "page",
            "markdownSha256",
            "doi",
        )
    }
    if texts["claimId"] != claim_id or any(not texts[name] for name in texts):
        return None
    page = texts["page"]
    statement = texts["claimText"]
    sentence_hash, markdown, doi = texts["sentenceHash"], texts["markdownSha256"], texts["doi"]
    if page is None or statement is None or sentence_hash is None:
        return None
    if markdown is None or doi is None:
        return None
    try:
        page_number = int(page)
    except ValueError:
        raise StoreUnavailable("graph") from None
    return ClaimProvenance(
        publication_id=publication_id,
        claim_id=claim_id,
        doi=doi,
        page=page_number,
        sentence_hash=sentence_hash,
        markdown_sha256=markdown,
        statement=statement,
    )

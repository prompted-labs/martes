"""The named errors of the graph package (design §B.5.1, §B.6.1; plan S14).

Every class carries a fixed snake_case ``reason_code`` and a fixed message, so a failure is
identified the way every other martes error is (T-4 "Named errors", T-8 "Exceptions"). Messages
never embed a path, an IRI, a template id or any input: the C-23 filter reduces an exception to
its type and ``reason_code`` anyway, and the fixed text keeps every other reader equally safe.

``ShaclViolation`` is the one that carries data — the closed ``martes.shacl_report/1`` record,
which itself holds focus node, result path and shape id only (contracts/shacl_report.py). It is
the "named error" D5 requires when a validation pass blocks publication.
"""

from __future__ import annotations

from typing import Final

from martes.contracts.shacl_report import ShaclReport

__all__ = [
    "GraphError",
    "GraphIriNotApplicable",
    "GraphIriRequired",
    "GraphStageRefused",
    "InvalidGraphIri",
    "InvalidPublicationId",
    "JsonLdRefused",
    "PublishRefused",
    "ShaclViolation",
    "TemplateRefused",
]

_JSONLD_MESSAGES: Final = {
    "context_missing": "the document has no usable inline context",
    "context_term": "an inline-context entry is not a local prefix or term definition",
    "id_missing": "a node or reference has no id",
    "term_unknown": "a compact IRI names a prefix the inline context does not declare",
    "graph_missing": "the document has no graph body",
    "value_invalid": "a node value is not a literal or an id reference",
    "literal_invalid": "a literal's value is not a JSON scalar this expander carries",
}

_TEMPLATE_MESSAGES: Final = {
    "template_unknown": "no shipped template has this id",
    "template_file_missing": "a manifest entry names a template file that is not shipped",
    "template_sha_mismatch": "a shipped template does not match its pinned digest",
    "template_graph_form": "a template mixes a variable graph clause with a fixed one",
    "template_graph_unprojected": "a cross-graph template does not project its graph variable",
    "template_variable_unprojected": (
        "a substitution names a variable the template does not project"
    ),
    "template_not_query": "the template is an update, not a query",
    "template_not_select": "the template is not a SELECT query, so it yields no rows",
    "template_not_update": "the template is a query, not an update",
    "template_publication_scoped": "an update template names a publication IRI",
}


class GraphError(Exception):
    """Base of the graph errors. ``reason_code`` names the failure; messages are fixed."""

    reason_code: str = "graph_error"


class InvalidPublicationId(GraphError):
    """A value is not ``pub_`` plus 32 lowercase hex characters; no IRI is formed (O-SEC3-3)."""

    reason_code = "invalid_publication_id"

    def __init__(self) -> None:
        super().__init__("a publication id must be pub_ followed by 32 lowercase hex characters")


class InvalidGraphIri(GraphError):
    """A value is not a publication graph IRI: one publication, one graph, no suffix (O-SEC3-3)."""

    reason_code = "invalid_graph_iri"

    def __init__(self) -> None:
        super().__init__("a graph IRI must be the named graph of one publication")


class GraphIriRequired(GraphError):
    """A single-graph template was used with no publication id (D13, at call time)."""

    reason_code = "graph_iri_required"

    def __init__(self) -> None:
        super().__init__("a single-graph template needs the publication whose graph it reads")


class GraphIriNotApplicable(GraphError):
    """A publication id was passed to a cross-graph template, which reads no single graph."""

    reason_code = "graph_iri_not_applicable"

    def __init__(self) -> None:
        super().__init__("a cross-graph template reads no single publication graph")


class JsonLdRefused(GraphError):
    """A JSON-LD document cannot be expanded locally: no inline context, or an unknown term."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _JSONLD_MESSAGES:
            raise ValueError("unknown JSON-LD reason code")
        super().__init__(_JSONLD_MESSAGES[reason_code])
        self.reason_code = reason_code


class TemplateRefused(GraphError):
    """A shipped template cannot be used: unknown, unpinned, or the wrong kind."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _TEMPLATE_MESSAGES:
            raise ValueError("unknown template reason code")
        super().__init__(_TEMPLATE_MESSAGES[reason_code])
        self.reason_code = reason_code


class ShaclViolation(GraphError):
    """A validation pass found violations; publication is blocked and no graph is written (D5)."""

    reason_code = "shacl_violation"

    def __init__(self, report: ShaclReport) -> None:
        super().__init__("the publication does not conform to the SHACL shapes")
        self.report = report


_GRAPH_STAGE_MESSAGES: Final = {
    "graph_input_incomplete": "the publication row does not carry the graph stage's inputs",
    "graph_publication_mismatch": "the records belong to another publication",
    "graph_expansion_refused": "the records do not expand into a graph this build writes",
    "graph_cas_refused": "the content store refused the stage's record",
    "claim_ids_mismatch": "the publishable claim ids are not the claim set's own ids",
    "generated_shape_refused": "a generated shape is vacuous or its class has no instance",
}

_PUBLISH_MESSAGES: Final = {
    "publication_row_absent": "no publication row has this id",
    "publication_already_committed": "a committed publication is never abandoned",
    "publication_not_committable": "only a vectors-written row may commit",
    "publication_row_incomplete": "the row does not carry the facts a commit requires",
    "publication_graph_absent": "the publication's graph is not in the store",
    "publication_without_claims": "a publication with no claims is never committed",
}


class GraphStageRefused(GraphError):
    """A graph stage cannot do its work on this input; the stage returns a failed row, not a raise.

    Every code names a fact about the *input*, never a value: the seam's contract is that a stage
    reports a terminal row instead of raising, so a bad input must be expressible as a code.
    """

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _GRAPH_STAGE_MESSAGES:
            raise ValueError("unknown graph stage reason code")
        super().__init__(_GRAPH_STAGE_MESSAGES[reason_code])
        self.reason_code = reason_code


class PublishRefused(GraphError):
    """The publish protocol refuses a transition: the row is not in a state the design allows."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _PUBLISH_MESSAGES:
            raise ValueError("unknown publish reason code")
        super().__init__(_PUBLISH_MESSAGES[reason_code])
        self.reason_code = reason_code

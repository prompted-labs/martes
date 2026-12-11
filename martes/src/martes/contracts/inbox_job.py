"""``martes.inbox/2``: the one inbox job row per **admitted** DOI — the C-09↔C-10 contract
(manifest C1; D-13 §10; plan S-88; plan amendment 12 §3). Martes builds and writes it; no model
ever returns one.

The whitelist is closed (``extra="forbid"`` on every model here): never a query string or
fragment, a request/response header, a file path, provider result text, or the deprecated
Unpaywall ``evidence``/``updated`` members — the location URL carries no query or fragment
by shape, and a dropped query is recorded as ``location_query_stripped: true``. The
``licence`` is a string or an explicit null; a null is a captured fact, never a missing
record (D1).

``digest_source`` scopes the row's whole block of acquisition fields: ``'oa_location'`` means
``sha256``/``byte_length`` are the bytes fetched from ``oa_location_url``; ``'operator_local'``
means they are the operator-supplied file, while ``resolver``/``oa_status``/``license``/
``oa_location_*`` describe only the location the DOI record advertised. It has **no default**:
an unlabelled row cannot be built, so a local row can never silently assert the provider's
artifact.

The four ``operator_rights_*`` columns are all present or all absent (the table's CHECK). They
prove only **that** an operator asserted rights at a time — never that the assertion is true;
the attester is a self-declared identifier, not an authenticated identity, and no field here can
carry prose.

``CONTRACT_ID`` is the version pinned in the frozen seam manifest and carried in the row's
own ``contract_version`` field, verbatim.

A row names **exactly one origin**: a DOI (the acquisition lane) or a ``DocumentOrigin`` (the
operator-supplied document lane). ``document_origin`` is required exactly when ``doi`` is null,
and a document row nulls the four DOI-only acquisition fields. ``DocumentOrigin`` is a nested
model beside ``InboxOaLocation`` — unregistered and not re-exported, exactly as that class is.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import RecordId, Sha256Hex, UtcTimestamp
from .provider import Doi, Host, License, OaStatus

CONTRACT_ID: Final = "martes.inbox/2"

# The two meanings a row's content digest may carry; see the module docstring.
DigestSource = Literal["oa_location", "operator_local"]

# A self-declared attester identifier: 1-128 characters, not authenticated, not a key.
AttestedBy = Annotated[str, StringConstraints(min_length=1, max_length=128)]

# The fixed wording an attestation carries, so a later weaker wording is a different value.
OperatorRightsStatement = Literal["licensed-copy-v1"]

# A document identity derived from the PDF's sha256: ``doc_`` plus 32 lowercase hex characters.
DocumentId = Annotated[
    str, StringConstraints(pattern=r"^doc_[0-9a-f]{32}$", min_length=36, max_length=36)
]

# The code-owned statement a synthetic document origin carries; a weaker wording is a different
# value, never a downgrade of this one.
SYNTHETIC_DOCUMENT_STATEMENT: Final = "synthetic-document-v1"


def document_id_for_sha256(sha256: str) -> str:
    """The one derivation of a document id: ``"doc_" + sha256[:32]``.

    Pure and deterministic — no I/O, no state, and the same value in a second process — so the
    manifest writer and the admission lane cannot disagree about an id. A value that is not 64
    lowercase hex characters is refused without echoing it.
    """
    if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
        raise ValueError("a document id needs a 64-character lowercase-hex sha256")
    return f"doc_{sha256[:32]}"


# An http or https scheme; the resolver's in-memory location is already scheme-checked.
Scheme = Literal["http", "https"]

# A sanitised location URL: scheme:// + no whitespace, no quotes, and no ``?`` or ``#``.
_SanitisedUrl = Annotated[
    str,
    StringConstraints(
        pattern=r"^[a-z][a-z0-9+.\-]{1,15}://[^\s\"<>?#]+$", min_length=11, max_length=2048
    ),
]


class InboxOaLocation(ContractModel):
    """The acquired location, sanitised: host, scheme and the URL without query or
    fragment — never the raw resolver URL."""

    host: Host
    scheme: Scheme
    url_without_query_or_fragment: _SanitisedUrl

    @model_validator(mode="after")
    def _consistent(self) -> InboxOaLocation:
        if not self.url_without_query_or_fragment.startswith(f"{self.scheme}://"):
            raise PydanticCustomError("inbox_scheme_mismatch", "the URL matches the scheme")
        if self.host not in self.url_without_query_or_fragment:
            raise PydanticCustomError("inbox_host_mismatch", "the URL names the host")
        return self


class DocumentOrigin(ContractModel):
    """The code-owned marker that makes a document row's absent DOI unambiguous.

    Required exactly when the row's ``doi`` is null. ``statement`` is the code-owned wording, not
    model output; ``authored_by`` is the operator's self-declared identifier, non-empty after
    stripping and no longer than ``AttestedBy``.
    """

    kind: Literal["synthetic"]
    document_id: DocumentId
    statement: Literal["synthetic-document-v1"]
    authored_by: AttestedBy

    @model_validator(mode="after")
    def _authored_by_is_named(self) -> DocumentOrigin:
        if not self.authored_by.strip():
            raise PydanticCustomError(
                "document_authorship_invalid", "the attester is named after stripping"
            )
        return self


class InboxJob(ContractModel):
    """One admitted document's job for the M3 parser: where the PDF is and how it got there."""

    contract_id: ClassVar[str] = CONTRACT_ID

    job_id: RecordId
    doi: Doi | None
    doi_verified_by: Literal["crossref", "openalex"] | None
    resolver: Literal["unpaywall", "openalex", "arxiv"] | None
    oa_status: OaStatus | None
    license: License | None
    oa_location: InboxOaLocation | None
    document_origin: DocumentOrigin | None = None
    location_query_stripped: bool
    sha256: Sha256Hex
    byte_length: Annotated[int, Field(ge=0)]
    digest_source: DigestSource
    operator_rights_attested: bool | None = None
    operator_rights_attested_by: AttestedBy | None = None
    operator_rights_attested_at: UtcTimestamp | None = None
    operator_rights_statement: OperatorRightsStatement | None = None
    fetch_run_id: RecordId
    evidence_id: RecordId
    created_at: UtcTimestamp
    contract_version: str

    @model_validator(mode="after")
    def _consistent(self) -> InboxJob:
        if self.contract_version != CONTRACT_ID:
            raise PydanticCustomError(
                "inbox_contract_version", "the version is the pinned contract id"
            )
        if (self.doi is None) == (self.document_origin is None):
            raise PydanticCustomError(
                "inbox_origin_exactly_one", "a row names exactly one origin: a DOI or a document"
            )
        doi_only = (self.doi_verified_by, self.resolver, self.oa_status, self.oa_location)
        if self.document_origin is not None:
            if self.digest_source != "operator_local":
                raise PydanticCustomError(
                    "inbox_document_digest_source", "a document row's bytes are operator supplied"
                )
            if any(part is not None for part in doi_only):
                raise PydanticCustomError(
                    "inbox_document_doi_fields",
                    "a document row carries no DOI-only acquisition fields",
                )
        elif any(part is None for part in doi_only):
            raise PydanticCustomError(
                "inbox_doi_row_incomplete", "a DOI row carries its acquisition fields"
            )
        attestation = (
            self.operator_rights_attested,
            self.operator_rights_attested_by,
            self.operator_rights_attested_at,
            self.operator_rights_statement,
        )
        present = sum(part is not None for part in attestation)
        if present not in (0, len(attestation)):
            raise PydanticCustomError(
                "inbox_operator_attestation_incomplete",
                "the four operator-attestation fields are all present or all absent",
            )
        if present == len(attestation) and self.digest_source != "operator_local":
            raise PydanticCustomError(
                "inbox_operator_attestation_source",
                "only an operator_local row may carry an operator attestation",
            )
        return self

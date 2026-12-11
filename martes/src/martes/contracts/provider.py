"""``martes.provider/1``: the provider-adapter surface (manifest C4).

In-memory types only: the adapter maps one provider's response into these values, and no
persistence schema, config snapshot, manifest or audit row carries any provider
``url``/``title``/``snippet`` field. No provider-issued
result id is stored — the provenance ordinal is martes-minted and lives in the adapter's
in-run, in-memory map, never on one of these values.

The module also carries the shared value types M2's brief, inbox and result contracts need
for provider-fetched data: ``Doi`` (the payload shape ``^10\\.\\d{4,9}/\\S+$``),
``Host``, ``License`` (a string or an explicit null) and ``OaStatus``. ``CONTRACT_ID`` here
names the surface's version; the four types are exported as typed values, not registered.

Errors are fixed codes, never values; the adapter parses provider responses through
:meth:`ContractModel.from_untrusted`.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import CitationUrl, Sentence, Sha256Hex

CONTRACT_ID: Final = "martes.provider/1"

# A DOI in the shape pinned for the ``ingest`` payload and every nominated DOI.
Doi = Annotated[
    str,
    StringConstraints(pattern=r"^10\.\d{4,9}/\S+$", min_length=8, max_length=512),
]

# A bare hostname (no scheme, port, path, query or fragment).
Host = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,251}$", min_length=1, max_length=253),
]

# A resolver licence string such as ``cc-by-4.0``, or an explicit null when none was captured.
License = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$", min_length=1, max_length=128),
]

# An open-access status such as ``gold``, ``green``, ``hybrid``, ``bronze`` or ``closed``.
OaStatus = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z_]{0,31}$", min_length=1, max_length=32)
]

# The statuses that count as an OA record (design §B.8.3's open set). One constant serves both
# the admission lane and the egress gate: a closed status can never be
# licensed by an operator attestation, and no caller may hold a second copy that drifts.
OA_OPEN_STATUSES: Final[frozenset[str]] = frozenset({"gold", "green", "hybrid", "bronze"})

# One registration-agency label, e.g. ``Crossref`` or ``DataCite``.
Agency = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9 .()\-/]{0,63}$", min_length=1, max_length=64),
]

ProviderId = Literal["brave", "crossref", "openalex", "unpaywall", "arxiv"]

ProviderCallState = Literal["ok", "not_found", "auth_failed", "rate_limited", "unavailable"]


class WebSearchResult(ContractModel):
    """One search-provider result, exactly the manifest's four fields, in memory only."""

    contract_id: ClassVar[str] = CONTRACT_ID

    url: CitationUrl
    host: Host
    title: Sentence | None = None
    snippet: Sentence | None = None


class DoiRecord(ContractModel):
    """A DOI's verification facts as the verifying service returned them.

    ``title_sha256``/``abstract_sha256`` are the canonical digests of the record's title and
    abstract (``contracts/_canonical.py``'s token multiset), never their text: the digest is
    the only title/abstract value that leaves the client, and no contract, log or table holds
    the paper's words. Both verification clients (Crossref and OpenAlex) canonicalise through
    ``contracts/_canonical.py``, so a digest is provider-independent. A record whose service
    carries neither leaves both ``None``, and an admission that needs the title refuses rather
    than assumes it.
    """

    contract_id: ClassVar[str] = CONTRACT_ID

    doi: Doi
    verified_by: Literal["crossref", "openalex"]
    agency: Agency | None = None
    oa_status: OaStatus | None = None
    title_sha256: Sha256Hex | None = None
    abstract_sha256: Sha256Hex | None = None


class OaLocation(ContractModel):
    """One resolver-returned open-access location. In memory only: the inbox row whitelists
    a sanitised ``{host, scheme, url_without_query_or_fragment}``, never these fields."""

    contract_id: ClassVar[str] = CONTRACT_ID

    url: CitationUrl
    host: Host
    license: License | None = None


class ProviderOutcome(ContractModel):
    """One provider call's outcome as the adapter hands it to the caller. A non-``ok``
    state carries no payload — those surfaces surface as the typed ``Dependency*`` errors;
    a value keeps the adapter's own accounting in memory."""

    contract_id: ClassVar[str] = CONTRACT_ID

    provider: ProviderId
    state: ProviderCallState
    doi: Doi | None = None
    results: Annotated[list[WebSearchResult], Field(max_length=16)] | None = None
    record: DoiRecord | None = None
    location: OaLocation | None = None

    @model_validator(mode="after")
    def _consistent(self) -> ProviderOutcome:
        payload = (self.results, self.record, self.location)
        if self.state == "ok":
            if not any(part is not None for part in payload):
                raise PydanticCustomError(
                    "provider_outcome_payload", "an ok outcome carries its payload"
                )
        elif any(part is not None for part in payload):
            raise PydanticCustomError(
                "provider_outcome_payload", "only an ok outcome carries a payload"
            )
        return self

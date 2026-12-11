"""The O-SEC-3 egress gate: paper-derived content needs an open OA record and a licence basis.

The gate decides whether the supplied copy of one admitted DOI may be sent to the remote
``ingestion`` role. It is called by the two seams that carry paper-derived content — the
ingestion call helper (``extract`` and the three ``claimify`` calls) and
``MarkdownPipeline.transcribe`` (the vision call) — before any request is constructed.

The condition, in order:

1. **A document row takes the code-owned document limb, before any OA condition.** A row whose
   ``document_origin`` is set names no DOI and carries no OA record: it is an operator-supplied
   synthetic document, and its basis is authorship — not an OA record and not a licence. The
   limb runs **first** and refuses a contaminated row before the openness condition is
   consulted. The limb type-guards before reading any attribute of the origin, so a malformed
   origin (a plain string) refuses rather than raising ``AttributeError``.
2. **For every DOI row, openness is first and unconditional.** ``oa_status`` must be one of
   ``OA_OPEN_STATUSES``. No operator attestation can upgrade a closed row: attestation is about
   *which bytes*, not about whether an OA record exists.
3. **An ``oa_location`` row keeps the licence limb.** A null ``license`` refuses
   ``licence_unknown``; a valid-looking attestation does not leak across the branch.
4. **An ``operator_local`` row reads no licence.** ``license`` describes ``oa_location_url``,
   a different artifact. The four ``operator_rights_*`` fields must be complete and well
   formed; absent or declined refuses ``operator_licence_unestablished``, a claim with no
   usable evidence refuses ``operator_attestation_invalid``.

**The gate is a legal control, not a technical one.** An attestation proves only *that* an
operator asserted rights at a time, never *that* the assertion is true. No record produced
here says a licence was *verified*; an OA allow names ``basis="operator_attestation"``
(:data:`ALLOW_BASIS`) and a document allow names ``basis="authored_document"``
(:data:`DOCUMENT_ALLOW_BASIS`), and neither treats ``operator_rights_attested_by`` or
``document_origin.authored_by`` as an authenticated identity. A document allow **authors no OA
status**: the limb refuses a document row that carries one rather than inventing a record for
it.

**The row is the job's own.** Callers read it with
:func:`martes.state.inbox_schema.read_inbox_job` (``Publication.inbox_job_id``), never a
newest-for-DOI read: two rows for one DOI coexist, and a cross-branch read would let one row's
evidence license another's bytes. This module imports no ``orchestrate`` code.
"""

from __future__ import annotations

import re
from typing import Final

from martes.contracts.inbox_job import DocumentOrigin, InboxJob
from martes.contracts.provider import OA_OPEN_STATUSES
from martes.llm.errors import OaEgressRefused
from martes.obs.counters import m3_counter

__all__ = [
    "ALLOW_BASIS",
    "ALLOW_WORDING",
    "DOCUMENT_ALLOW_BASIS",
    "DOCUMENT_ALLOW_WORDING",
    "oa_egress_allowed",
    "require_oa_egress",
    "valid_attestation",
    "valid_document_id",
    "valid_document_origin",
]

# The basis an allow record must name (security ruling section 4). It is never "verified".
ALLOW_BASIS: Final = "operator_attestation"
# The one sentence an allow may carry (security ruling section 4). Pinned so a later, weaker
# wording is a different value and never a silent edit.
ALLOW_WORDING: Final = "operator attested rights to the supplied copy — not verified"
# The only statement version the M3 attestation carries (``martes.inbox/2``).
_ATTESTED_STATEMENT: Final = "licensed-copy-v1"
# The basis a document-row allow must name. It names the *authored* document lane — an
# authorship assertion over an operator-supplied synthetic document — and is never "verified".
DOCUMENT_ALLOW_BASIS: Final = "authored_document"
# The one sentence a document allow may carry, pinned so a later weaker wording is a different
# value and never a silent edit.
DOCUMENT_ALLOW_WORDING: Final = (
    "operator attested authorship of the supplied document — not verified"
)
# The only statement a synthetic document origin carries; a weaker wording is a different value.
_DOCUMENT_STATEMENT: Final = "synthetic-document-v1"
# The contract's document-id shape (``doc_`` + 32 lowercase hex characters), re-derived here so
# a hand-built row cannot pass on the contract's say-so. ``valid_document_id`` is the one predicate
# for it: this module's ``valid_document_origin`` and ``DocumentPass``'s constructor both call it.
_DOCUMENT_ID: Final = re.compile(r"doc_[0-9a-f]{32}")


def valid_document_id(value: object) -> bool:
    """Whether ``value`` is the contract's document id shape: ``doc_`` + 32 lowercase hex.

    One predicate for the egress gate and the pass: ``valid_document_origin`` calls it and so does
    ``DocumentPass``'s constructor, so a future tightening cannot leave a pass whose id the egress
    gate would refuse.
    """
    return isinstance(value, str) and _DOCUMENT_ID.fullmatch(value) is not None


def valid_document_origin(origin: DocumentOrigin) -> bool:
    """Whether ``origin``'s authorship and identity are well formed.

    ``authored_by`` must be a string that is non-empty **after stripping** and within
    ``AttestedBy``'s 128-character bound; ``document_id`` must be the contract's ``doc_`` shape.
    Both are re-checked here even though the contract validates them on write and read: an
    append-only legacy row, or one built without validation, still refuses rather than passing
    on the model's say-so.
    """
    authored_by = origin.authored_by
    document_id = origin.document_id
    return (
        isinstance(authored_by, str)
        and 1 <= len(authored_by) <= 128
        and bool(authored_by.strip())
        and valid_document_id(document_id)
    )


def valid_attestation(row: InboxJob) -> bool:
    """Whether the row's four attester fields are complete and well formed.

    The row is re-checked here even though the contract validates it on write and read: an
    append-only legacy row, or one constructed without validation, still refuses rather than
    passing on a bare boolean.
    """
    attested_by = row.operator_rights_attested_by
    attested_at = row.operator_rights_attested_at
    return (
        row.operator_rights_attested == 1
        and row.operator_rights_statement == _ATTESTED_STATEMENT
        and isinstance(attested_by, str)
        and 1 <= len(attested_by) <= 128
        and isinstance(attested_at, str)
        and len(attested_at) == 20
    )


def oa_egress_allowed(row: InboxJob) -> tuple[bool, str | None]:
    """Whether ``row`` may send paper-derived content, and the refusal reason if it may not."""
    origin = row.document_origin
    if origin is not None:
        # The type guard runs before any attribute of ``origin`` is read: a flat string (or any
        # other non-``DocumentOrigin``) refuses rather than raising ``AttributeError``.
        if type(origin) is not DocumentOrigin:
            return False, "document_origin_unknown"
        if row.doi is not None:
            return False, "document_row_carries_doi"
        if row.oa_status is not None:
            return False, "document_row_carries_oa_status"
        if origin.kind != "synthetic":
            return False, "document_origin_unknown"
        if origin.statement != _DOCUMENT_STATEMENT:
            return False, "document_statement_mismatch"
        if not valid_document_origin(origin):
            return False, "document_authorship_invalid"
        return True, None
    if row.oa_status not in OA_OPEN_STATUSES:
        return False, "oa_status_not_open"
    if row.digest_source == "oa_location":
        if row.license is None:
            return False, "licence_unknown"
        return True, None
    # ``operator_local``: the licence column describes the advertised location, not these bytes.
    if not row.operator_rights_attested:
        return False, "operator_licence_unestablished"
    if not valid_attestation(row):
        return False, "operator_attestation_invalid"
    return True, None


def require_oa_egress(row: InboxJob) -> None:
    """Refuse with :class:`OaEgressRefused` unless ``row`` may send paper-derived content.

    A refusal increments ``oa_egress_refused_count`` under the refusal's own reason (the
    registry row carries ``labels: ["reason"]``), so a refusal cause is countable and not
    merely a total.
    """
    allowed, reason = oa_egress_allowed(row)
    if allowed:
        return
    if reason is None:  # pragma: no cover - a refusal always names its reason
        raise OaEgressRefused("oa_egress_refused")
    m3_counter("oa_egress_refused_count").add(reason=reason)
    raise OaEgressRefused(reason)

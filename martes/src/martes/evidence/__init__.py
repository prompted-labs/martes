"""C-07 ``evidence``: evidence records, the source fetch, the snapshot and the content store.

* ``EvidenceFetcher`` -- reads the Materials Project and every listed OPTIMADE provider through
  C-04's ``service`` zone clients and appends evidence rows (``martes.evidence.fetch``);
* ``plan_fetch`` -- what the sources are asked, from a ``QuerySpec`` (``martes.evidence.plan``);
* ``materials_project_rows`` / ``optimade_rows`` -- source records to evidence rows
  (``martes.evidence.normalize``);
* ``freeze_snapshot`` / ``load_snapshot`` / ``EvidenceSnapshot`` -- the frozen evidence set the
  ranker takes (``martes.evidence.snapshot``);
* ``ContentStore`` -- the CAS, which refuses request-derived content (``martes.evidence.cas``);
* ``PDF_SIGNATURE`` / ``is_pdf_bytes`` -- the one PDF container signature both the local
  admission lane and the DOI acquisition lane call (``martes.evidence.signature``);
* ``FetchBody`` and ``fetch_taint_refusal`` -- the taint mark on ``QuerySpec``-derived fetch
  bodies, for the capture tool (``martes.evidence.taint``).

The tables live in ``martes.state.evidence_schema``; this package is their only writer.
"""

from martes.evidence.cas import CAS_DIR_NAME, CAS_KINDS, CasKind, ContentStore
from martes.evidence.errors import (
    CasCorrupt,
    CasRefused,
    EvidenceError,
    EvidenceQueryUnderspecified,
    SnapshotMismatch,
)
from martes.evidence.fetch import (
    DEFAULT_MP_LIMIT,
    DEFAULT_OPTIMADE_MAX_RECORDS,
    DEFAULT_OPTIMADE_PAGE_LIMIT,
    EvidenceFetcher,
    FetchOutcome,
    MaterialsProjectSource,
    OptimadeQuerySource,
    OptimadeSource,
    SourceStatus,
)
from martes.evidence.normalize import (
    SKIP_REASONS,
    body_sha256,
    canonical_formula,
    content_hash_of,
    evidence_id_for,
    materials_project_rows,
    optimade_rows,
    space_groups_of,
)
from martes.evidence.plan import (
    DEFAULT_NELEMENTS_SPAN,
    MAX_NELEMENTS_VALUES,
    MAX_REQUIRED_ELEMENTS,
    FetchPlan,
    plan_fetch,
)
from martes.evidence.signature import PDF_SIGNATURE, is_pdf_bytes
from martes.evidence.snapshot import (
    SNAPSHOT_LABEL,
    EvidenceSnapshot,
    compute_snapshot_id,
    foreign_citations,
    freeze_snapshot,
    load_snapshot,
)
from martes.evidence.taint import (
    FetchBody,
    current_fetch_body,
    fetch_scope,
    fetch_taint_refusal,
    is_tainted,
)

__all__ = [
    "CAS_DIR_NAME",
    "CAS_KINDS",
    "DEFAULT_MP_LIMIT",
    "DEFAULT_OPTIMADE_MAX_RECORDS",
    "DEFAULT_NELEMENTS_SPAN",
    "DEFAULT_OPTIMADE_PAGE_LIMIT",
    "MAX_NELEMENTS_VALUES",
    "MAX_REQUIRED_ELEMENTS",
    "PDF_SIGNATURE",
    "SKIP_REASONS",
    "SNAPSHOT_LABEL",
    "CasCorrupt",
    "CasKind",
    "CasRefused",
    "ContentStore",
    "EvidenceError",
    "EvidenceFetcher",
    "EvidenceQueryUnderspecified",
    "EvidenceSnapshot",
    "FetchBody",
    "FetchOutcome",
    "FetchPlan",
    "MaterialsProjectSource",
    "OptimadeQuerySource",
    "OptimadeSource",
    "SnapshotMismatch",
    "SourceStatus",
    "body_sha256",
    "canonical_formula",
    "compute_snapshot_id",
    "content_hash_of",
    "current_fetch_body",
    "evidence_id_for",
    "fetch_scope",
    "fetch_taint_refusal",
    "foreign_citations",
    "freeze_snapshot",
    "is_pdf_bytes",
    "is_tainted",
    "load_snapshot",
    "materials_project_rows",
    "optimade_rows",
    "space_groups_of",
    "plan_fetch",
]

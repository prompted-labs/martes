"""C-09 DOI/OA acquisition (design C-09; plan S-95; the only path into the inbox).

* ``AcquisitionEngine`` -- the verify → resolve → fetch → CAS → inbox path for one run's
  DOIs (``martes.acquire.engine``), over the S-93 service clients and the ``acquire`` zone,
  returning one ``AcquisitionRow`` per DOI (``martes.result/2``);
* ``AcquireFetch`` -- one ``acquire``-zone fetch exchange, provenance-gated to the
  resolver-returned URLs of one DOI;
* ``AcquirePolicyRefused`` -- the typed policy refusal (every resolver-returned location
  refused; amendment 1 § 3.2) that the caller records as ``gap(acquire_refused_by_policy)``
  and maps to exit 6 (plan S-97);
* ``AcquireContentRefused`` -- the typed content refusal (the fetched bytes are not a PDF,
  ``acquire_pdf_signature_invalid``); it shares ``AcquireRefused`` with the policy refusal so
  both callers catch one class;
* ``AcquireResolutionError``, ``AcquireError`` -- the other named failures
  (``martes.acquire.errors``).
"""

from .engine import (
    ACQUIRE_SERVICE_ID,
    AcquireFetch,
    AcquisitionEngine,
    DoiVerification,
    VerifiedBy,
    arxiv_id_of,
    format_utc,
    sanitised_location,
)
from .errors import (
    ACQUIRE_REASON_CODES,
    AcquireContentRefused,
    AcquireError,
    AcquirePolicyRefused,
    AcquireRefused,
    AcquireResolutionError,
)

__all__ = [
    "ACQUIRE_REASON_CODES",
    "ACQUIRE_SERVICE_ID",
    "AcquireContentRefused",
    "AcquireError",
    "AcquireFetch",
    "AcquirePolicyRefused",
    "AcquireRefused",
    "AcquireResolutionError",
    "AcquisitionEngine",
    "DoiVerification",
    "VerifiedBy",
    "arxiv_id_of",
    "format_utc",
    "sanitised_location",
]

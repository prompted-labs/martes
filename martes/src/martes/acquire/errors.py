"""Named acquire errors (plan S-95).

Every message is fixed text; no error carries a URL, a path, provider text or a location. The
DOI identifier itself is a payload the result contract carries by name, so the typed refusals
may carry it alongside only closed ``reason_code`` names -- never the refused URLs, the bytes
or the reason they were refused beyond the transport's own closed codes.

Two refusals share the :class:`AcquireRefused` base, so a caller that records a refusal catches
one class:

* :class:`AcquirePolicyRefused` -- every resolver-returned location was refused by the
  ``acquire`` zone; the DOI is ``gap(acquire_refused_by_policy)``;
* :class:`AcquireContentRefused` -- the zone returned bytes that are not a PDF, so no
  ``kind="pdf"`` object and no inbox row may exist; the disposition is the same gap and reason
  family (``ACQUIRE_REASON_CODES``).

Both leave the exit code to their caller: an ``ingest --doi`` run maps the refusal to exit 6
(plan S-97; G1 amendment 1 § 4), while the research lane records the gap and exits 0. The exit
code lives there, not here -- a self-carried code would leak to the research lane.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "ACQUIRE_REASON_CODES",
    "AcquireContentRefused",
    "AcquireError",
    "AcquirePolicyRefused",
    "AcquireRefused",
    "AcquireResolutionError",
]

# The acquisition lane's own refusals. Per-stage tuples are the repo pattern (the admission
# and parser sets do the same); a reason code names its own stage and the sets never share a
# member. The admission lane's ``pdf_signature_invalid`` is deliberately a different code: a
# supplied file's admission failure is not a fetch-time refusal.
ACQUIRE_REASON_CODES: Final = ("acquire_pdf_signature_invalid",)


class AcquireError(Exception):
    """Base of the acquire errors. ``reason_code`` is the stable snake_case failure name."""

    reason_code: str = "acquire_error"


class AcquireRefused(AcquireError):
    """Base of the acquisition refusals: the DOI and the closed per-location reason codes.

    ``doi`` names the DOI and ``reason_codes`` the closed codes in try order -- the only facts
    a ``gap(acquire_refused_by_policy)`` disposition may carry. The class carries **no**
    ``exit_code``: the ingest caller maps the refusal to 6 and the research lane records the
    gap (exit 0); ``cli.exit_codes`` reads an ``exit_code`` attribute, so a self-carried 6
    would leak into the research lane.
    """

    _MESSAGE: str = "the acquisition was refused"

    def __init__(self, doi: str, reason_codes: tuple[str, ...]) -> None:
        super().__init__(self._MESSAGE)
        self.doi = doi
        self.reason_codes = reason_codes


class AcquirePolicyRefused(AcquireRefused):
    """Every resolver-returned location of the DOI was refused by the ``acquire`` zone.

    The caller records ``gap(acquire_refused_by_policy)`` and -- for ``ingest --doi`` -- maps
    this to exit 6 (plan S-97); no CAS object is written and no inbox row exists.
    """

    _MESSAGE = "every resolver-returned location was refused by policy"

    def __init__(self, doi: str, reason_codes: tuple[str, ...]) -> None:
        super().__init__(doi, reason_codes)
        self.reason_code = "acquire_refused_by_policy"


class AcquireContentRefused(AcquireRefused):
    """The ``acquire`` zone returned bytes that are not a PDF container.

    The signature door-check refuses a candidate whose bytes do not begin ``%PDF-``; the
    candidate falls through to the next resolver location, and a DOI with no PDF candidate
    reaches this terminal refusal. Nothing is stored and no inbox row exists, so the caller
    records the same gap disposition and maps ``ingest --doi`` to exit 6 (the DOI fetch is
    not an operator-supplied file, so this is not the local admission lane's exit-4 family).
    """

    reason_code = "acquire_pdf_signature_invalid"

    def __init__(self, doi: str, reason_codes: tuple[str, ...]) -> None:
        super().__init__(doi, reason_codes)


class AcquireResolutionError(AcquireError):
    """A resolution's facts cannot be recorded under the frozen contracts.

    ``reason_code`` tells which fact is missing (``resolver_status_missing``: the resolvers
    that answered carried no open-access status, so the acquired object has no recordable
    ``martes.inbox/1`` status). This is neither a refusal nor ``abstract_only`` -- it is a
    loud failure the caller reports as a run failure, never a silently reshaped row.
    """

    def __init__(self, reason_code: str) -> None:
        super().__init__("the resolution's facts cannot be recorded")
        self.reason_code = reason_code

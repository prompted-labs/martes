"""Brief acceptance and storage (design:355, :629; G1 amendment 2 §4; plan S-94/S-96).

One helper child answers with one ``martes.brief/1`` contract. Code checks the brief before
anything is stored, and **one broken rule discards the whole brief** — the helper's own
rules, enforced here in code:

* the ``angle`` is the registered template id the child ran under (never a model-invented id);
* a nominated DOI is **stated in a fetched page or in a scholarly record** of this run — never
  taken from a search pointer. The check is textual membership in the run's fetched page texts
  and scholarly records;
* the ``summary_text`` carries no search-pointer text verbatim (titles and snippets are
  pointers for selection; the verbatim case is measurable, the paraphrase case is prompt
  quality's recorded residual — G1 amendment 2 §4, Brave ruling §3(b)(ii));
* the DOI list is the brief's only actionable field: nothing here reads ``summary_text``
  except the verbatim-pointer check, which reads it to refuse, never to act on it.

A brief that passes is written through the S-96 brief schema (``martes.state.brief_schema``)
with the angle resolved to ``{id, version, sha256}`` from martes's own prompt registry —
never from model output, so no model can mint a template hash.
"""

from __future__ import annotations

from martes.agents.helpers.errors import MintingRefused
from martes.agents.helpers.templates import RegisteredTemplate
from martes.contracts import Brief
from martes.obs import counter
from martes.state import Database
from martes.state.brief_schema import BriefAngleRef, BriefRow, write_brief

__all__ = ["accept_brief"]


def _stated_in_pages(doi: str, page_texts: tuple[str, ...]) -> bool:
    """Whether the DOI identifier is stated in one of the run's fetched page texts."""
    return any(doi in text for text in page_texts)


def _stated_in_records(doi: str, record_dois: frozenset[str]) -> bool:
    """Whether the DOI is one of this run's scholarly records' own DOIs."""
    return doi in record_dois


def _pointer_text_leaks(pointer_texts: tuple[str, ...], summary: str) -> bool:
    """Whether any search-pointer text (a result's title or snippet) appears verbatim in the
    summary. The comparison is the pointer's whitespace-normalised form inside the summary's:
    a pointer whose normalised form is absent is not quoted.

    No pointer text reaches the refusal message: the brief is refused with ``brief_pointer_
    text`` and discarded whole.
    """
    if not pointer_texts or not summary:
        return False
    lowered = " ".join(summary.casefold().split())
    for pointer in pointer_texts:
        needle = " ".join(pointer.casefold().split())
        if needle and needle in lowered:
            return True
    return False


def accept_brief(
    database: Database,
    *,
    brief: Brief,
    run_id: str,
    template: RegisteredTemplate,
    page_texts: tuple[str, ...],
    record_dois: frozenset[str],
    pointer_texts: tuple[str, ...],
    created_at: str,
) -> BriefRow:
    """Check one child brief against the run's facts; store it or discard it whole.

    ``page_texts`` are the fetched pages this run gave the child (its only summarisable
    source), ``record_dois`` the DOIs of the run's scholarly records, ``pointer_texts`` the
    titles and snippets of this run's search results — pointers, never sources. The return is
    the stored ``BriefRow``; a refused brief raises ``MintingRefused`` and writes nothing. The
    ``brief`` stage event's line (its ``duration_ms`` at the stage boundary) is the research
    loop's — S-97's; this module writes the row and the counter only.
    """
    if not isinstance(template, RegisteredTemplate) or brief.angle != template.angle:
        raise MintingRefused("brief_angle_mismatch")
    for doi in brief.nominated_dois:
        if not (_stated_in_pages(doi, page_texts) or _stated_in_records(doi, record_dois)):
            # The DOI's origin is a search pointer (or nothing this run fetched): the whole
            # brief is discarded. The code carries no doi.
            raise MintingRefused("brief_doi_unsourced")
    if _pointer_text_leaks(pointer_texts, brief.summary_text):
        raise MintingRefused("brief_pointer_text")
    angle = BriefAngleRef(id=template.angle, version=template.version, sha256=template.sha256)
    row = write_brief(database, brief, run_id=run_id, angle=angle, created_at=created_at)
    counter("brief_count").add(outcome="ok")
    return row

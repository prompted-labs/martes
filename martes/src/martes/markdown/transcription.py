"""The transcription stage's pure half: page selection, reconciliation and the vision seam.

M3's one cloud **vision** call is ``martes.prompt.transcription`` (design §B.8.1: ``crop_check`` and
``narration`` exist and do not run). The page it transcribes is a page the parser classified as
needing it — a page whose text layer is missing or below the parser's text threshold, so the
parser recorded ``scanned_page``. A page with no image to read is not a transcription target: the
parser records ``sparse_text`` there and the stage is *skipped*, not run on nothing.

**Numeric reconciliation (G1 D2).** The transcription's text is compared to the page's text layer
under one normalisation, applied to both sides: :func:`martes.validate.numbers.normalise_text`
(NFKC, minus folded) and :func:`martes.validate.numbers.numbers_in`. The metric is a multiset
intersection — a token the transcription invents and a token it drops are different failures, and
a set intersection would hide the second — reported as ``matched / total``. A page whose text layer
has no number has **no measurable rate**; that is recorded as ``None`` with
``numeric_text_layer_absent``, never as ``0.0``, because ``0.0`` would read as a total failure of a
page that had nothing to fail.

A rate below :data:`DISPUTE_THRESHOLD` is a **dispute**. The stage returns it; the publish path
(S28) is what keeps a disputed page's transcription out of the graph and the vector store (the
criterion moved there in roster amendment 2, A-7). This module only decides *that* it is disputed
and records why, so the decision has one home.

**The vision call is a seam, not a fake.** :class:`Transcriber` is the one method the stage needs.
The real implementation drives the checked, ledgered daemon client over a gate pass; the stage
takes it as an argument so a recorded or scripted transcriber exercises the same code path in a
test without a network call. No product code here knows a test double exists.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Final, Protocol

from martes.contracts.parse import Parse
from martes.contracts.transcription import Transcription
from martes.markdown.canonical import read_body
from martes.parse.worker import split_sentences
from martes.validate.numbers import normalise_text, numbers_in

__all__ = [
    "DISPUTE_THRESHOLD",
    "PageRender",
    "Reconciliation",
    "Transcriber",
    "TranscriptionBundle",
    "TranscriptionOutcome",
    "pages_needing_transcription",
    "reconcile",
    "text_layer",
]

# The PT-4 gate (``fixtures/vision/normalisation.json``'s ``scoring.pass_threshold``). A page under
# it is a dispute; the same number is used here so "reconciled" means one thing in the milestone.
DISPUTE_THRESHOLD: Final = 0.98

# The parser's reason code for a page whose text layer is below its threshold while the page has
# an image: exactly the page a vision transcription can repair.
NEEDS_TRANSCRIPTION_REASON: Final = "scanned_page"


@dataclass(frozen=True)
class PageRender:
    """One rendered page offered to the vision role: its page, its id, its box and its PNG bytes.

    ``bbox`` is the box of the region the transcription came from, in PDF points: a transcribed
    sentence has no text-layer geometry of its own, so the region box is the span it anchors to.
    ``page_id`` comes from :func:`martes.markdown.visuals.page_id_for`, never from this module.
    """

    page: int
    page_id: str
    bbox: tuple[float, float, float, float]
    image: bytes


class Transcriber(Protocol):
    """The one call the transcription stage makes: a rendered page in, a transcription out."""

    async def transcribe(self, render: PageRender) -> Transcription: ...


@dataclass(frozen=True)
class Reconciliation:
    """How well a transcription's numbers match the page's text layer."""

    matched: int
    total: int
    rate: float | None
    disputed: bool
    reason_code: str | None


@dataclass(frozen=True)
class TranscriptionOutcome:
    """One transcribed page: its id, its text and its reconciliation (the recorded measurement)."""

    page: int
    page_id: str
    transcription: Transcription
    reconciliation: Reconciliation


@dataclass(frozen=True)
class TranscriptionBundle:
    """Every page the stage transcribed, in page order, with the sentence lines it contributed."""

    outcomes: tuple[TranscriptionOutcome, ...]
    lines_by_page: dict[int, tuple[str, ...]]


def pages_needing_transcription(sidecar: Parse) -> tuple[int, ...]:
    """The pages whose parser reason code says a vision transcription is needed, in page order."""
    return tuple(
        page.page
        for page in sidecar.pages
        if page.reason_code == NEEDS_TRANSCRIPTION_REASON
    )


def text_layer(body: bytes, page: int) -> str:
    """The body's text lines for one page, joined by a space (the reconciliation's ground truth)."""
    _, lines = read_body(body)
    return " ".join(line.text for line in lines if line.page == page)


def reconcile(text_layer_text: str, transcription: Transcription) -> Reconciliation:
    """Compare the transcription's numbers to the text layer's, as a multiset intersection.

    Both sides go through the same extractor, so a formatting difference the extractor folds (a
    Unicode minus, a thousands separator) is not scored as a transcription error, and two different
    numbers that normalise alike are compared as written.
    """
    truth = Counter(numbers_in(normalise_text(text_layer_text)))
    said = Counter(numbers_in(normalise_text(transcription.text)))
    matched = sum((truth & said).values())
    total = sum(truth.values())
    if total == 0:
        return Reconciliation(
            matched=0, total=0, rate=None, disputed=False, reason_code="numeric_text_layer_absent"
        )
    rate = matched / total
    disputed = rate < DISPUTE_THRESHOLD
    return Reconciliation(
        matched=matched,
        total=total,
        rate=rate,
        disputed=disputed,
        reason_code="numeric_dispute" if disputed else None,
    )


def sentence_lines(text: str) -> tuple[str, ...]:
    """The transcription text as canonical body lines (one sentence per line, NFC, non-empty)."""
    return tuple(split_sentences(text))

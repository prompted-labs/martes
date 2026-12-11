"""The ``claimify`` stage: the four Claimify stages and the publishability determination (plan S16).

The stage implements the S27 seam (``martes.orchestrate.stage.Stage``): a ``martes.publish/1``
row in, one ``martes.stage/1`` row out. It does its work and hands the result on; it neither
advances the publication row nor writes another stage's state — the wire pass (S28) records the
row, fills the store ids for the claims this stage marks publishable, and sends the claim set to
the graph and the vector store.

**The four stages, in D6's order.**

1. **Sentence splitting with context** (``martes.claims.sentences``) — deterministic, from the
   canonical body and its sidecar; no model call.
2. **Selection** (``martes.prompt.claimify_select``, role ``claimify_select``) — one typed
   ``martes.claim_selection/2`` reply per contiguous window of candidate sentences
   (:data:`SELECT_CHUNK_SENTENCES`), merged in body order. The reply carries stage-global short
   ids (``s1..sN`` over the candidate list, sliced per window) and code maps each id back to its
   ``sentence_hash``. Code owns each reply's prompt triple and refuses a reply that does not
   decide each input id of its own window exactly once; a window that misses its slice is asked
   once more, and only the terminal attempt decides it (a lost sentence refuses the stage, a
   surplus of ids is accepted and then fails the stage at the end of selection). The merge is an
   ordered item sequence,
   never a merged ``ClaimSelection``: a paper whose sentence count exceeds the contract's
   2,000-item cap has no conforming single reply, and building one anyway re-triggers that cap.
3. **Disambiguation or drop** (``martes.prompt.claimify_disambiguate``, role ``claimify_select``
   — the disambiguation prompt is a prompt id, not a role, F-14) — one typed reply per contiguous
   window of selected sentences (:data:`DISAMBIGUATION_CHUNK_SENTENCES`; the reply shares the
   ``martes.claim_selection/2`` 2,000-item cap), merged in body order; a dropped sentence records
   its reason and stops here.
4. **Decomposition** (``martes.prompt.claim_set``, role ``claimify_decompose``) — one typed
   ``martes.claim_set/1`` reply per contiguous window of disambiguated sentences
   (:data:`DECOMPOSE_CHUNK_SENTENCES`), merged in body order. Each reply is a ``ClaimSet`` under
   the contract's 500-claim cap; a window whose reply is refused is halved and retried down to
   :data:`_MIN_DECOMPOSE_WINDOW` (per window, never globally). The merge is an ordered pair
   sequence, never a merged ``ClaimSet``: a whole-publication set over more than 500 claims has no
   conforming reply, and building one anyway re-triggers that cap.

**What code owns after decomposition.** The prompt defers five things to code, and each is
re-derived here from the code's own sources rather than trusted from the model: ``claim_id``
(``"clm_" + sha256(publication_id, sentence_hash, decomposition_index)[:32]``), the provenance
``span_id``/``page``/``section``/``origin`` (from the resolved body sentence), ``material_key``
and ``material_entity_id`` (from ``martes.entity``), ``verification`` and ``withheld_reason``
(``martes.claims.verification``), the store ids (left null: the wire pass assigns them), and the
prompt/model triple (from each ``ChatResult``). ``conditions`` too are code-owned: Ruling 2
inherits them from the extraction item the claim restates
(``martes.claims.verification.inherit_conditions``) rather than asking the model again. A claim
whose sentence hash did not survive selection and disambiguation is dropped, because decomposition
may only claim from sentences the earlier stages kept.

**A refusal is a row, not an exception.** A drift between body and sidecar, a selection that omits
a sentence, or an unusable input returns a ``failed`` row with its closed reason code. A typed
output failure after the client's bounded retries is a ``failed`` row too. Only a missing or
mismatched pass is left to propagate: that is a run-level failure (``DocumentPassRefused``), not a
stage bound.

**The ``claim_assertions`` sub-step (V8).** Once the claim set exists and before the stage ends,
the stage appends the second immutable ``paper_vocabulary/1`` document: the vocabulary document's
claim-side assertions, re-stated onto the publishable claims, keyed by
``(publication_id, base_content_digest)``. Production is code and makes no model call. The base
document is never rewritten; a missing base (the row carries a vocabulary but the stage was handed
none) or a mismatched one refuses. The derivation is pure, so a re-run re-derives the same bytes
and the content-addressed store keeps one object.

**Counters.** ``claimify_atomic_count`` counts the atomic claims; ``claims_withheld_count`` counts
the verified claims withheld with each reason; ``review_rows_written_count`` counts the review rows
this stage writes. Only a window's **terminal** attempt adds its *size of miss* (a clean retry adds
nothing): ``selection_missing_hash_count`` per expected hash the terminal reply left undecided and
``selection_extra_hash_count`` per id it decided outside its window. A selection window whose
terminal reply decides its slice plus surplus ids is accepted — the surplus is dropped and counted
— and selection then fails closed at its end when any surplus was seen, so nothing publishes. The
registry is closed and
belongs to the observability lane, so the sentence,
selected, disambiguated and dropped tallies and the verified/contradicted/unverifiable tallies are
carried on :class:`ClaimOutcome` for the run record rather than minted as new counters.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from pydantic import ValidationError

from martes.agents.ingestion import IngestionChat, chat_ingestion
from martes.claims.debug import (
    claim_debug_path,
    record_claim_debug,
    record_claimify_run,
    record_claimify_summary,
)
from martes.claims.documents import (
    decomposition_document,
    disambiguation_document,
    label_sentences,
    selection_document,
)
from martes.claims.errors import ClaimError
from martes.claims.sentences import ClaimCandidate, claim_candidates
from martes.claims.verification import (
    ClaimContext,
    claim_publishability,
    claim_table_scope,
    inherit_conditions,
    resolve_claim_entity,
    verify_claim_detail,
)
from martes.contracts import ContractInvalid
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceSelection
from martes.contracts.claim_set import (
    Claim,
    ClaimifyTrace,
    ClaimSet,
    ClaimSource,
    WithheldReason,
)
from martes.contracts.extraction import Extraction
from martes.contracts.inbox_job import InboxJob, document_id_for_sha256
from martes.contracts.paper_vocabulary import (
    Assertion,
    AssertionSubject,
    Grounding,
    PaperVocabulary,
    VocabularyTerm,
    assertion_id_for,
    counts_for,
    coverage_for,
)
from martes.contracts.parse import Parse
from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER
from martes.contracts.stage import Stage as StageRow
from martes.egress import current_pass
from martes.evidence import CasCorrupt
from martes.evidence.cas import ContentStore
from martes.evidence.errors import CasRefused
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.extraction.provenance import sentences_index
from martes.extraction.table import derive_table_geometry
from martes.llm import (
    ChatResult,
    DocumentPass,
    DocumentPassRefused,
    GatePass,
    OaEgressRefused,
    TypedOutputFailed,
)
from martes.llm.gate import admitted_pass_for_row
from martes.obs.counters import m3_counter
from martes.state.database import Database
from martes.state.inbox_schema import read_inbox_job
from martes.state.publication_schema import read_vocabulary_stats
from martes.state.review_schema import ReviewRow, make_review_row, write_review

__all__ = [
    "CLAIMIFY_DECOMPOSE_PROMPT_ID",
    "CLAIMIFY_DISAMBIGUATE_PROMPT_ID",
    "CLAIMIFY_SELECT_PROMPT_ID",
    "ClaimCounts",
    "ClaimOutcome",
    "ClaimSequence",
    "ClaimSink",
    "ClaimsStage",
    "InMemoryClaimSink",
    "build_claim_assertions",
]

# The ordered claims a chunked decomposition yielded. A named alias (not a bare
# ``tuple[Claim, ...]``) so a consumer-completeness grep for ``ClaimSequence`` finds every carrier
# site — ``ClaimOutcome.claims`` here and ``ClaimsGraphStage.claims`` in the graph stage.
type ClaimSequence = tuple[Claim, ...]

CLAIMIFY_SELECT_PROMPT_ID = "martes.prompt.claimify_select"
CLAIMIFY_DISAMBIGUATE_PROMPT_ID = "martes.prompt.claimify_disambiguate"
CLAIMIFY_DECOMPOSE_PROMPT_ID = "martes.prompt.claim_set"

# The selection call's batch size, in sentences. Bound against two limits, not one: it must sit
# under the contract's 2,000-item cap (``contracts/claim_selection.py``) so a reply can be built
# at all, and each call must fit the shipped 300 s daemon zone — the zone is per HTTP request
# with up to 3 transient attempts, so a chunk that overruns it on every attempt fails the run
# (S38). The rate is paper/model-dependent and was re-measured at S38c: 525.7 s for a
# 150-sentence window, i.e. 3.51 s/sentence worst — 2.5x the 1.4 s/sentence S20d once suggested.
# At that rate 150 x 3.51 s is 526.5 s, outside the zone (three of eight requests ran
# 377-526 s); 60 x 3.51 s is ~211 s, inside it with ~90 s headroom. This is the measured-safe
# default, not a correctness bound; if a chunk approaches ~240 s, lower the constant — never
# raise the zone to fit a chunk (a review ruling, Decision 1).
SELECT_CHUNK_SENTENCES: Final = 60

# The disambiguation call's batch size, in sentences. It reuses the selection call's shape: the
# reply is one ``martes.claim_selection/2`` reply (2,000-item cap) with one item per sentence, so
# the zone is the binding bound, not the contract. It is sized to the same measured rate: S38c
# measured 3.51 s/sentence worst (525.7 s for 150 sentences), so 150 x 3.51 s is 526.5 s — outside
# the 300 s zone — while 60 x 3.51 s is ~211 s, inside it, and 60 items sit far under the 2,000 cap.
# The rate is an inference from the selection call's shape, not a disambiguation measurement
# (amendment 15 §5). If a chunk approaches ~240 s, lower the constant; never raise the zone.
# Tuned from S38c's counts.
DISAMBIGUATION_CHUNK_SENTENCES: Final = 60

# The decomposition call's batch size, in sentences. Two limits bind it, and the *sentence* is
# the unit because one sentence can yield more than one atomic claim:
#   * claim cap — the reply contract caps a ``ClaimSet`` at 500 claims. At 60 sentences the cap
#     tolerates 8.33 claims/sentence (500 / 60), where the former 100 tolerated 5.00, so moving
#     from 100 to 60 relaxes this bound rather than tightening it;
#   * daemon zone — S38c measured 3.51 s/sentence worst (525.7 s for a 150-sentence selection
#     window), which puts 100 sentences at ~351 s — outside the 300 s zone — and 60 at ~211 s,
#     inside it with ~90 s headroom. The former ~0.29 s/sentence derivation was falsified by
#     that run. The rate is an inference from the selection call's shape, not a decomposition
#     measurement (amendment 15 §5).
# A window whose reply is still refused is halved and retried down to
# :data:`_MIN_DECOMPOSE_WINDOW`, which stays as the rescue for a genuinely claim-dense window;
# extending that halving to timeouts is FU-M3-37, not this constant. Never raise the contract's
# cap or the zone to fit a chunk (a review ruling).
DECOMPOSE_CHUNK_SENTENCES: Final = 60

# The floor an adaptive decomposition window halves down to before a refusal propagates. At 25
# sentences even 20 claims/sentence is 500 claims; below this a refusal is not a size problem.
_MIN_DECOMPOSE_WINDOW: Final = 25

SELECT_ROLE = "claimify_select"
# The disambiguation prompt carries the selection stage's contract and role;
# ``claimify_disambiguate`` is a prompt id, not a role (amendment 3 §3.2, F-14), so the registry's
# ``claimify_select`` role is the one it runs under.
DISAMBIGUATION_ROLE = "claimify_select"
DECOMPOSE_ROLE = "claimify_decompose"

# The selection miss counters (``M3-F-15``/``M3-F-16``). The pair is named at each window call
# site and passed into ``_owned_items``, so disambiguation can be given its own pair without
# touching the classifier (FU-M3-41: its miss currently increments the selection counters).
_MISSING_HASH_COUNTER: Final = "selection_missing_hash_count"
_EXTRA_HASH_COUNTER: Final = "selection_extra_hash_count"

Clock = Callable[[], float]


@dataclass
class _ModelCallTally:
    """The model calls each selection stage made, for the opt-in S9j run record (S9j).

    A mutable accumulator filled by :meth:`ClaimsStage._select` and
    :meth:`ClaimsStage._disambiguate` so those methods keep returning their ordered items and
    results; the counts (including retries a ``results`` tuple cannot show) travel beside them.
    """

    selection: int = 0
    disambiguation: int = 0


@dataclass(frozen=True)
class ClaimCounts:
    """D6's stage and outcome tallies for one run (the run record reads these)."""

    sentences: int
    selected: int
    disambiguated: int
    dropped: int
    atomic: int
    verified: int
    contradicted: int
    unverifiable: int


@dataclass(frozen=True)
class ClaimOutcome:
    """One stage run's result: the claim sequence, its review rows, and which may publish.

    ``claims`` is the ordered :data:`ClaimSequence`, not a ``ClaimSet``: a whole-publication
    ``ClaimSet`` is capped at 500 claims (``contracts/claim_set.py``), so carrying one would
    re-trigger that cap on exactly the papers decomposition now chunks. ``publication_id`` is
    carried beside it so a consumer keeps the set-level publication fence.
    """

    publication_id: str
    claims: ClaimSequence
    review_rows: tuple[ReviewRow, ...]
    publishable: tuple[str, ...]  # claim ids the wire pass may write to both stores
    withheld: tuple[tuple[str, str], ...]  # (claim id, withheld reason)
    dropped: tuple[tuple[str, str], ...]  # (reason code, sentence hash), never paper text
    counts: ClaimCounts
    # The second immutable ``paper_vocabulary/1`` document this stage appends (V8); ``None`` only
    # for a pre-vocabulary publication whose row carries no vocabulary stats.
    claim_assertions: PaperVocabulary | None = None


class ClaimSink(Protocol):
    """Where the claim set goes after the stage: the wire pass wires it to the graph stage."""

    def deliver(self, outcome: ClaimOutcome) -> None: ...


class InMemoryClaimSink:
    """The default sink: keeps the outcomes in run order."""

    def __init__(self) -> None:
        self._outcomes: list[ClaimOutcome] = []

    @property
    def outcomes(self) -> tuple[ClaimOutcome, ...]:
        return tuple(self._outcomes)

    @property
    def latest(self) -> ClaimOutcome:
        if not self._outcomes:
            raise LookupError("no claim set has been delivered")
        return self._outcomes[-1]

    def deliver(self, outcome: ClaimOutcome) -> None:
        self._outcomes.append(outcome)


class ClaimsStage:
    """The ``claimify`` stage over the S27 seam."""

    def __init__(
        self,
        *,
        chat: IngestionChat,
        database: Database,
        store: ContentStore,
        extraction: Extraction,
        profile: M3Profile | None = None,
        sink: ClaimSink | None = None,
        vocabulary: PaperVocabulary | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        self._chat = chat
        self._database = database
        self._store = store
        self._extraction = extraction
        self._profile = M3Profile.from_package() if profile is None else profile
        self._sink: ClaimSink = InMemoryClaimSink() if sink is None else sink
        # The vocabulary document the ontology stage wrote (V7). The wire pass supplies it; a
        # stage built without one refuses only when the publication row says a vocabulary exists
        # (``_claim_assertions``), so a pre-vocabulary row still runs.
        self._vocabulary = vocabulary
        self._clock = clock

    async def run(self, context: Publication) -> StageRow:
        started = self._clock()
        try:
            outcome = await self.claimify(context)
        except OaEgressRefused:
            return self._row(context, started, state="failed", reason_code="egress_refused")
        except ClaimError as refusal:
            return self._row(context, started, state="failed", reason_code=refusal.reason_code)
        except TypedOutputFailed as failure:
            return self._row(context, started, state="failed", reason_code=failure.reason_code)
        except CasRefused:
            # The claim_assertions append is the only CAS write this stage makes (V8).
            return self._row(context, started, state="failed", reason_code="vocabulary_cas_refused")
        self._record_summary(outcome)
        self._write_reviews(outcome)
        self._count(outcome)
        self._sink.deliver(outcome)
        return self._row(context, started, state="ok", reason_code=None)

    async def claimify(self, context: Publication) -> ClaimOutcome:
        """Do the stage's work; raise a refusal rather than deliver a half-made claim set."""
        if self._extraction.publication_id != context.publication_id:
            raise ClaimError("extraction_publication_mismatch")
        granted = self._gate_pass(context)
        body, sidecar = self._inputs(context)
        candidates = claim_candidates(body, sidecar)
        if not candidates:
            return self._finish(
                context,
                sidecar=sidecar,
                candidates=candidates,
                selection=None,
                selected=(),
                disambiguation=None,
                resolved=(),
                raw=None,
                stage_prompt_ids=(),
                selection_calls=0,
                disambiguation_calls=0,
            )

        tally = _ModelCallTally()
        selection, select_results = await self._select(
            granted, context, candidates, self._inbox_row(context), tally=tally
        )
        selected = _chosen(candidates, selection)
        if not selected:
            return self._finish(
                context,
                sidecar=sidecar,
                candidates=candidates,
                selection=selection,
                selected=selected,
                disambiguation=None,
                resolved=(),
                raw=None,
                stage_prompt_ids=_prompt_ids(select_results),
                selection_calls=tally.selection,
                disambiguation_calls=tally.disambiguation,
            )

        disambiguation, disambiguation_results = await self._disambiguate(
            granted, context, selected, self._inbox_row(context), tally=tally
        )
        resolved = _chosen(selected, disambiguation)
        if not resolved:
            return self._finish(
                context,
                sidecar=sidecar,
                candidates=candidates,
                selection=selection,
                selected=selected,
                disambiguation=disambiguation,
                resolved=resolved,
                raw=None,
                stage_prompt_ids=_prompt_ids((*select_results, *disambiguation_results)),
                selection_calls=tally.selection,
                disambiguation_calls=tally.disambiguation,
            )

        raw, decompose_results = await self._decompose(
            granted, context, resolved, self._inbox_row(context)
        )
        return self._finish(
            context,
            sidecar=sidecar,
            candidates=candidates,
            selection=selection,
            selected=selected,
            disambiguation=disambiguation,
            resolved=resolved,
            raw=raw,
            stage_prompt_ids=_prompt_ids(
                (*select_results, *disambiguation_results, *decompose_results)
            ),
            selection_calls=tally.selection,
            disambiguation_calls=tally.disambiguation,
        )

    # ---- the three model stages ------------------------------------------------------------

    async def _typed_window(
        self,
        granted: GatePass | DocumentPass,
        *,
        role: str,
        prompt_id: str,
        failure: str,
        document: str,
        row: InboxJob,
    ) -> tuple[ChatResult, ClaimSelectionReply]:
        """One typed ``martes.claim_selection/2`` reply for a window document.

        ``failure`` is the stage's closed reason code for a wrong-contract reply, so selection
        and disambiguation refuse under their own prompt ids. A retried window passes the same
        ``document``: it re-asks the same question, not a new one.
        """
        result = await chat_ingestion(
            self._chat,
            role=role,
            prompt_id=prompt_id,
            granted=granted.carrying(document),
            row=row,
        )
        if not isinstance(result.output, ClaimSelectionReply):
            raise TypedOutputFailed(failure, "typed_output_wrong_contract")
        return result, result.output

    async def _owned_window(
        self,
        granted: GatePass | DocumentPass,
        *,
        role: str,
        prompt_id: str,
        failure: str,
        document: str,
        expected: Mapping[str, str],
        tolerate_extra: bool,
        row: InboxJob,
        missing_counter: str = _MISSING_HASH_COUNTER,
        extra_counter: str = _EXTRA_HASH_COUNTER,
    ) -> tuple[list[SentenceSelection], ChatResult, int, int]:
        """A window's owned items, asked once more when the reply does not decide its slice.

        A retry is the same window, document, prompt and pass. Only the **terminal** attempt
        decides the window and only it moves the miss counters, so a clean retry counts nothing.
        The returned surplus size is the terminal attempt's count of ids outside the slice (0
        unless ``tolerate_extra`` accepted it); the caller sums it **locally** and never reads the
        process-global counter for the decision. The last return is the number of calls this
        window made (1, or 2 after a retry) for the opt-in S9j run record.
        """
        result, reply = await self._typed_window(
            granted,
            role=role,
            prompt_id=prompt_id,
            failure=failure,
            document=document,
            row=row,
        )
        try:
            return (
                _owned_items(
                    reply,
                    expected=expected,
                    count=False,
                    missing_counter=missing_counter,
                    extra_counter=extra_counter,
                ),
                result,
                0,
                1,
            )
        except ClaimError as refusal:
            if refusal.reason_code != "selection_sentences_incomplete":
                raise
        result, reply = await self._typed_window(
            granted,
            role=role,
            prompt_id=prompt_id,
            failure=failure,
            document=document,
            row=row,
        )
        owned = _owned_items(
            reply,
            expected=expected,
            count=True,
            tolerate_extra=tolerate_extra,
            missing_counter=missing_counter,
            extra_counter=extra_counter,
        )
        surplus = len({item.id for item in reply.items} - set(expected))
        return owned, result, surplus, 2

    async def _select(
        self,
        granted: GatePass | DocumentPass,
        context: Publication,
        candidates: Sequence[ClaimCandidate],
        row: InboxJob,
        *,
        tally: _ModelCallTally | None = None,
    ) -> tuple[tuple[SentenceSelection, ...], tuple[ChatResult, ...]]:
        """Decide every candidate sentence in contiguous body-order windows.

        One call per window, each satisfiable under the contract's 2,000-item cap; a window whose
        reply does not decide its slice exactly is asked once more (same document, prompt and
        pass). Only the terminal attempt decides it: a clean retry counts nothing, a terminal
        reply that lost a sentence refuses the stage, and a terminal reply that decided the slice
        plus surplus ids is accepted with the surplus dropped and counted. The loop still decides
        every window so the counters cover the whole set, then fails closed if any surplus was
        accepted — the split completes a red run's evidence, it never makes a surplus publishable.
        The result is a plain ordered item sequence, never a merged ``ClaimSelection``.
        ``tally.selection`` receives the number of model calls made (each window's 1, or 2 after
        a retry) for the opt-in S9j record.
        """
        items: list[SentenceSelection] = []
        results: list[ChatResult] = []
        surplus_total = 0
        calls = 0
        labelled = label_sentences([candidate.sentence for candidate in candidates])
        for start in range(0, len(candidates), SELECT_CHUNK_SENTENCES):
            window = candidates[start : start + SELECT_CHUNK_SENTENCES]
            labelled_window = labelled[start : start + SELECT_CHUNK_SENTENCES]
            document = selection_document(
                self._profile, publication_id=context.publication_id, sentences=labelled_window
            )
            expected = {
                labelled_sentence.id: candidate.sentence.sentence_hash
                for labelled_sentence, candidate in zip(labelled_window, window, strict=True)
            }
            owned, result, surplus, window_calls = await self._owned_window(
                granted,
                role=SELECT_ROLE,
                prompt_id=CLAIMIFY_SELECT_PROMPT_ID,
                failure="claimify_select",
                document=document,
                expected=expected,
                tolerate_extra=True,
                row=row,
                missing_counter=_MISSING_HASH_COUNTER,
                extra_counter=_EXTRA_HASH_COUNTER,
            )
            items.extend(owned)
            results.append(result)
            surplus_total += surplus
            calls += window_calls
        if tally is not None:
            tally.selection = calls
        if surplus_total > 0:
            raise ClaimError("selection_sentences_incomplete")
        return tuple(items), tuple(results)

    async def _disambiguate(
        self,
        granted: GatePass | DocumentPass,
        context: Publication,
        selected: Sequence[ClaimCandidate],
        row: InboxJob,
        *,
        tally: _ModelCallTally | None = None,
    ) -> tuple[tuple[SentenceSelection, ...], tuple[ChatResult, ...]]:
        """Resolve every selected sentence in contiguous body-order windows.

        The reply shares the selection contract's 2,000-item cap, so the same window that keeps
        selection satisfiable keeps disambiguation satisfiable; the daemon zone is the binding
        bound. A window that misses its slice shares the selection retry, but disambiguation has
        no severity split: any terminal miss refuses the stage. The result is a plain ordered item
        sequence, never a merged ``ClaimSelection``; ``tally.disambiguation`` receives the number of
        model calls made (each window's 1, or 2 after a retry).
        """
        items: list[SentenceSelection] = []
        results: list[ChatResult] = []
        calls = 0
        labelled = label_sentences([candidate.sentence for candidate in selected])
        for start in range(0, len(selected), DISAMBIGUATION_CHUNK_SENTENCES):
            window = selected[start : start + DISAMBIGUATION_CHUNK_SENTENCES]
            labelled_window = labelled[start : start + DISAMBIGUATION_CHUNK_SENTENCES]
            document = disambiguation_document(
                publication_id=context.publication_id, sentences=labelled_window
            )
            expected = {
                labelled_sentence.id: candidate.sentence.sentence_hash
                for labelled_sentence, candidate in zip(labelled_window, window, strict=True)
            }
            owned, result, _, window_calls = await self._owned_window(
                granted,
                role=DISAMBIGUATION_ROLE,
                prompt_id=CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
                failure="claimify_disambiguate",
                document=document,
                expected=expected,
                tolerate_extra=False,
                row=row,
                # The selection pair today; FU-M3-41 gives disambiguation its own pair here.
                missing_counter=_MISSING_HASH_COUNTER,
                extra_counter=_EXTRA_HASH_COUNTER,
            )
            items.extend(owned)
            results.append(result)
            calls += window_calls
        if tally is not None:
            tally.disambiguation = calls
        return tuple(items), tuple(results)

    async def _decompose(
        self,
        granted: GatePass | DocumentPass,
        context: Publication,
        resolved: Sequence[ClaimCandidate],
        row: InboxJob,
    ) -> tuple[tuple[tuple[Claim, ChatResult], ...], tuple[ChatResult, ...]]:
        """Decompose every resolved sentence in contiguous body-order windows.

        One typed ``martes.claim_set/1`` reply per window, each satisfiable under the contract's
        500-claim cap. A window whose reply is refused is halved and retried
        (:meth:`_decompose_window`), so an underestimated claims-per-sentence ratio costs extra
        calls instead of the run. The merge is an ordered ``(claim, reply result)`` sequence,
        never a merged ``ClaimSet``: a whole-publication set over more than 500 claims has no
        conforming reply. The reply result rides with each claim so code can stamp the triple of
        the call that produced it.
        """
        pairs: list[tuple[Claim, ChatResult]] = []
        results: list[ChatResult] = []
        for start in range(0, len(resolved), DECOMPOSE_CHUNK_SENTENCES):
            window = resolved[start : start + DECOMPOSE_CHUNK_SENTENCES]
            window_pairs, window_results = await self._decompose_window(
                granted, context, window, row
            )
            pairs.extend(window_pairs)
            results.extend(window_results)
        return tuple(pairs), tuple(results)

    async def _decompose_window(
        self,
        granted: GatePass | DocumentPass,
        context: Publication,
        window: Sequence[ClaimCandidate],
        row: InboxJob,
    ) -> tuple[list[tuple[Claim, ChatResult]], list[ChatResult]]:
        """One window's decomposition, halving and retrying it when the reply is refused.

        A reply over an underestimated window can exceed the 500-claim ``ClaimSet`` cap and come
        back as a typed-output refusal. The refused window is split in half and each half retried
        at the smaller size, recursively down to :data:`_MIN_DECOMPOSE_WINDOW`; below that the
        refusal propagates. Halving is per window, so every other window keeps its default size,
        and each accepted reply is still one contract-valid ``ClaimSet`` merged in body order.
        """
        try:
            sentences = [candidate.sentence for candidate in window]
            document = decomposition_document(
                self._profile,
                publication_id=context.publication_id,
                doi=context.doi,
                sentences=sentences,
            )
            result = await chat_ingestion(
                self._chat,
                role=DECOMPOSE_ROLE,
                prompt_id=CLAIMIFY_DECOMPOSE_PROMPT_ID,
                granted=granted.carrying(document),
                row=row,
            )
            raw = result.output
            if not isinstance(raw, ClaimSet):
                raise TypedOutputFailed("claimify_decompose", "typed_output_wrong_contract")
        except TypedOutputFailed:
            if len(window) <= _MIN_DECOMPOSE_WINDOW:
                raise
            middle = len(window) // 2
            left_pairs, left_results = await self._decompose_window(
                granted, context, window[:middle], row
            )
            right_pairs, right_results = await self._decompose_window(
                granted, context, window[middle:], row
            )
            return left_pairs + right_pairs, left_results + right_results
        return [(claim, result) for claim in raw.claims], [result]

    # ---- reconciliation and the publishability determination ------------------------------

    def _finish(
        self,
        context: Publication,
        *,
        sidecar: Parse,
        candidates: Sequence[ClaimCandidate],
        selection: Sequence[SentenceSelection] | None,
        selected: Sequence[ClaimCandidate],
        disambiguation: Sequence[SentenceSelection] | None,
        resolved: Sequence[ClaimCandidate],
        raw: Sequence[tuple[Claim, ChatResult]] | None,
        stage_prompt_ids: Sequence[str],
        selection_calls: int = 0,
        disambiguation_calls: int = 0,
    ) -> ClaimOutcome:
        # Opt-in diagnosis: ``None`` unless ``MARTES_CLAIM_DEBUG_PATH`` names a file, so an unset
        # variable leaves the pipeline byte-identical (S9e).
        debug_path = claim_debug_path()
        candidate_sentences = [candidate.sentence for candidate in candidates]
        index = sentences_index(candidate_sentences)
        # Derive the table geometry **once per publication** over the full indexed sentence set
        # (every body sentence, not only the claims that survive selection), so a header or row
        # label an earlier stage dropped is still available to the verifier (V14r-C').
        table_geometry = derive_table_geometry(candidate_sentences, sidecar)
        resolved_hashes = {candidate.sentence.sentence_hash for candidate in resolved}
        claim_context = ClaimContext(
            publication=context,
            sidecar=sidecar,
            sentences=index,
            profile=self._profile,
            extraction=self._extraction,
            database=self._database,
            table_geometry=table_geometry,
        )
        dropped_at_selection = _selection_drops(selection)
        dropped_at_disambiguation = _selection_drops(disambiguation)
        dropped: list[tuple[str, str]] = dropped_at_selection + dropped_at_disambiguation
        validation_drops: dict[str, int] = {}
        reviews: list[ReviewRow] = []
        claims: list[Claim] = []
        withheld: list[tuple[str, str]] = []
        publishable: list[str] = []
        seen: set[str] = set()
        raw_claims: Sequence[tuple[Claim, ChatResult]] = () if raw is None else raw
        for item, result in raw_claims:
            claim_id = _claim_id(
                context.publication_id, item.source.sentence_hash, item.decomposition_index
            )
            if item.source.sentence_hash not in resolved_hashes:
                dropped.append(("claim_sentence_not_resolved", item.source.sentence_hash))
                validation_drops["claim_sentence_not_resolved"] = (
                    validation_drops.get("claim_sentence_not_resolved", 0) + 1
                )
                reviews.append(
                    self._drop_review(context, item, claim_id, "claim_sentence_not_resolved")
                )
                continue
            sentence = _first_sentence(index, item.source.sentence_hash)
            if sentence is None:
                dropped.append(("claim_sentence_unresolved", item.source.sentence_hash))
                validation_drops["claim_sentence_unresolved"] = (
                    validation_drops.get("claim_sentence_unresolved", 0) + 1
                )
                reviews.append(
                    self._drop_review(context, item, claim_id, "claim_sentence_unresolved")
                )
                continue
            if claim_id in seen:
                dropped.append(("claim_id_repeated", item.source.sentence_hash))
                validation_drops["claim_id_repeated"] = (
                    validation_drops.get("claim_id_repeated", 0) + 1
                )
                reviews.append(self._drop_review(context, item, claim_id, "claim_id_repeated"))
                continue
            seen.add(claim_id)
            claim = self._code_owned(
                item,
                claim_id=claim_id,
                sentence=sentence,
                context=context,
                stage_prompt_ids=stage_prompt_ids,
                result=result,
            )
            # Ruling 2: conditions are code-derived from the extraction item, never a second model
            # output. Inherit before verification so the condition limb reads the matched item's
            # typed conditions, and before the dispute/publishability limbs so they read them too.
            claim = inherit_conditions(claim, claim_context)
            verification, verification_reason = verify_claim_detail(claim, claim_context)
            claim = Claim.model_validate({**claim.model_dump(), "verification": verification})
            if debug_path is not None:
                # Only read the scope for the opt-in carrier: with the dump off the pipeline does
                # no per-claim work beyond the verifier's own resolution.
                scope = claim_table_scope(claim, claim_context)
                record_claim_debug(
                    debug_path,
                    publication_id=context.publication_id,
                    claim_id=claim.claim_id,
                    property_id=claim.property_id,
                    material_mention=claim.material_mention,
                    value=claim.value,
                    unit=claim.unit,
                    page=claim.source.page,
                    sentence_hash=claim.source.sentence_hash,
                    outcome=verification,
                    reason=verification_reason,
                    column_header_sentence_hash=(
                        scope.column_header.sentence_hash
                        if scope is not None and scope.column_header is not None
                        else None
                    ),
                    row_label_sentence_hash=(
                        scope.row_label.sentence_hash
                        if scope is not None and scope.row_label is not None
                        else None
                    ),
                )
            if verification != "verified":
                # D6: contradicted and unverifiable claims are recorded with their outcome and
                # routed to review; they carry no store id and no ``withheld_reason``.
                reviews.append(
                    make_review_row(
                        publication_id=context.publication_id,
                        property_id=claim.property_id,
                        reason_code=f"{verification}_claim",
                        member_count=1,
                        discriminator=claim.claim_id,
                    )
                )
            may_publish, withheld_reason = claim_publishability(claim, claim_context)
            if withheld_reason is not None:
                claim = Claim.model_validate(
                    {**claim.model_dump(), "withheld_reason": withheld_reason}
                )
                withheld.append((claim.claim_id, withheld_reason))
                reviews.append(self._withheld_review(context, claim, withheld_reason))
            if may_publish:
                publishable.append(claim.claim_id)
            claims.append(claim)

        tallies = {outcome: 0 for outcome in ("verified", "contradicted", "unverifiable")}
        for claim in claims:
            tallies[claim.verification] += 1
        counts = ClaimCounts(
            sentences=len(candidates),
            selected=len(selected),
            disambiguated=len(resolved),
            dropped=len(dropped),
            atomic=len(claims),
            verified=tallies["verified"],
            contradicted=tallies["contradicted"],
            unverifiable=tallies["unverifiable"],
        )
        record_claimify_run(
            debug_path,
            publication_id=context.publication_id,
            sentences_in_body=len(candidates),
            selection_calls=selection_calls,
            selected_sentence_hashes=[candidate.sentence.sentence_hash for candidate in selected],
            dropped_at_selection=dropped_at_selection,
            disambiguation_calls=disambiguation_calls,
            dropped_at_disambiguation=dropped_at_disambiguation,
            resolved_sentence_hashes=[candidate.sentence.sentence_hash for candidate in resolved],
            decomposition_input_count=len(resolved),
            claims_parsed=len(raw_claims),
            claims_dropped_by_validation=validation_drops,
            claims_reaching_verification=len(claims),
        )
        claim_assertions = self._append_claim_assertions(
            context, claims=claims, publishable=publishable
        )
        return ClaimOutcome(
            publication_id=context.publication_id,
            claims=tuple(claims),
            review_rows=tuple(reviews),
            publishable=tuple(publishable),
            withheld=tuple(withheld),
            dropped=tuple(dropped),
            counts=counts,
            claim_assertions=claim_assertions,
        )

    # ---- the claim_assertions document ------------------------------------------------------

    def _append_claim_assertions(
        self,
        context: Publication,
        *,
        claims: Sequence[Claim],
        publishable: Sequence[str],
    ) -> PaperVocabulary | None:
        """Append the second ``paper_vocabulary/1`` document after the claim set exists (V8).

        The vocabulary document is the base: the claim document's ``base_content_digest`` is its
        ``content_digest``, and the vocabulary record is never rewritten. A run whose row carries
        a vocabulary (``term_count > 0``) but which was handed no record refuses — the base is
        missing. A record for another publication, or the wrong document kind, is a mismatched
        base and refuses too. The record is a deterministic function of the base and the
        publishable claims, so a re-run with the same inputs re-derives the same bytes and the
        content-addressed store keeps one object.
        """
        vocabulary = self._vocabulary
        if vocabulary is None:
            stats = read_vocabulary_stats(self._database, context.publication_id)
            if stats is not None and stats.term_count > 0:
                raise ClaimError("paper_vocabulary_refused")
            return None
        if (
            vocabulary.document_kind != "vocabulary"
            or vocabulary.publication_id != context.publication_id
        ):
            raise ClaimError("paper_vocabulary_refused")
        chosen = set(publishable)
        try:
            record = build_claim_assertions(
                publication_id=context.publication_id,
                vocabulary=vocabulary,
                claims=[claim for claim in claims if claim.claim_id in chosen],
            )
        except ValidationError:
            raise ClaimError("paper_vocabulary_refused") from None
        self._store.put(
            record.model_dump_json().encode("utf-8"), kind="paper_vocabulary", tainted=False
        )
        return record

    def _code_owned(
        self,
        item: Claim,
        *,
        claim_id: str,
        sentence: Sentence,
        context: Publication,
        stage_prompt_ids: Sequence[str],
        result: ChatResult | None,
    ) -> Claim:
        """Re-derive every field the prompt defers to code, from the code's own sources."""
        if result is None:  # pragma: no cover - a claim only exists when decomposition ran
            raise ClaimError("decomposition_result_absent")
        key, entity_id = resolve_claim_entity(item.material_mention, database=self._database)
        values = item.model_dump()
        values.update(
            {
                "claim_id": claim_id,
                "publication_id": context.publication_id,
                "doi": context.doi,
                "document_id": _code_owned_document_id(context),
                "material_key": key,
                "material_entity_id": entity_id,
                "source": ClaimSource(
                    sentence_hash=sentence.sentence_hash,
                    span_id=sentence.span_id,
                    page=sentence.page,
                    section=sentence.section,
                    origin=sentence.origin,
                ).model_dump(),
                "claimify": ClaimifyTrace(
                    selection="selected",
                    disambiguation="resolved",
                    stage_prompt_ids=list(stage_prompt_ids),
                ).model_dump(),
                "verification": "unverifiable",
                "withheld_reason": None,
                "graph_node_id": None,
                "qdrant_point_id": None,
                "prompt_id": result.prompt_id,
                "prompt_version": result.prompt_version,
                "model_tag": result.model_tag,
            }
        )
        return Claim.model_validate(values)

    # ---- writes, counters and the row ------------------------------------------------------

    def _write_reviews(self, outcome: ClaimOutcome) -> None:
        for row in outcome.review_rows:
            if write_review(self._database, row):
                m3_counter("review_rows_written_count").add(reason=row.reason_code)

    def _record_summary(self, outcome: ClaimOutcome) -> None:
        """Write the opt-in per-publication summary line; a no-op when the dump is off (S9j)."""
        record_claimify_summary(
            claim_debug_path(),
            publication_id=outcome.publication_id,
            sentences=outcome.counts.sentences,
            selected=outcome.counts.selected,
            disambiguated=outcome.counts.disambiguated,
            dropped=outcome.counts.dropped,
            claims=outcome.counts.atomic,
            verified=outcome.counts.verified,
            contradicted=outcome.counts.contradicted,
            unverifiable=outcome.counts.unverifiable,
        )

    def _count(self, outcome: ClaimOutcome) -> None:
        m3_counter("claimify_atomic_count").add(len(outcome.claims))
        for _, reason in outcome.withheld:
            m3_counter("claims_withheld_count").add(reason=reason)

    def _drop_review(
        self, context: Publication, item: Claim, claim_id: str, reason_code: str
    ) -> ReviewRow:
        return make_review_row(
            publication_id=context.publication_id,
            property_id=item.property_id,
            reason_code=reason_code,
            member_count=1,
            discriminator=claim_id,
        )

    def _withheld_review(
        self, context: Publication, claim: Claim, reason_code: WithheldReason
    ) -> ReviewRow:
        return make_review_row(
            publication_id=context.publication_id,
            property_id=claim.property_id,
            reason_code=reason_code,
            member_count=1,
            discriminator=claim.claim_id,
        )

    def _gate_pass(self, context: Publication) -> GatePass | DocumentPass:
        row = self._inbox_row(context)
        admitted = admitted_pass_for_row(current_pass(), row)
        if admitted is None:
            raise DocumentPassRefused(
                "document_pass_required"
                if row.document_origin is not None
                else "gate_pass_required"
            )
        return admitted

    def _inbox_row(self, context: Publication) -> InboxJob:
        """The job's own inbox row; a publication that names no row fails closed."""
        row = read_inbox_job(self._database, context.inbox_job_id)
        if row is None:
            raise OaEgressRefused("oa_row_absent")
        return row

    def _inputs(self, context: Publication) -> tuple[bytes, Parse]:
        if context.markdown_sha256 is None:
            raise ClaimError("markdown_unavailable")
        if context.parse_sha256 is None:
            raise ClaimError("parse_unavailable")
        try:
            body = self._store.get(context.markdown_sha256)
            sidecar = Parse.from_untrusted_json(self._store.get(context.parse_sha256))
        except KeyError:
            raise ClaimError("source_object_absent") from None
        except (ContractInvalid, CasCorrupt):
            raise ClaimError("parse_invalid") from None
        return body, sidecar

    def _row(
        self, context: Publication, started: float, *, state: str, reason_code: str | None
    ) -> StageRow:
        return StageRow(
            publication_id=context.publication_id,
            stage="claimify",
            seq=STAGE_ORDER.index("claimify") + 1,
            state=state,  # type: ignore[arg-type]  # one of the three closed states
            reason_code=reason_code,
            duration_ms=max(0, int((self._clock() - started) * 1000)),
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )


def _owned_items(
    reply: ClaimSelectionReply,
    *,
    expected: Mapping[str, str],
    count: bool = True,
    tolerate_extra: bool = False,
    missing_counter: str = _MISSING_HASH_COUNTER,
    extra_counter: str = _EXTRA_HASH_COUNTER,
) -> list[SentenceSelection]:
    """The reply's items mapped id -> hash, or a refusal when it did not decide its window's ids.

    ``expected`` maps each short id in the window's slice to the sentence hash it names, so the map
    runs ``id -> hash`` and never the reverse. The reply's id set must equal the slice: an id
    outside it (an in-stage id from another window, or an id outside the stage) is a miss, and a
    hash the model copied back cannot match this id set either (the ``/2`` schema also refuses it).

    A refusal records *how far* the reply missed: one increment per expected id it left undecided
    (``M3-F-15``, ``missing_counter``) and one per id it decided outside its window (``M3-F-16``,
    ``extra_counter``). ``count`` is the attempt's terminal flag — a non-terminal attempt
    (``count=False``) refuses without moving the counters, so a retried-then-clean window counts
    nothing, while the terminal attempt counts the size of its miss once. ``tolerate_extra``
    accepts a reply that decided every expected id plus some outside the slice: the expected ids
    are mapped, the surplus is dropped and counted, and no refusal is raised. The counter names
    are parameters, not reads of a process-global, so a caller can give a window its own pair
    (disambiguation: FU-M3-41).
    """
    items = list(reply.items)
    expected_ids = set(expected)
    got = {item.id for item in items}
    missing = expected_ids - got
    extra = got - expected_ids
    if missing or extra:
        if count:
            if missing:
                m3_counter(missing_counter).add(len(missing))
            if extra:
                m3_counter(extra_counter).add(len(extra))
        if missing or not tolerate_extra:
            raise ClaimError("selection_sentences_incomplete")
    return [
        SentenceSelection(
            sentence_hash=expected[item.id],
            decision=item.decision,
            reason_code=item.reason_code,
        )
        for item in items
        if item.id in expected_ids
    ]


def _prompt_ids(results: Sequence[ChatResult]) -> tuple[str, ...]:
    """The distinct prompt ids in first-use order; N chunk windows of one prompt contribute one."""
    distinct: dict[str, None] = {}
    for result in results:
        distinct.setdefault(result.prompt_id, None)
    return tuple(distinct)


def _code_owned_document_id(context: Publication) -> str | None:
    """The document-origin claim's id, derived from the admitted PDF — never the model's value.

    A DOI-bearing publication carries no document id: the two origins exclude each other
    (``Claim._consistent`` refuses both, ``claim_origin_both``). A DOI-less publication whose PDF
    hash is absent fails closed — the id stays ``None`` rather than becoming a fabricated or
    partial value, and ``provenance_resolves`` withholds the claim — so the null case is never
    ``doc_None`` and never a truncated derivation.
    """
    if context.doi is not None:
        return None
    if context.pdf_sha256 is None:
        return None
    return document_id_for_sha256(context.pdf_sha256)


def _chosen(
    candidates: Sequence[ClaimCandidate], selection: Sequence[SentenceSelection]
) -> tuple[ClaimCandidate, ...]:
    """The candidates whose hash the stage kept, in body order."""
    kept = {item.sentence_hash for item in selection if item.decision == "selected"}
    return tuple(candidate for candidate in candidates if candidate.sentence.sentence_hash in kept)


def _selection_drops(selection: Sequence[SentenceSelection] | None) -> list[tuple[str, str]]:
    """Every dropped sentence as ``(reason code, sentence hash)``; no text."""
    if selection is None:
        return []
    return [
        (item.reason_code, item.sentence_hash)
        for item in selection
        if item.decision == "dropped" and item.reason_code is not None
    ]


def _first_sentence(
    index: Mapping[str, tuple[Sentence, ...]], sentence_hash: str
) -> Sentence | None:
    """The first body occurrence of ``sentence_hash`` (a hash may repeat across pages)."""
    occurrences = index.get(sentence_hash, ())
    return occurrences[0] if occurrences else None


def _claim_id(publication_id: str, sentence_hash: str, decomposition_index: int) -> str:
    """``"clm_" + sha256(publication id, sentence hash, decomposition index)[:32]`` (§B.4.2)."""
    payload = json.dumps(
        {
            "publication_id": publication_id,
            "sentence_hash": sentence_hash,
            "decomposition_index": decomposition_index,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "clm_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def build_claim_assertions(
    *,
    publication_id: str,
    vocabulary: PaperVocabulary,
    claims: Sequence[Claim],
) -> PaperVocabulary:
    """The ``claim_assertions`` document: the vocabulary's claim-side triples, re-stated (V8).

    Production is code, not a second model call (round 3 §2). For each publishable claim, the
    vocabulary document's assertions whose evidence cites the **same sentence** as the claim and
    whose term ``applies_to`` ``claim`` or ``both`` are re-stated with the claim subject and the
    claim's own evidence. A term declared ``claim`` must then have at least one claim assertion;
    a ``both`` term must have one in either document. A term failing its declared coverage is
    refused here, where the evidence exists, so a ``claim`` term can never publish unpinned.

    The record copies the base's terms and provenance, so the claim document is a pure
    re-projection of ``(base document, claim set)``: same inputs, same bytes.
    """
    applies_to = {term.term_id: term.applies_to for term in vocabulary.terms}
    covered_by_vocabulary = {assertion.term_id for assertion in vocabulary.assertions}
    by_sentence: dict[str, list[Assertion]] = {}
    for assertion in vocabulary.assertions:
        by_sentence.setdefault(assertion.evidence.sentence_hash, []).append(assertion)

    assertions: dict[str, Assertion] = {}
    for claim in claims:
        for source in by_sentence.get(claim.source.sentence_hash, ()):
            if applies_to.get(source.term_id) not in ("claim", "both"):
                continue
            assertion = Assertion(
                assertion_id=assertion_id_for(
                    publication_id,
                    AssertionSubject(kind="claim", id=claim.claim_id),
                    source.term_id,
                    source.object,
                ),
                triple=source.triple,
                subject=AssertionSubject(kind="claim", id=claim.claim_id),
                term_id=source.term_id,
                object=source.object,
                evidence=Grounding(
                    sentence_hash=claim.source.sentence_hash,
                    span_id=claim.source.span_id,
                    page=claim.source.page,
                    origin=claim.source.origin,
                ),
            )
            assertions.setdefault(assertion.assertion_id, assertion)

    covered_by_claims = {assertion.term_id for assertion in assertions.values()}
    for term in vocabulary.terms:
        if term.applies_to == "claim" and term.term_id not in covered_by_claims:
            raise ClaimError("paper_vocabulary_refused")
        if (
            term.applies_to == "both"
            and term.term_id not in covered_by_claims
            and term.term_id not in covered_by_vocabulary
        ):
            raise ClaimError("paper_vocabulary_refused")

    ordered = [assertions[key] for key in sorted(assertions)]
    terms = list(vocabulary.terms)
    counts = counts_for(terms)
    coverage = coverage_for(terms, len(ordered))
    content_digest = _claim_assertions_digest(
        publication_id=publication_id,
        vocabulary=vocabulary,
        terms=terms,
        assertions=ordered,
    )
    return PaperVocabulary(
        document_kind="claim_assertions",
        publication_id=publication_id,
        vocabulary_version=vocabulary.vocabulary_version,
        base_content_digest=vocabulary.content_digest,
        terms=terms,
        assertions=ordered,
        counts=counts,
        coverage=coverage,
        refused_by_reason={},
        provenance=vocabulary.provenance,
        content_digest=content_digest,
    )


def _claim_assertions_digest(
    *,
    publication_id: str,
    vocabulary: PaperVocabulary,
    terms: Sequence[VocabularyTerm],
    assertions: Sequence[Assertion],
) -> str:
    """The claim document's own digest over its exact content (deterministic, no model input).

    The vocabulary document's digest inputs plus ``document_kind``, the base digest and the
    assertions, so the claim document's identity reflects the claim set it re-projects.
    """
    payload = {
        "contract_id": PaperVocabulary.contract_id,
        "publication_id": publication_id,
        "document_kind": "claim_assertions",
        "vocabulary_version": vocabulary.vocabulary_version,
        "base_content_digest": vocabulary.content_digest,
        "provenance": vocabulary.provenance.model_dump(mode="json"),
        "terms": [
            term.model_dump(mode="json") for term in sorted(terms, key=lambda item: item.term_id)
        ],
        "assertions": [
            assertion.model_dump(mode="json")
            for assertion in sorted(assertions, key=lambda item: item.assertion_id)
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

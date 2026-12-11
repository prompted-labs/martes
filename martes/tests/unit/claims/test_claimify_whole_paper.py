"""The claimify chain over a paper whose claim count exceeds ``martes.claim_set/1``'s 500 cap.

``ClaimSet.claims`` caps at 500 (``contracts/claim_set.py``) and one sentence can yield more than
one atomic claim, so a paper with a few hundred resolved sentences has no conforming single
decomposition reply. ``ClaimsStage._decompose`` therefore decomposes contiguous body-order windows
of :data:`DECOMPOSE_CHUNK_SENTENCES` sentences and merges the replies as an ordered
``(claim, result)`` sequence — never as a merged ``ClaimSet``. Disambiguation shares the
``ClaimSelection`` 2,000-item cap and is chunked the same way at
:data:`DISAMBIGUATION_CHUNK_SENTENCES`.

``ClaimsStage._finish`` no longer rebuilds a whole-publication ``ClaimSet``: it reconciles the
merged sequence into the ordered ``ClaimOutcome.claims`` tuple. That is the S20d failure shape one
stage later — a >500-claim paper that could not conform its reply, and then rebuilt the same
over-cap set at home.

Only the model replies are scripted. The contract's own validators, the per-window ownership
check, the merge and the code-owned field derivation are the real code under test.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
from collections.abc import Sequence
from typing import Any

import pytest
from pydantic import ValidationError

from martes.claims.sentences import ClaimCandidate
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    DECOMPOSE_CHUNK_SENTENCES,
    DISAMBIGUATION_CHUNK_SENTENCES,
    ClaimOutcome,
    ClaimsStage,
    InMemoryClaimSink,
    _claim_id,
    _prompt_ids,
)
from martes.contracts import ContractInvalid
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceSelection
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.inbox_job import InboxJob
from martes.egress import pass_scope
from martes.extraction.passages import Sentence
from martes.llm import ChatResult, GatePass, StructuredInputPass, TypedOutputFailed, gate
from martes.obs import run_scope
from martes.state.inbox_schema import read_inbox_job

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
RUN_ID = "wholepaper"

SELECT = CLAIMIFY_SELECT_PROMPT_ID
DISAMBIGUATE = CLAIMIFY_DISAMBIGUATE_PROMPT_ID
DECOMPOSE = CLAIMIFY_DECOMPOSE_PROMPT_ID
VERSIONS = {SELECT: "0.1.0", DISAMBIGUATE: "0.1.0", DECOMPOSE: "0.2.0"}

# The stated S20d candidate count the ruling's failure shape is written against.
WHOLE_PAPER_SENTENCES = 2_412

# The worst per-request rate S38c measured, in seconds per sentence: 525.7 s for a 150-sentence
# select window (``evidence/s38c/``, run ``87e37e95aee68c51``). The decompose and disambiguation
# window pins are derived from this rate, and their negative assertions fix 100 and 150 as
# outside the 300 s zone so the rate cannot be revised down to rescue a superseded size.
MEASURED_WORST_SECONDS_PER_SENTENCE = 3.51

Decomposed = tuple[tuple[tuple[Claim, ChatResult], ...], tuple[ChatResult, ...]]
Disambiguated = tuple[tuple[SentenceSelection, ...], tuple[ChatResult, ...]]


class FakeWholePaper:
    """A conforming fake whose decomposition reply emits a fixed number of claims per sentence.

    ``refuse_above`` models the 500-claim ``ClaimSet`` refusal: a decomposition window longer
    than that many sentences raises ``TypedOutputFailed`` before constructing the over-cap reply,
    so the stage's adaptive halving path is exercised.
    """

    def __init__(self, *, claims_per_sentence: int = 2, refuse_above: int | None = None) -> None:
        self.select_windows: list[int] = []
        self.disambiguate_windows: list[int] = []
        self.decompose_windows: list[int] = []
        self.decompose_replies: list[ClaimSet] = []
        self.calls: list[str] = []
        self._claims_per_sentence = claims_per_sentence
        self._refuse_above = refuse_above

    async def chat(
        self, role: str, prompt_id: str, granted: StructuredInputPass | GatePass
    ) -> ChatResult:
        self.calls.append(prompt_id)
        output: ClaimSelectionReply | ClaimSet
        if prompt_id == SELECT:
            ids = _carried_ids(granted)
            self.select_windows.append(len(ids))
            output = _all_selected(ids)
        elif prompt_id == DISAMBIGUATE:
            ids = _carried_ids(granted)
            self.disambiguate_windows.append(len(ids))
            output = _all_selected(ids)
        else:
            hashes = _carried_hashes(granted)
            self.decompose_windows.append(len(hashes))
            if self._refuse_above is not None and len(hashes) > self._refuse_above:
                raise TypedOutputFailed("claimify_decompose", "typed_output_failed")
            output = ClaimSet(
                publication_id=PUBLICATION_ID,
                claims=[
                    _reply_claim(digest, index)
                    for digest in hashes
                    for index in range(self._claims_per_sentence)
                ],
            )
            self.decompose_replies.append(output)
        return ChatResult(
            output=output,
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version=VERSIONS[prompt_id],
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


def _all_selected(ids: Sequence[str]) -> ClaimSelectionReply:
    return ClaimSelectionReply.from_untrusted(
        {"items": [{"id": sid, "decision": "selected"} for sid in ids]}
    )


def _carried_ids(granted: StructuredInputPass | GatePass) -> list[str]:
    """The short ids the call's own select/disambiguation document carries, in order."""
    assert isinstance(granted, GatePass)  # noqa: S101 - the stage's call shape
    part = granted.payload[-1]
    assert isinstance(part, str)  # noqa: S101 - the document is one JSON string
    document = json.loads(part)
    return [sentence["id"] for sentence in document["sentences"]]


def _carried_hashes(granted: StructuredInputPass | GatePass) -> list[str]:
    """The sentence hashes the decomposition document carries, in serialised order."""
    assert isinstance(granted, GatePass)  # noqa: S101 - the stage's call shape
    part = granted.payload[-1]
    assert isinstance(part, str)  # noqa: S101 - the document is one JSON string
    document = json.loads(part)
    return [sentence["sentence_hash"] for sentence in document["sentences"]]


def _reply_claim(sentence_digest: str, decomposition_index: int) -> Claim:
    """One raw claim with every code-owned field deliberately wrong."""
    digest = hashlib.sha256(f"{sentence_digest}:{decomposition_index}".encode()).hexdigest()
    return Claim(
        claim_id="clm_" + digest[:32],
        publication_id=PUBLICATION_ID,
        doi=DOI,
        material_mention="LiFePO4",
        property_id="specific_capacity",
        value=150.0,
        unit="mAh/g",
        statement="model statement",
        source=ClaimSource(
            sentence_hash=sentence_digest,
            span_id="spn_" + "0" * 32,
            page=1,
            section="results",
            origin="text",
        ),
        decomposition_index=decomposition_index,
        claimify=ClaimifyTrace(
            selection="dropped",
            disambiguation="ambiguous",
            stage_prompt_ids=["model.invented"],
        ),
        verification="unverifiable",
        prompt_id="model.invented",
        prompt_version="9.9.9",
        model_tag="invented:tag",
    )


def _synthetic_candidates(count: int) -> tuple[ClaimCandidate, ...]:
    """``count`` distinct synthetic sentence units, in body order."""
    return tuple(
        ClaimCandidate(
            sentence=Sentence(
                page=1 + index // 100,
                text=f"Synthetic sentence {index}.",
                sentence_hash=hashlib.sha256(f"synthetic-{index}".encode()).hexdigest(),
                section="results",
                origin="text",
                span_id="spn_" + hashlib.sha256(f"span-{index}".encode()).hexdigest()[:32],
            ),
            context=(),
        )
        for index in range(count)
    )


def _stage(
    world: Any,
    *,
    claims_per_sentence: int = 2,
    refuse_above: int | None = None,
) -> tuple[ClaimsStage, InMemoryClaimSink, FakeWholePaper]:
    chat = FakeWholePaper(claims_per_sentence=claims_per_sentence, refuse_above=refuse_above)
    sink = InMemoryClaimSink()
    stage = ClaimsStage(
        chat=chat,
        database=world.database,
        store=world.store,
        extraction=world.extraction,
        sink=sink,
    )
    return stage, sink, chat


def _inbox_row(world: Any) -> InboxJob:
    row = read_inbox_job(world.database, world.publication.inbox_job_id)
    assert row is not None  # noqa: S101 - the fixture seeds the publication's own row
    return row


def _granted() -> GatePass:
    return gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)


def _decompose(world: Any, stage: ClaimsStage, candidates: Sequence[ClaimCandidate]) -> Decomposed:
    granted = _granted()
    with run_scope(RUN_ID), pass_scope(granted):
        return asyncio.run(
            stage._decompose(granted, world.publication, candidates, _inbox_row(world))
        )


def _disambiguate(
    world: Any, stage: ClaimsStage, selected: Sequence[ClaimCandidate]
) -> Disambiguated:
    granted = _granted()
    with run_scope(RUN_ID), pass_scope(granted):
        return asyncio.run(
            stage._disambiguate(granted, world.publication, selected, _inbox_row(world))
        )


def _finish(
    world: Any,
    stage: ClaimsStage,
    *,
    candidates: Sequence[ClaimCandidate],
    raw: Sequence[tuple[Claim, ChatResult]],
    results: Sequence[ChatResult],
) -> ClaimOutcome:
    return stage._finish(
        world.publication,
        sidecar=world.sidecar,
        candidates=candidates,
        selection=None,
        selected=candidates,
        disambiguation=None,
        resolved=candidates,
        raw=raw,
        stage_prompt_ids=_prompt_ids(results),
    )


# ---- Limb A: the decompose chunk plan and the merge ----------------------------------------


def test_a_whole_paper_is_decomposed_in_contiguous_sentence_windows(world: Any) -> None:
    candidates = _synthetic_candidates(WHOLE_PAPER_SENTENCES)
    stage, _, chat = _stage(world)

    pairs, results = _decompose(world, stage, candidates)

    expected_calls = math.ceil(WHOLE_PAPER_SENTENCES / DECOMPOSE_CHUNK_SENTENCES)
    assert expected_calls > 1
    assert len(chat.decompose_windows) == expected_calls
    assert chat.decompose_windows[:-1] == [DECOMPOSE_CHUNK_SENTENCES] * (expected_calls - 1)
    assert sum(chat.decompose_windows) == WHOLE_PAPER_SENTENCES
    assert max(chat.decompose_windows) <= DECOMPOSE_CHUNK_SENTENCES
    # Every reply is a contract-valid ClaimSet under the 500-claim cap: the contract itself would
    # have refused construction otherwise.
    assert all(len(reply.claims) <= 500 for reply in chat.decompose_replies)
    assert len(results) == expected_calls
    # The merge is in body order, two claims per sentence.
    assert [claim.source.sentence_hash for claim, _ in pairs] == [
        candidate.sentence.sentence_hash for candidate in candidates for _ in range(2)
    ]
    assert len(pairs) == 2 * WHOLE_PAPER_SENTENCES


def test_a_small_paper_makes_one_call_and_the_merge_is_the_reply(world: Any) -> None:
    candidates = _synthetic_candidates(3)
    stage, _, chat = _stage(world)

    pairs, results = _decompose(world, stage, candidates)

    assert chat.decompose_windows == [3]
    assert len(results) == 1
    assert [claim for claim, _ in pairs] == list(chat.decompose_replies[0].claims)


def test_a_small_paper_run_keeps_the_single_call_outcome(world: Any) -> None:
    stage, sink, chat = _stage(world, claims_per_sentence=1)
    with run_scope(RUN_ID):
        with pass_scope(_granted()):
            row = asyncio.run(stage.run(world.publication))

    assert row.state == "ok"
    assert chat.decompose_windows == [5]  # the fixture body's five sentences, one window
    outcome = sink.latest
    assert isinstance(outcome.claims, tuple)
    assert len(outcome.claims) == 5


# ---- adaptive halving: a refused window retries smaller, per window ------------------------


def test_a_refused_window_is_halved_and_completes_without_losing_claims(world: Any) -> None:
    # 9 claims/sentence at the default window is 60 x 9 = 540 claims, over the 500 cap: the reply
    # is refused. (``refuse_above`` is the sentence length past which the cap fires at that rate:
    # floor(500 / 9) = 55.) The stage halves that window to two contiguous halves (30 x 9 = 270
    # claims each), both accepted. The other windows — there is only one here — are unaffected.
    candidates = _synthetic_candidates(DECOMPOSE_CHUNK_SENTENCES)
    stage, _, chat = _stage(world, claims_per_sentence=9, refuse_above=55)

    pairs, results = _decompose(world, stage, candidates)

    half = DECOMPOSE_CHUNK_SENTENCES // 2
    assert chat.decompose_windows == [DECOMPOSE_CHUNK_SENTENCES, half, half]
    assert len(results) == 2  # one accepted reply per half; the refused call produced none
    assert len(pairs) == DECOMPOSE_CHUNK_SENTENCES * 9
    # The halves partition the original window and merge in body order, nine claims per sentence:
    # no sentence's claims are lost and none is duplicated by the retry.
    assert [claim.source.sentence_hash for claim, _ in pairs] == [
        candidate.sentence.sentence_hash for candidate in candidates for _ in range(9)
    ]


def test_halving_is_per_window_not_global(world: Any) -> None:
    # The halving loop only ever splits the window that was refused; every later top-level window
    # is still requested at the default size. A 2,000-sentence paper with one refused window is
    # too slow to script here, so the property is pinned structurally: the second and later
    # windows are independent of the first. Four windows of 60/60/60/20 fit in 200 sentences; the
    # three full ones are refused at 9 claims/sentence (540 > 500) and halved independently.
    candidates = _synthetic_candidates(200)
    stage, _, chat = _stage(world, claims_per_sentence=9, refuse_above=55)

    pairs, results = _decompose(world, stage, candidates)

    half = DECOMPOSE_CHUNK_SENTENCES // 2
    remainder = 200 % DECOMPOSE_CHUNK_SENTENCES
    assert chat.decompose_windows == [DECOMPOSE_CHUNK_SENTENCES, half, half] * 3 + [remainder]
    assert len(pairs) == 200 * 9
    assert [claim.source.sentence_hash for claim, _ in pairs] == [
        candidate.sentence.sentence_hash for candidate in candidates for _ in range(9)
    ]


# ---- the negative probe: no merged over-cap ClaimSet ---------------------------------------


def test_a_claim_set_over_the_cap_is_refused() -> None:
    claims = [
        _reply_claim(hashlib.sha256(f"cap-{index}".encode()).hexdigest(), 0)
        for index in range(WHOLE_PAPER_SENTENCES)
    ]

    with pytest.raises(ValidationError):
        ClaimSet(publication_id=PUBLICATION_ID, claims=claims)
    with pytest.raises(ContractInvalid) as refused:
        ClaimSet.from_untrusted(
            {"publication_id": PUBLICATION_ID, "claims": [claim.model_dump() for claim in claims]}
        )
    assert refused.value.reason_code == "too_long"


def test_a_whole_paper_outcome_carries_a_sequence_not_a_claim_set(world: Any) -> None:
    candidates = _synthetic_candidates(600)
    stage, _, _ = _stage(world, claims_per_sentence=1)

    pairs, results = _decompose(world, stage, candidates)
    outcome = _finish(world, stage, candidates=candidates, raw=pairs, results=results)

    # 600 claims cannot be a ``ClaimSet`` (the cap is 500); the tuple is the proof no merged set
    # was built, and ``_finish`` no longer has a ``claim_set`` to hand out.
    assert isinstance(outcome.claims, tuple)
    assert len(outcome.claims) == 600
    assert not hasattr(outcome, "claim_set")


# ---- provenance across chunks --------------------------------------------------------------


def test_claim_ids_are_stable_and_unique_across_chunks(world: Any) -> None:
    candidates = _synthetic_candidates(WHOLE_PAPER_SENTENCES)
    stage, _, _ = _stage(world)

    pairs, results = _decompose(world, stage, candidates)

    ids = [
        _claim_id(PUBLICATION_ID, claim.source.sentence_hash, claim.decomposition_index)
        for claim, _ in pairs
    ]
    assert len(ids) == len(set(ids)) == 2 * WHOLE_PAPER_SENTENCES
    # Stable: recomputing from the merged sequence yields the same id for the same position.
    again = [
        _claim_id(PUBLICATION_ID, claim.source.sentence_hash, claim.decomposition_index)
        for claim, _ in pairs
    ]
    assert ids == again
    # ``stage_prompt_ids`` is a distinct list (max_length = 4): N windows of one prompt are one id.
    assert _prompt_ids(results) == (DECOMPOSE,)


def test_stage_prompt_ids_dedupe_under_n_calls(world: Any) -> None:
    candidates = _synthetic_candidates(600)
    stage, _, _ = _stage(world, claims_per_sentence=1)

    pairs, results = _decompose(world, stage, candidates)
    outcome = _finish(world, stage, candidates=candidates, raw=pairs, results=results)

    assert len(results) > 1
    for claim in outcome.claims:
        assert claim.claimify.stage_prompt_ids == [DECOMPOSE]
        assert len(claim.claimify.stage_prompt_ids) <= 4


# ---- Limb B: the disambiguation chunk ------------------------------------------------------


def test_disambiguation_is_decided_in_contiguous_windows(world: Any) -> None:
    candidates = _synthetic_candidates(WHOLE_PAPER_SENTENCES)
    stage, _, chat = _stage(world)

    items, results = _disambiguate(world, stage, candidates)

    full, remainder = divmod(WHOLE_PAPER_SENTENCES, DISAMBIGUATION_CHUNK_SENTENCES)
    expected_windows = [DISAMBIGUATION_CHUNK_SENTENCES] * full
    if remainder:
        expected_windows.append(remainder)
    assert chat.disambiguate_windows == expected_windows
    assert len(items) == WHOLE_PAPER_SENTENCES
    assert [item.sentence_hash for item in items] == [
        candidate.sentence.sentence_hash for candidate in candidates
    ]
    assert _prompt_ids(results) == (DISAMBIGUATE,)


def test_a_small_disambiguation_makes_one_call_and_merges_identically(world: Any) -> None:
    candidates = _synthetic_candidates(3)
    stage, _, chat = _stage(world)

    items, results = _disambiguate(world, stage, candidates)

    assert chat.disambiguate_windows == [3]
    assert len(results) == 1
    assert [item.sentence_hash for item in items] == [
        candidate.sentence.sentence_hash for candidate in candidates
    ]


# ---- the settled constants -----------------------------------------------------------------


def test_the_decompose_chunk_keeps_a_stressed_reply_under_the_claim_cap() -> None:
    # The claim cap is one limb: at 60 sentences it tolerates 8.33 claims/sentence (500 / 60), so
    # a conservative 5 claims/sentence reply stays well under the 500-claim cap. The time bound is
    # the other limb: S38c measured 3.51 s/sentence worst, so 60 sentences is 210.6 s inside the
    # 300 s daemon zone, while the superseded 100 is 351 s — outside it, which the negative
    # assertion pins so the rate cannot be revised down to rescue 100.
    assert DECOMPOSE_CHUNK_SENTENCES * 5 <= 500
    assert DECOMPOSE_CHUNK_SENTENCES * MEASURED_WORST_SECONDS_PER_SENTENCE < 300
    assert 100 * MEASURED_WORST_SECONDS_PER_SENTENCE >= 300


def test_the_disambiguation_chunk_sits_under_its_contract_and_the_zone() -> None:
    # The disambiguation reply is one ClaimSelection (2,000-item cap) with one item per sentence,
    # so the zone is the binding bound: S38c measured 3.51 s/sentence worst, so 60 sentences is
    # 210.6 s inside the 300 s zone, while the superseded 150 is 526.5 s — outside it, which the
    # negative assertion pins so the rate cannot be revised down to rescue 150.
    assert DISAMBIGUATION_CHUNK_SENTENCES < 2_000
    assert DISAMBIGUATION_CHUNK_SENTENCES * MEASURED_WORST_SECONDS_PER_SENTENCE < 300
    assert 150 * MEASURED_WORST_SECONDS_PER_SENTENCE >= 300

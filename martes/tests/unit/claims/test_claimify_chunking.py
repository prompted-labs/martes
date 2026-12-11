"""The claimify select call over a paper whose sentence count exceeds the contract's item cap.

``ClaimSelection.items`` caps at 2,000 (``contracts/claim_selection.py``) and the shipped prompt
asks for one item per input sentence, so a paper with more than 2,000 candidate sentences has no
conforming single reply. ``ClaimsStage._select`` therefore decides contiguous body-order windows
of :data:`SELECT_CHUNK_SENTENCES` sentences and merges the replies as an ordered item sequence —
never as a merged ``ClaimSelection``, which the cap would refuse (a review ruling, Decision 1).

Only the model replies are scripted. The contract's own validators, the per-window ownership
check and the stage's merge are the real code under test. The bounded benefit of chunking is the
*retry* scope: a malformed reply is re-emitted over a one-chunk window, not a 2,412-sentence
one, and a refusal names the window that caused it — a failed stage still re-runs every window.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
from collections.abc import Sequence
from typing import Any

import pytest

from martes.claims.errors import ClaimError
from martes.claims.sentences import ClaimCandidate
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    SELECT_CHUNK_SENTENCES,
    ClaimCounts,
    ClaimsStage,
    InMemoryClaimSink,
)
from martes.contracts import ContractInvalid
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceSelection
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.inbox_job import InboxJob
from martes.egress import pass_scope
from martes.extraction.passages import Sentence
from martes.llm import ChatResult, GatePass, StructuredInputPass, gate
from martes.obs import run_scope
from martes.parse.worker import sentence_hash
from martes.state.inbox_schema import read_inbox_job

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
RUN_ID = "chunking"

# The worst per-request rate S38c measured, in seconds per sentence: 525.7 s for a 150-sentence
# select window (``evidence/s38c/``, run ``87e37e95aee68c51``). Every window-size pin below is
# derived from this rate, so the pin cannot be softened by revising the rate without failing the
# negative assertions that fix 150 and 100 as outside the zone.
MEASURED_WORST_SECONDS_PER_SENTENCE = 3.51

CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
ANNEAL = "The electrode was annealed at 700 C."
CAPACITY_LOW = "The specific capacity of LiFePO4 is 140 mAh/g."
VOLTAGE_LOW = "The average voltage of LiFePO4 is 3.40 V."

SELECT = CLAIMIFY_SELECT_PROMPT_ID
DISAMBIGUATE = CLAIMIFY_DISAMBIGUATE_PROMPT_ID
DECOMPOSE = CLAIMIFY_DECOMPOSE_PROMPT_ID
VERSIONS = {SELECT: "0.1.0", DISAMBIGUATE: "0.1.0", DECOMPOSE: "0.2.0"}


class FakeClaimify:
    """A conforming fake over the three claimify prompts; each reply decides its own input.

    The select/disambiguation replies echo the document's short ids; ``keep`` matches sentence
    **text**. The reply is built through ``ClaimSelectionReply.from_untrusted`` so the contract's
    own validators run over it: a repeated id fails ``selection_sentence_repeated`` exactly as a
    real reply would. ``omit`` drops an id from the reply entirely (the ownership check's
    ``selection_sentences_incomplete``); ``repeat`` appends a duplicate id.
    """

    def __init__(
        self,
        *,
        keep: frozenset[str] = frozenset(),
        omit: frozenset[str] = frozenset(),
        repeat: str | None = None,
        claims: Sequence[Claim] = (),
    ) -> None:
        self.select_calls: list[list[str]] = []
        self.calls: list[str] = []
        self._keep = keep
        self._omit = omit
        self._repeat = repeat
        self._claims = tuple(claims)

    async def chat(
        self, role: str, prompt_id: str, granted: StructuredInputPass | GatePass
    ) -> ChatResult:
        self.calls.append(prompt_id)
        output: ClaimSelectionReply | ClaimSet
        if prompt_id == SELECT:
            pairs = _carried_sentences(granted)
            ids = [sid for sid, _text in pairs]
            self.select_calls.append(ids)
            items = [
                {
                    "id": sid,
                    "decision": "selected" if text in self._keep else "dropped",
                    "reason_code": None if text in self._keep else "no_property_value",
                }
                for sid, text in pairs
                if sid not in self._omit
            ]
            if self._repeat is not None and self._repeat in ids:
                items.append(
                    {
                        "id": self._repeat,
                        "decision": "dropped",
                        "reason_code": "no_property_value",
                    }
                )
            output = ClaimSelectionReply.from_untrusted({"items": items})
        elif prompt_id == DISAMBIGUATE:
            ids = [sid for sid, _text in _carried_sentences(granted)]
            output = ClaimSelectionReply.from_untrusted(
                {"items": [{"id": sid, "decision": "selected"} for sid in ids]}
            )
        else:
            output = ClaimSet(publication_id=PUBLICATION_ID, claims=list(self._claims))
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


def _carried_sentences(granted: StructuredInputPass | GatePass) -> list[tuple[str, str]]:
    """The ``(short id, text)`` pairs the call's own document carries, in serialised order."""
    assert isinstance(granted, GatePass)  # noqa: S101 - the stage's call shape
    part = granted.payload[-1]
    assert isinstance(part, str)  # noqa: S101 - the selection document is one JSON string
    document = json.loads(part)
    return [(sentence["id"], sentence["text"]) for sentence in document["sentences"]]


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


def _stage(world: Any, chat: FakeClaimify) -> tuple[ClaimsStage, InMemoryClaimSink]:
    sink = InMemoryClaimSink()
    stage = ClaimsStage(
        chat=chat,
        database=world.database,
        store=world.store,
        extraction=world.extraction,
        sink=sink,
    )
    return stage, sink


def _inbox_row(world: Any) -> InboxJob:
    row = read_inbox_job(world.database, world.publication.inbox_job_id)
    assert row is not None  # noqa: S101 - the fixture seeds the publication's own row
    return row


def _select(
    world: Any, stage: ClaimsStage, candidates: Sequence[ClaimCandidate]
) -> tuple[tuple[SentenceSelection, ...], tuple[ChatResult, ...]]:
    granted = gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)
    with run_scope(RUN_ID), pass_scope(granted):
        return asyncio.run(stage._select(granted, world.publication, candidates, _inbox_row(world)))


def _run(world: Any, stage: ClaimsStage) -> Any:
    with run_scope(RUN_ID):
        with pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
            return asyncio.run(stage.run(world.publication))


def _model_claim(sentence: str, *, index: int, property_id: str, value: float, unit: str) -> Claim:
    """A decomposition reply with every code-owned field deliberately wrong."""
    return Claim(
        claim_id="clm_" + f"{index:032x}",
        publication_id=PUBLICATION_ID,
        doi=DOI,
        material_mention="LiFePO4",
        property_id=property_id,
        value=value,
        unit=unit,
        statement="model statement",
        source=ClaimSource(
            sentence_hash=sentence_hash(sentence),
            span_id="spn_" + "0" * 32,
            page=1,
            section="results",
            origin="text",
        ),
        decomposition_index=0,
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


def _derived_claim_id(sentence: str, index: int) -> str:
    payload = json.dumps(
        {
            "publication_id": PUBLICATION_ID,
            "sentence_hash": sentence_hash(sentence),
            "decomposition_index": index,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "clm_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


# ---- the chunk plan and the merge ----------------------------------------------------------


def test_a_paper_over_the_item_cap_is_decided_in_contiguous_windows(world: Any) -> None:
    candidates = _synthetic_candidates(2_412)
    chat = FakeClaimify()
    stage, _ = _stage(world, chat)

    items, results = _select(world, stage, candidates)

    expected_calls = math.ceil(2_412 / SELECT_CHUNK_SENTENCES)
    full, remainder = divmod(2_412, SELECT_CHUNK_SENTENCES)
    # The settled count for the 60-sentence default: ceil(2,412 / 60) = 41 windows.
    assert len(chat.select_calls) == expected_calls == 41
    assert [len(window) for window in chat.select_calls] == [SELECT_CHUNK_SENTENCES] * full + [
        remainder
    ]
    assert max(len(window) for window in chat.select_calls) < 2_000
    assert len(results) == expected_calls
    assert [result.prompt_id for result in results] == [SELECT] * expected_calls
    # 2,412 items cannot be a ``ClaimSelection``: the contract caps ``items`` at 2,000, so
    # building a merged one would have raised before this line. The plain tuple is the proof.
    assert type(items) is tuple
    assert len(items) == 2_412
    assert [item.sentence_hash for item in items] == [
        candidate.sentence.sentence_hash for candidate in candidates
    ]


# ---- per-window ownership ------------------------------------------------------------------


def test_a_window_reply_that_omits_a_sentence_is_refused(world: Any) -> None:
    candidates = _synthetic_candidates(600)
    # The first sentence of the second window, whatever the chunk size (ids are stage-global).
    omitted = f"s{SELECT_CHUNK_SENTENCES + 1}"
    chat = FakeClaimify(omit=frozenset({omitted}))
    stage, _ = _stage(world, chat)

    with pytest.raises(ClaimError) as refusal:
        _select(world, stage, candidates)

    # Both windows were attempted, and the refused window was asked twice (S50's one retry
    # before the terminal attempt decides it): two select calls for window 2, one for window 1.
    assert len(chat.select_calls) == 3
    assert refusal.value.reason_code == "selection_sentences_incomplete"


def test_a_window_reply_that_repeats_a_sentence_fails_the_contract(world: Any) -> None:
    candidates = _synthetic_candidates(600)
    # The first sentence of the second window, whatever the chunk size (ids are stage-global).
    repeated = f"s{SELECT_CHUNK_SENTENCES + 1}"
    chat = FakeClaimify(repeat=repeated)
    stage, _ = _stage(world, chat)

    with pytest.raises(ContractInvalid) as refusal:
        _select(world, stage, candidates)

    assert len(chat.select_calls) == 2
    assert refusal.value.reason_code == "selection_sentence_repeated"


# ---- one window: yesterday's outcome, unchanged --------------------------------------------


def test_a_paper_under_one_window_makes_one_call_and_keeps_todays_outcome(world: Any) -> None:
    chat = FakeClaimify(
        keep=frozenset({CAPACITY, VOLTAGE}),
        claims=[
            _model_claim(
                CAPACITY, index=1, property_id="specific_capacity", value=150.0, unit="mAh/g"
            ),
            _model_claim(VOLTAGE, index=2, property_id="average_voltage", value=3.45, unit="V"),
        ],
    )
    stage, sink = _stage(world, chat)

    row = _run(world, stage)

    assert row.state == "ok"
    assert len(chat.select_calls) == 1
    assert len(chat.select_calls[0]) == 5
    assert chat.calls == [SELECT, DISAMBIGUATE, DECOMPOSE]
    outcome = sink.latest
    assert outcome.counts == ClaimCounts(
        sentences=5,
        selected=2,
        disambiguated=2,
        dropped=3,
        atomic=2,
        verified=2,
        contradicted=0,
        unverifiable=0,
    )
    assert [claim.claim_id for claim in outcome.claims] == [
        _derived_claim_id(CAPACITY, 0),
        _derived_claim_id(VOLTAGE, 0),
    ]
    assert outcome.dropped == tuple(
        ("no_property_value", sentence_hash(text)) for text in (ANNEAL, CAPACITY_LOW, VOLTAGE_LOW)
    )
    assert outcome.claims[0].claimify.stage_prompt_ids == [
        SELECT,
        DISAMBIGUATE,
        DECOMPOSE,
    ]


# ---- the settled constant ------------------------------------------------------------------


def test_the_chunk_size_sits_under_the_item_cap_and_inside_the_zone() -> None:
    # One item per sentence, so the 2,000-item cap is never the binding bound. The zone binds:
    # S38c measured 3.51 s/sentence worst, so the chunk must satisfy constant x 3.51 < 300 —
    # 60 x 3.51 s is 210.6 s, inside the zone. The negative assertions pin the superseded sizes
    # (150, the old default, and 100, the old floor) as outside it: 150 x 3.51 s is 526.5 s and
    # 100 x 3.51 s is 351 s. They fail if the measured rate is revised down far enough to make
    # either old size pass, which is the bug this pin exists for.
    assert SELECT_CHUNK_SENTENCES < 2_000
    assert SELECT_CHUNK_SENTENCES * MEASURED_WORST_SECONDS_PER_SENTENCE < 300
    assert 150 * MEASURED_WORST_SECONDS_PER_SENTENCE >= 300
    assert 100 * MEASURED_WORST_SECONDS_PER_SENTENCE >= 300

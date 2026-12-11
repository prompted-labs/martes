"""S47 pins: the claimify reply carries short ids, code maps id -> hash, a hash is refused.

These deterministic tests, each written to fail on the class it names:

* the mapper maps each id to its hash, by id (never by position);
* the select/disambiguation documents carry ``{id, text}`` and no 64-hex hash;
* a permuted reply maps to the permuted hashes, not body order;
* a substitution / missing / extra id is counted by the size of the miss;
* the old ``/1`` reply shape is refused;
* the role's output contract is ``martes.claim_selection/2``;
* the map runs ``id -> hash`` and never the reverse;
* a window slice ``s121..s180``: in-slice accepted, in-stage out-of-slice (``s60``) refused and
  counted, outside-stage (``s9999``) refused, a 64-hex id refused by the schema, a duplicate
  in-slice id refused by the contract;
* the S50 retry classifier: a pure surplus is accepted and counted once, a non-terminal attempt
  counts nothing, and the select loop's end gate reads its own local totals, never the global.

No model call and no network: the classifier tests are pure contract and mapper behaviour; the
end-gate test scripts the model and runs the real stage loop over the fixture's own body.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from typing import Any, cast

import pytest
from pydantic import ValidationError

from martes.claims.documents import (
    DISAMBIGUATION_INPUT,
    SELECTION_INPUT,
    disambiguation_document,
    label_sentences,
    selection_document,
)
from martes.claims.errors import ClaimError
from martes.claims.sentences import claim_candidates
from martes.claims.stage import ClaimsStage, InMemoryClaimSink, _owned_items
from martes.contracts import CONTRACTS, ContractInvalid
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.egress import pass_scope
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.obs.counters import m3_counter
from martes.state.inbox_schema import read_inbox_job
from martes.tools.registry import REGISTRY

PUBLICATION_ID = "pub_" + "a" * 32


def _hash(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _reply(*ids: str, decision: str = "selected") -> ClaimSelectionReply:
    return ClaimSelectionReply(
        items=[SentenceReply(id=short_id, decision=decision) for short_id in ids]
    )


def _missing() -> int:
    return m3_counter("selection_missing_hash_count").value()


def _extra() -> int:
    return m3_counter("selection_extra_hash_count").value()


# ---- the mapper ---------------------------------------------------------------------------


def test_the_mapper_maps_each_id_to_its_hash() -> None:
    """The hash comes from the map keyed by id, not from the item's position."""
    expected = {"s1": _hash("c"), "s2": _hash("a"), "s3": _hash("b")}
    items = _owned_items(_reply("s1", "s2", "s3"), expected=expected)
    assert [item.sentence_hash for item in items] == [
        _hash("c"),
        _hash("a"),
        _hash("b"),
    ]
    assert [item.decision for item in items] == ["selected", "selected", "selected"]


def test_a_permuted_reply_maps_to_the_permuted_hashes() -> None:
    expected = {"s1": _hash("a"), "s2": _hash("b"), "s3": _hash("c")}
    items = _owned_items(_reply("s3", "s1", "s2"), expected=expected)
    assert [item.sentence_hash for item in items] == [_hash("c"), _hash("a"), _hash("b")]


def test_the_map_runs_id_to_hash_never_reversed() -> None:
    hashes = {"s1": _hash("a"), "s2": _hash("b")}
    reversed_map = {digest: short_id for short_id, digest in hashes.items()}
    with pytest.raises(ClaimError) as refusal:
        _owned_items(_reply("s1", "s2"), expected=reversed_map)
    assert refusal.value.reason_code == "selection_sentences_incomplete"
    items = _owned_items(_reply("s1", "s2"), expected=hashes)
    assert [item.sentence_hash for item in items] == [_hash("a"), _hash("b")]


def test_substitution_missing_and_extra_are_counted_by_hash() -> None:
    expected = {"s1": _hash("a"), "s2": _hash("b"), "s3": _hash("c")}
    missing_before, extra_before = _missing(), _extra()
    # Two expected ids undecided (s2, s3) plus one id outside the slice (s9).
    with pytest.raises(ClaimError) as refusal:
        _owned_items(_reply("s1", "s9"), expected=expected)
    assert refusal.value.reason_code == "selection_sentences_incomplete"
    assert _missing() - missing_before == 2
    assert _extra() - extra_before == 1


# ---- the retry classifier and the loop-local end gate ---------------------------------------


def test_a_pure_surplus_reply_is_accepted_and_counted_once() -> None:
    """All expected ids plus one outside the slice: mapped, surplus dropped, counted once."""
    expected = {"s1": _hash("a"), "s2": _hash("b")}
    missing_before, extra_before = _missing(), _extra()
    items = _owned_items(_reply("s1", "s2", "s9"), expected=expected, tolerate_extra=True)
    assert [item.sentence_hash for item in items] == [_hash("a"), _hash("b")]
    assert _missing() - missing_before == 0
    assert _extra() - extra_before == 1


def test_a_non_terminal_attempt_does_not_count() -> None:
    """A miss on a non-terminal attempt refuses but moves neither counter."""
    expected = {"s1": _hash("a"), "s2": _hash("b")}
    missing_before, extra_before = _missing(), _extra()
    with pytest.raises(ClaimError) as refusal:
        _owned_items(_reply("s1", "s9"), expected=expected, count=False)
    assert refusal.value.reason_code == "selection_sentences_incomplete"
    assert _missing() - missing_before == 0
    assert _extra() - extra_before == 0


class _EchoSelectChat:
    """A conforming select reply that echoes the ids the call's own document carries."""

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        document = json.loads(granted.payload[-1])
        return ChatResult(
            output=ClaimSelectionReply(
                items=[
                    SentenceReply(id=sentence["id"], decision="selected")
                    for sentence in document["sentences"]
                ]
            ),
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.1.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


def _stage_body(world: Any) -> bytes:
    assert world.publication.markdown_sha256 is not None
    return cast(bytes, world.store.get(world.publication.markdown_sha256))


def test_the_end_gate_uses_loop_local_totals_not_the_global_counter(world: Any) -> None:
    """A pre-existing global surplus does not make this run's clean selection fail its gate.

    The gate must decide from the surplus *this loop* accepted: another run's extras are not this
    run's. Mutation: read ``m3_counter("selection_extra_hash_count").value()`` in the gate → this
    clean window refuses → red.
    """
    m3_counter("selection_extra_hash_count").add(5)
    stage = ClaimsStage(
        chat=_EchoSelectChat(),
        database=world.database,
        store=world.store,
        extraction=world.extraction,
        sink=InMemoryClaimSink(),
    )
    candidates = claim_candidates(_stage_body(world), world.sidecar)
    granted = gate.GatePass(run_id="s50", _mint=gate._MINT)
    row = read_inbox_job(world.database, world.publication.inbox_job_id)
    assert row is not None
    with run_scope("s50"), pass_scope(granted):
        items, results = asyncio.run(stage._select(granted, world.publication, candidates, row))

    assert len(items) == len(candidates) == 5
    assert len(results) == 1
    assert [item.decision for item in items] == ["selected"] * 5


# ---- the documents ------------------------------------------------------------------------


def _sentences(count: int) -> list[Sentence]:
    return [
        Sentence(
            page=1,
            text=f"Sentence {index}.",
            sentence_hash=_hash(f"sentence-{index}"),
            section="results",
            origin="text",
            span_id="spn_" + _hash(f"span-{index}")[:32],
        )
        for index in range(1, count + 1)
    ]


def test_the_documents_carry_short_ids_and_no_hash() -> None:
    """Masking the id leaves each sentence object at the old ``{text}`` shape, with no hash."""
    sentences = _sentences(3)
    labelled = label_sentences(sentences)
    profile = M3Profile.from_package()
    documents = [
        json.loads(
            selection_document(profile, publication_id=PUBLICATION_ID, sentences=labelled)
        ),
        json.loads(disambiguation_document(publication_id=PUBLICATION_ID, sentences=labelled)),
    ]
    assert SELECTION_INPUT.endswith("/1") and DISAMBIGUATION_INPUT.endswith("/1")
    for document in documents:
        serialised = json.dumps(document)
        assert re.search(r"[0-9a-f]{64}", serialised) is None  # no 64-hex hash on the wire
        for item, sentence in zip(document["sentences"], sentences, strict=True):
            assert set(item) == {"id", "text"}
            assert re.fullmatch(r"s[1-9][0-9]*", item["id"]) is not None
            assert item["text"] == sentence.text
        # Masking the id field drops back to the old per-sentence object.
        masked = [{k: v for k, v in item.items() if k != "id"} for item in document["sentences"]]
        assert masked == [{"text": sentence.text} for sentence in sentences]


# ---- contract level refusals --------------------------------------------------------------


def test_an_old_shape_reply_is_rejected() -> None:
    """A ``/1`` item (``sentence_hash`` and no ``id``) is refused by the ``/2`` contract."""
    with pytest.raises(ContractInvalid):
        ClaimSelectionReply.from_untrusted(
            {"items": [{"sentence_hash": _hash("a"), "decision": "selected"}]}
        )


def test_a_64_hex_id_is_refused_by_the_schema() -> None:
    with pytest.raises(ValidationError):
        SentenceReply(id=_hash("a"), decision="selected")
    with pytest.raises(ContractInvalid):
        ClaimSelectionReply.from_untrusted(
            {"items": [{"id": _hash("a"), "decision": "selected"}]}
        )


def test_a_duplicate_in_slice_id_is_refused_by_the_contract() -> None:
    with pytest.raises(ContractInvalid) as refusal:
        ClaimSelectionReply.from_untrusted(
            {
                "items": [
                    {"id": "s121", "decision": "selected"},
                    {"id": "s121", "decision": "dropped", "reason_code": "no_property_value"},
                ]
            }
        )
    assert refusal.value.reason_code == "selection_sentence_repeated"


def test_the_role_output_contract_is_two() -> None:
    contract = REGISTRY.output_contract("claimify_select")
    assert contract.contract_id == "martes.claim_selection/2"
    assert contract is CONTRACTS["martes.claim_selection/2"]
    assert contract is ClaimSelectionReply


# ---- the window slice s121..s180 ----------------------------------------------------------

SLICE = {f"s{index}": _hash(f"s{index}") for index in range(121, 181)}


def test_an_in_slice_id_is_accepted() -> None:
    items = _owned_items(_reply(*SLICE), expected=SLICE)
    assert [item.sentence_hash for item in items] == [SLICE[short_id] for short_id in SLICE]


def test_an_in_stage_out_of_slice_id_is_refused_and_counted() -> None:
    """``s60`` is a valid id of a 180-sentence stage but outside this window's slice."""
    slice_ids = list(SLICE)
    missing_before, extra_before = _missing(), _extra()
    with pytest.raises(ClaimError) as refusal:
        _owned_items(_reply(*slice_ids[:-1], "s60"), expected=SLICE)
    assert refusal.value.reason_code == "selection_sentences_incomplete"
    assert _missing() - missing_before == 1  # s180 undecided
    assert _extra() - extra_before == 1  # s60 is outside the slice


def test_an_outside_stage_id_is_refused() -> None:
    slice_ids = list(SLICE)
    missing_before, extra_before = _missing(), _extra()
    with pytest.raises(ClaimError) as refusal:
        _owned_items(_reply(*slice_ids[:-1], "s9999"), expected=SLICE)
    assert refusal.value.reason_code == "selection_sentences_incomplete"
    assert _missing() - missing_before == 1
    assert _extra() - extra_before == 1

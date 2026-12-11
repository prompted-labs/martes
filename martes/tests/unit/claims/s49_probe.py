"""S49 independent probe (verifier-authored). Not collected by pytest (no ``test_`` prefix).

Re-derives criteria B, C, D, G of the S49 dispatch from the code itself, printing the actual
error text and counter deltas. Run: ``python tests/unit/claims/s49_probe.py`` from ``martes/``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

from pydantic import ValidationError

from martes.claims.errors import ClaimError
from martes.claims.stage import _owned_items
from martes.contracts import ContractInvalid
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.obs.counters import m3_counter

HERE = Path(__file__).resolve()
RUNNER = (
    HERE.parents[4]
    / "artifacts/runs/2026-12-05_martes-m3-paper-graph/evidence/s44b/run_stage2_pipeline.py"
)


def h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def missing() -> int:
    return m3_counter("selection_missing_hash_count").value()


def extra() -> int:
    return m3_counter("selection_extra_hash_count").value()


def reply(*ids: str, decision: str = "selected") -> ClaimSelectionReply:
    return ClaimSelectionReply(items=[SentenceReply(id=i, decision=decision) for i in ids])


def bar(title: str) -> None:
    print("\n== " + title + " ==")


def probe_b() -> None:
    bar("B — the reply refuses hashes and malformed ids")
    must_fail = [h("x"), "s0", "s01", "s", "S1", "s1a", "s-1", "1"]
    must_pass = ["s1", "s60", "s999999999"]
    for value in must_fail:
        try:
            SentenceReply(id=value, decision="selected")
            print(f"  FAIL-TO-REFUSE {value!r} -> accepted (BAD)")
        except ValidationError as exc:
            err = exc.errors()[0]
            print(f"  refused {value!r}: type={err['type']} msg={err['msg']!r}")
        except Exception as exc:  # noqa: BLE001
            print(f"  refused {value!r}: {type(exc).__name__}: {exc}")
    for value in must_pass:
        try:
            SentenceReply(id=value, decision="selected")
            print(f"  accepted {value!r} (OK)")
        except Exception as exc:  # noqa: BLE001
            print(f"  ACCEPT-FAIL {value!r}: {type(exc).__name__}: {exc}")
    # whole-reply path refuses a 64-hex id as a ContractInvalid
    try:
        ClaimSelectionReply.from_untrusted({"items": [{"id": h("a"), "decision": "selected"}]})
        print("  from_untrusted 64-hex -> accepted (BAD)")
    except ContractInvalid as exc:
        print(f"  from_untrusted 64-hex refused as ContractInvalid: {exc}")


def probe_c() -> None:
    bar("C — the mapper joins by id, not order; misses refused and counted")
    # permuted reply: decisions must follow their own id
    expected = {"s1": h("a"), "s2": h("b"), "s3": h("c")}
    permuted = ClaimSelectionReply(
        items=[
            SentenceReply(id="s3", decision="dropped", reason_code="no_property_value"),
            SentenceReply(id="s1", decision="selected"),
            SentenceReply(id="s2", decision="selected"),
        ]
    )
    items = _owned_items(permuted, expected=expected)
    print("  permuted reply ->", [(i.sentence_hash[:8], i.decision) for i in items])
    assert [i.sentence_hash for i in items] == [h("c"), h("a"), h("b")]
    assert [i.decision for i in items] == ["dropped", "selected", "selected"]
    print("  permutation maps to each id's own hash (body order ignored): OK")

    stage_slice = {f"s{n}": h(f"stage-{n}") for n in range(121, 181)}

    # in-stage out-of-slice: s60 is valid stage-wide, outside this window
    mb, eb = missing(), extra()
    ids = list(stage_slice)
    try:
        _owned_items(reply(*ids[:-1], "s60"), expected=stage_slice)
        print("  in-stage out-of-slice s60 -> accepted (BAD)")
    except ClaimError as exc:
        print(
            f"  in-stage out-of-slice s60 refused: {exc.reason_code}; "
            f"missing_delta={missing() - mb} extra_delta={extra() - eb}"
        )

    # outside-stage
    mb, eb = missing(), extra()
    try:
        _owned_items(reply(*ids[:-1], "s9999"), expected=stage_slice)
        print("  outside-stage s9999 -> accepted (BAD)")
    except ClaimError as exc:
        print(
            f"  outside-stage s9999 refused: {exc.reason_code}; "
            f"missing_delta={missing() - mb} extra_delta={extra() - eb}"
        )

    # duplicate in-slice id: refused by the contract before the mapper sees it
    try:
        ClaimSelectionReply.from_untrusted(
            {
                "items": [
                    {"id": "s121", "decision": "selected"},
                    {"id": "s121", "decision": "dropped", "reason_code": "no_property_value"},
                ]
            }
        )
        print("  duplicate s121 -> accepted (BAD)")
    except ContractInvalid as exc:
        print(f"  duplicate in-slice id refused by contract: {exc.reason_code}")

    # counters count the miss size in hashes (not one per window)
    mb, eb = missing(), extra()
    try:
        _owned_items(reply("s121", "s122", "s9999", "s9998"), expected=stage_slice)
    except ClaimError:
        pass
    print(
        f"  miss-size check: 2 missing hashes + 2 extra ids -> "
        f"missing_delta={missing() - mb} extra_delta={extra() - eb}"
    )


def probe_d() -> None:
    bar("D — slice divergence is caught offline")
    # A 180-sentence stage; window 3 is the last 60, slice s121..s180.
    stage_hashes = {f"s{n}": h(f"stage-{n}") for n in range(1, 181)}
    window3_doc_ids = [f"s{n}" for n in range(121, 181)]  # document builder, stage-global
    window3_expected = {sid: stage_hashes[sid] for sid in window3_doc_ids}

    # Shared convention: document and map both stage-global -> the echo maps correctly.
    echoed = reply(*window3_doc_ids)
    items = _owned_items(echoed, expected=window3_expected)
    print(
        "  shared convention (doc==map, stage-global): fake-echo maps "
        f"{len(items)} items, all correct = "
        f"{all(i.sentence_hash == stage_hashes[s] for i, s in zip(items, window3_doc_ids))}"
    )

    # Shared but NON-canonical convention (both offset by +1000): still harmless.
    shared_map = {f"s{n + 1000}": h(f"stage-{n}") for n in range(121, 181)}
    shared_doc_ids = [f"s{n + 1000}" for n in range(121, 181)]
    items = _owned_items(reply(*shared_doc_ids), expected=shared_map)
    print(
        "  shared non-canonical convention (both s+1000): maps "
        f"{len(items)} items correctly = "
        f"{all(i.sentence_hash == shared_map[s] for i, s in zip(items, shared_doc_ids))}"
    )

    # DIVERGENCE 1: document stage-global s121..s180, map per-window 1..60.
    per_window_map = {f"s{n}": h(f"stage-{120 + n}") for n in range(1, 61)}
    mb, eb = missing(), extra()
    try:
        _owned_items(reply(*window3_doc_ids), expected=per_window_map)
        print("  DIVERGENT doc(global) vs map(per-window) -> accepted (BAD)")
    except ClaimError as exc:
        print(
            f"  DIVERGENT doc(global) vs map(per-window) RED: {exc.reason_code}; "
            f"missing_delta={missing() - mb} extra_delta={extra() - eb} (60/60)"
        )

    # DIVERGENCE 2 — window-boundary: window 2 answered with window 1's ids.
    window2_expected = {f"s{n}": h(f"stage-{n}") for n in range(61, 121)}
    window1_ids = [f"s{n}" for n in range(1, 61)]
    mb, eb = missing(), extra()
    try:
        _owned_items(reply(*window1_ids), expected=window2_expected)
        print("  window-boundary (win2 answered with win1 ids) -> accepted (BAD)")
    except ClaimError as exc:
        print(
            f"  window-boundary (win2 answered with win1 ids) RED: {exc.reason_code}; "
            f"missing_delta={missing() - mb} extra_delta={extra() - eb} (60/60)"
        )


def load_runner():
    spec = importlib.util.spec_from_file_location("s44b_runner", RUNNER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def probe_g() -> None:
    bar("G — the instrument counts distinct windows, not requests")
    runner = load_runner()
    print("  --selfcheck --")
    print("  " + json.dumps(runner._selfcheck()))
    # my own scripted retry: two attempts on ONE window
    rec = runner._WindowRecorder()
    rec.record(runner.SELECT_PROMPT_ID, 2)  # window 1, two attempts (one retry)
    out = runner._window_readout(rec.attempts, [], candidate_total=2412)
    print(f"  own retry probe: distinct_windows={out['select_windows']} "
          f"requests={out['select_requests']} attempts="
          f"{[(a['window'], a['attempt']) for a in out['attempts']]}")
    print(f"  expected_windows from candidate_total=2412 -> {out['expected_windows']} "
          f"(= ceil(2412/60))")
    assert out["select_windows"] == 1
    assert out["select_requests"] == 2
    assert [(a["window"], a["attempt"]) for a in out["attempts"]] == [(1, 1), (1, 2)]
    assert out["expected_windows"] == 41
    print("  instrument: retry adds a request, never a window: OK")


if __name__ == "__main__":
    probe_b()
    probe_c()
    probe_d()
    probe_g()
    print("\nALL PROBES COMPLETED")

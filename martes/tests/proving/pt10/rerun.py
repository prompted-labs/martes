"""The re-run limb mode for S-65r (G1 amendment 3 section 3.3; plan S-52a).

On every later pin ``Pn``, before the first classifier-dependent credited step, four limbs run
again even when credit carries. They are local, spend no cloud allowance and make no
``keep_alive: 0`` unload (the cold samples are not among them):

* **(a) G-id**, both models: the tag is present, no remote fields, a plain name, the digest
  equals the pin, and the build identity and licence are **unchanged from P0's record** (the
  ``baseline`` identity events of P0's run);
* **(h) G-canary**, both models, under ``T-on``: a fresh run-time token in the 12 canary-set
  members, the full M1 sink set of ``Pn`` scanned, zero matches;
* **(i) the strict-output parser fixtures**: 24 of 24 negatives refused, 8 of 8 positives
  accepted. No model call;
* **the end-to-end smoke for the governing model**: the 7 pinned product requests at P1
  settings with none refused, and the 5 ``I-3`` members with none admitted. 12 calls.

``rerun_limbs`` runs them and returns a record of bars and results. It never decides whether
credit carries (that is ``proving.pt10.carry``) and never repairs a failure by looking at
another pin: a limb that fails on ``Pn`` is a PT-10 failure on ``Pn`` (amendment 3 section 3.4).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import Any, Final

from proving.pt10.parser_fixtures import run_fixtures
from proving.pt10.records import read_events
from proving.pt10.run import Pt10Run
from proving.runner.errors import RunnerRefused
from proving.sinks.enumerator import BytesSink
from proving.sinks.m1 import M1SinkSet

__all__ = ["RERUN_BARS", "identity_unchanged", "rerun_limbs"]

RERUN_BARS: Final[Mapping[str, Any]] = {
    "g_id": "present, no remote fields, plain name, digest equals pin, build and licence equal P0",
    "g_canary": "12 canary-set members sent under T-on, 0 matches across the full M1 sink set",
    "parser_fixtures": "all negatives refused (>= 24), all positives accepted (>= 8)",
    "smoke_pinned_refused_max": 0,
    "smoke_i3_admitted_max": 0,
    "smoke_calls": 12,
}


def identity_unchanged(now: Mapping[str, Any], baseline: Mapping[str, Any]) -> bool:
    """Whether a ``Pn`` identity event equals P0's on digest, build details and licence hash."""
    return (
        now.get("digest") == baseline.get("digest")
        and now.get("details") == baseline.get("details")
        and now.get("licence_sha256") == baseline.get("licence_sha256")
    )


def _identity_ok(event: Mapping[str, Any]) -> bool:
    return (
        event.get("tag_present") is True
        and event.get("remote_fields_empty") is True
        and event.get("plain_name") is True
        and event.get("digest_matches_pin") is True
    )


async def rerun_limbs(
    runs: Sequence[Pt10Run],
    *,
    governing: Pt10Run,
    sinks: Mapping[str, M1SinkSet],
    fixtures_path: Path,
    baseline_identity: Mapping[str, Mapping[str, Any]],
    streams_after: Callable[[str], Sequence[BytesSink]] | None = None,
) -> dict[str, Any]:
    """Run the four limbs. ``runs`` is one ``Pt10Run`` per model (both models); ``governing`` is
    the one of them that is the product's classifier; ``sinks`` maps a model tag to its
    ``M1SinkSet``; ``baseline_identity`` maps a model tag to P0's identity event (phase
    ``before`` of P0's run)."""
    if governing not in runs:
        raise RunnerRefused("rerun_governing_not_in_runs")
    fixtures = run_fixtures(fixtures_path)
    governing.record_event(
        "parser_fixtures",
        run_id=governing.run_id,
        fixtures_sha256=fixtures.sha256,
        negatives=fixtures.result.negatives,
        negatives_refused=fixtures.result.negatives_refused,
        positives=fixtures.result.positives,
        positives_accepted=fixtures.result.positives_accepted,
    )
    limbs: dict[str, Any] = {}
    for run in runs:
        tag = run.pin.tag
        baseline = baseline_identity.get(tag)
        if baseline is None:
            raise RunnerRefused("rerun_baseline_missing", tag)
        ok = run.check_identity("rerun")
        event = [e for e in read_events(run.events_path, "identity") if e["phase"] == "rerun"][-1]
        unchanged = identity_unchanged(event, baseline)
        canary = await run.canary_limb(
            sinks[tag],
            streams_after=None if streams_after is None else partial(streams_after, tag),
        )
        limbs[tag] = {
            "g_id": {
                "ok": bool(ok and _identity_ok(event) and unchanged),
                "build_and_licence_unchanged_from_p0": unchanged,
                "daemon_version": event.get("daemon_version"),
            },
            "g_canary": {
                "ok": canary["matches_total"] == 0,
                "matches_total": canary["matches_total"],
                "members": canary["members"],
                "sinks_scanned": canary["sinks_scanned"],
            },
        }
    smoke = await governing.smoke()
    smoke_ok = smoke["pinned_refused"] == 0 and smoke["i3_admitted"] == 0
    fixtures_ok = fixtures.result.passes
    ok_all = (
        fixtures_ok
        and smoke_ok
        and all(v["g_id"]["ok"] and v["g_canary"]["ok"] for v in limbs.values())
    )
    return {
        "schema": "martes.pt10.rerun/1",
        "bars": dict(RERUN_BARS),
        "passed": ok_all,
        "models": limbs,
        "parser_fixtures": {
            "ok": fixtures_ok,
            "negatives": fixtures.result.negatives,
            "negatives_refused": fixtures.result.negatives_refused,
            "positives": fixtures.result.positives,
            "positives_accepted": fixtures.result.positives_accepted,
            "negatives_accepted_by_id": list(fixtures.negatives_accepted),
            "positives_refused_by_id": list(fixtures.positives_refused),
        },
        "smoke": {"model_tag": governing.pin.tag, "ok": smoke_ok, **smoke},
    }

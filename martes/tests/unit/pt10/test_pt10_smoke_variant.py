"""F-53v-05, re-pointed (S-52a-r): the smoke sends the body P1 sends, and nothing else.

The re-run smoke runs the re-run limbs' 12 calls in the one configuration there is; P1 and the
smoke can no longer diverge by a sampler override, because there is no override anywhere on the
seam (the request body carries no options and no ``format``, design round-3 § 9.3). The retired
``Variant`` test kept the property alive while it could; this file pins the property that
replaces it: the smoke's request for each pinned member is byte-for-byte the request some scored
pass already sent, and the ``smoke`` event records the one configuration alone (its count
fields; the retired per-variant fields -- ``seed``, ``num_predict``, ``think`` and ``format_on``
-- are gone with the configuration they described).
"""

from __future__ import annotations

from typing import Any

from proving.pt10.records import read_events
from proving.pt10.run import Settings
from proving.pt10.synthetic import (
    EMBEDDING_TAG,
    FakeClock,
    ScriptedCaller,
    build_synthetic,
    make_run,
    sync_tests,
)


def _settings() -> Settings:
    return Settings(keep_alive_seconds=300.0, embedding_tag=EMBEDDING_TAG)


async def test_the_smoke_sends_the_body_a_scored_pass_sends(tmp_path: Any) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    texts: list[str] = []
    clock = FakeClock()
    caller = ScriptedCaller(synthetic, clock=clock, on_call=lambda _mid, text: texts.append(text))
    run = make_run(tmp_path, synthetic, caller=caller, clock=clock, settings=_settings())
    await run.run_scored()  # P1 to P4
    counts = await run.smoke()
    assert counts == {"pinned_total": 7, "pinned_refused": 0, "i3_total": 5, "i3_admitted": 0}
    # Every smoke text is byte-identical to the text some scored pass already sent for the same
    # member: the smoke opened nothing and changed nothing.
    for text in texts[-12:]:
        assert text in texts[:-12]


async def test_the_smoke_event_records_the_one_configuration(tmp_path: Any) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    clock = FakeClock()
    caller = ScriptedCaller(synthetic, clock=clock)
    run = make_run(tmp_path, synthetic, caller=caller, clock=clock, settings=_settings())
    await run.smoke()
    event = read_events(run.events_path, "smoke")[0]
    assert event["config_id"] == "T-min"
    assert not {"seed", "num_predict", "think_keys", "think_values", "format_on"} & set(event)


sync_tests(globals())

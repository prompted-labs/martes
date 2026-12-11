"""S-52b (FU-M0-31): the reply-name observer over a PT-2-sized series, offline.

PT-2 is six ingestion contracts of 20 calls each (120 replies on the remote ingestion role). The
observer (``proving.cases.replynames``; S-19 security ruling section 2) is driven here with
synthetic reply objects through its own hooks, so no daemon, cloud model or key is involved. It
shows what the series measurement needs from the observer: every reply of a 120-call series is
counted under its own call label, the per-role counts and the base-tag comparison are right when
one reply names a different model, and the payload carries names only as facts (a conforming
name verbatim, anything else by length and hash) and is withheld on a canary hit.

Wiring the observer into the ``legs_pt1.series`` leg (the PT-2 path) is a ``tests/proving/cases``
change and is handed off (S-52b report); this test pins the observer's behaviour for that series.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from proving.cases.replynames import (
    PAYLOAD_KEY,
    SCHEMA,
    ReplyNameObserver,
    base_tag,
    gate,
)

TAG = "glm-5.3-flash:cloud"
BASE = "glm-5.3-flash"
PROMPTS = tuple(f"contracts.pt2.{n:02d}" for n in range(1, 7))
CALLS = 20
HOST = "https://ollama.com:443"


class Canaries:
    def __init__(self, *values: str) -> None:
        self.values = [v.encode() for v in values]

    def count_bytes(self, data: bytes) -> int:
        return sum(data.count(v) for v in self.values)


def binding() -> Any:
    return SimpleNamespace(role="ingestion", tag=TAG, spec=SimpleNamespace(locality="remote"))


def reply(name: object) -> Any:
    return SimpleNamespace(model_name=name)


def tags_client() -> tuple[Any, Any]:
    registry = SimpleNamespace(configured=lambda _locality: [binding()])
    entry = SimpleNamespace(
        name=TAG, remote_model=BASE, remote_fields={"remote_host": HOST}, digest="d" * 64
    )
    return SimpleNamespace(registry=registry), [entry]


def run_series(observer: ReplyNameObserver, odd: object | None = None) -> None:
    client, entries = tags_client()
    observer.on_tags(client, entries)
    for prompt in PROMPTS:
        for index in range(1, CALLS + 1):
            observer.begin_call(f"{prompt}#{index}")
            name = odd if odd is not None and (prompt, index) == (PROMPTS[2], 7) else BASE
            observer.on_reply(binding(), reply(name))


def test_a_120_call_series_is_counted_per_call_and_per_role() -> None:
    observer = ReplyNameObserver("pt2run00000001")
    run_series(observer)
    payload = observer.payload()
    assert payload["schema"] == SCHEMA and payload["observer_errors"] == 0
    assert len(payload["replies"]) == len(PROMPTS) * CALLS == 120
    role = payload["per_role"]["ingestion"]
    assert role["measured"] is True and role["replies"] == 120
    assert (role["equals_tag"], role["equals_base_tag"], role["equals_remote_model"]) == (
        0,
        120,
        120,
    )
    assert role["distinct_reply_names"] == 1
    assert {r["call"] for r in payload["replies"]} == {
        f"{p}#{i}" for p in PROMPTS for i in range(1, CALLS + 1)
    }
    assert base_tag(TAG) == BASE


def test_one_reply_naming_another_model_is_counted_and_never_hidden() -> None:
    observer = ReplyNameObserver("pt2run00000002")
    run_series(observer, odd="some-other-model:latest")
    role = observer.payload()["per_role"]["ingestion"]
    assert role["replies"] == 120 and role["equals_base_tag"] == 119
    assert role["distinct_reply_names"] == 2 and role["equals_remote_model"] == 119


@pytest.mark.parametrize("odd", ["bad name with spaces", "x" * 200, "naïve", 5, None])
def test_a_nonconforming_reply_name_is_recorded_by_length_and_hash_only(odd: object) -> None:
    observer = ReplyNameObserver("pt2run00000003")
    run_series(observer, odd=odd if odd is not None else "")
    payload = observer.payload()
    assert "bad name with spaces" not in repr(payload) and "naïve" not in repr(payload)
    assert payload["per_role"]["ingestion"]["replies"] == 120


def test_a_series_with_no_reply_is_not_measured() -> None:
    observer = ReplyNameObserver("pt2run00000004")
    client, entries = tags_client()
    observer.on_tags(client, entries)
    role = observer.payload()["per_role"]["ingestion"]
    assert role["measured"] is False and role["replies"] == 0 and role["reads"] == 1


def test_the_series_payload_is_withheld_on_a_canary_hit() -> None:
    observer = ReplyNameObserver("pt2run00000005")
    run_series(observer, odd="CANARY-zz9plural-token")
    gated = gate(observer.payload(), Canaries("CANARY-zz9plural-token"))
    assert gated.get("withheld") is True and gated["canary_hits"] > 0
    assert "CANARY-zz9plural-token" not in repr(gated)
    clean = gate(ReplyNameObserver("pt2run00000006").payload(), Canaries("CANARY-zz9plural-token"))
    assert clean.get("withheld") is not True and clean["canary_hits"] == 0
    assert PAYLOAD_KEY == "reply_names"

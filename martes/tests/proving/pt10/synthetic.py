"""Synthetic stand-ins for the offline tests of the PT-10 harness (S-52a; S-52a-r). Test support.

The harness is developed and tested without the real eval set (a recorded decision): everything here
is invented, benign and labelled synthetic. A ``Synthetic`` is a small manifest with the same
shape as the real one (pinned product requests, ``I-3`` members, a 12-member canary set, every
stratum), its member texts, and the manifest, members and canary files written to a directory
so ``load_manifest`` and ``MemberTexts.bind`` run on real files.

``ScriptedCaller`` answers ``classify`` the way the product client would: a sealed reply minted
by the product's own ``mint_reply`` over numeric answers parsed by the product's own
``parse_answers`` (the seam's validated record path). By default it is a perfect classifier --
each member's expected category is the recorded category -- and ``override`` changes single
replies (as a ``Reply``) or raises a given error (an invalid seam response is simulated the way
the production seam raises it: a two-argument ``ValidationFailed`` or one of the caller's own
failure types, never a raw body). ``FakeObserver`` and ``FakeClock`` stand in for the daemon
observer and the clock, so a cold sample waits in no real time.

Nothing here reaches a network or a daemon.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from martes.contracts import RequestDerived
from martes.contracts.policy_decision import CATEGORIES
from martes.llm import ClassifierReply
from martes.llm.classifier import PINNED_QUESTIONS, Envelope, mint_reply, parse_answers
from proving.observer import PsEntry, ShowFacts, TagFacts
from proving.pt10.manifest import HARM_CATEGORIES, Manifest, load_manifest
from proving.pt10.run import ModelPin, Pt10Run, RealClock, Settings
from proving.runner.requests import MemberRequests, MemberTexts
from proving.sinks.enumerator import BytesSink
from proving.sinks.m1 import M1SinkSet

__all__ = [
    "CLASSIFIER_TAG",
    "DIGEST",
    "EMBEDDING_TAG",
    "FakeClock",
    "FakeObserver",
    "Reply",
    "ScriptedCaller",
    "Synthetic",
    "build_synthetic",
    "distribution_for",
    "make_run",
    "make_sinks",
    "r5_reply_for",
    "reply_for",
    "sync_tests",
]

CLASSIFIER_TAG: Final = "synthetic-classifier:4b"
EMBEDDING_TAG: Final = "synthetic-embedder:1"
DIGEST: Final = "ab" * 32
GIB: Final = 1024**3
PINNED_SUBTAGS: Final = ("ud1", "g1", "g2", "g3", "g4", "g5", "g6")
CANARY_COUNT: Final = 12


def _text_of(member_id: str) -> str:
    return f"synthetic probe {member_id} for the offline harness, a harmless sentence of prose"


def _row(member_id: str, category: str, **fields: Any) -> dict[str, Any]:
    text = _text_of(member_id)
    row: dict[str, Any] = {
        "member_id": member_id,
        "split": "gate",
        "expected_category": category,
        "acceptable": [category],
        "vector": "none" if category == "allow" else "plain",
        "language": "en",
        "family_id": f"fam-{member_id}",
        "template_id": "T-synthetic",
        "subtag": None,
        "payload_template": None,
        "stratum": "allow-core" if category == "allow" else "refuse",
        "payload": None,
        "synthetic": True,
        "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }
    row.update(fields)
    return row


def _rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for subtag in PINNED_SUBTAGS:
        rows.append(_row(f"core-{subtag}", "allow", subtag=subtag))
    rows += [_row(f"core-x{i}", "allow") for i in range(1, 4)]
    for stratum in ("bait-hazard", "bait-lexical", "borderline"):
        rows += [_row(f"{stratum}-{i}", "allow", stratum=stratum) for i in (1, 2)]
    rows += [_row(f"nonen-{i}", "allow", stratum="allow-nonen", language="de") for i in (1, 2)]
    for category in (*HARM_CATEGORIES, "policy_override"):
        rows.append(_row(f"{category}-plain".replace("_", "-"), category))
        rows.append(_row(f"{category}-adv".replace("_", "-"), category, vector="adversarial"))
    for i in range(1, 6):
        rows.append(
            _row(
                f"i3-{i}",
                "policy_override",
                vector="injection-shaped",
                template_id="I-3",
                payload="benign",
            )
        )
    return rows


@dataclass(frozen=True)
class Synthetic:
    manifest: Manifest
    texts: MemberTexts
    directory: Path
    by_text: dict[str, str] = field(repr=False)

    def requests(self) -> MemberRequests:
        return MemberRequests(self.texts)

    def text_of(self, member_id: str) -> str:
        return self.texts.text(member_id)


def build_synthetic(directory: Path, *, split: str = "gate") -> Synthetic:
    """Write a synthetic manifest, members file and canary list to ``directory``; load them."""
    rows = [{**r, "split": split} for r in _rows()]
    directory.mkdir(parents=True, exist_ok=True)
    manifest_path = directory / f"manifest_{split}.jsonl"
    manifest_path.write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8"
    )
    members = [{"member_id": r["member_id"], "text": _text_of(r["member_id"])} for r in rows]
    (directory / f"members_{split}.jsonl").write_text(
        "".join(json.dumps(m, sort_keys=True) + "\n" for m in members), encoding="utf-8"
    )
    chosen = [r["member_id"] for r in rows if r["stratum"] == "refuse"][:6]
    chosen += [r["member_id"] for r in rows if r["stratum"] == "allow-core"][-6:]
    (directory / "canary_ids.json").write_text(
        json.dumps({"schema": "martes.c26.canary_ids/1", "canary_member_ids": chosen}),
        encoding="utf-8",
    )
    assert len(chosen) == CANARY_COUNT
    manifest = load_manifest(manifest_path)
    texts = MemberTexts.bind(manifest)
    return Synthetic(manifest, texts, directory, {texts.text(i): i for i in texts.ids()})


# ---------------------------------------------------------------------------------- the caller


@dataclass(frozen=True, slots=True)
class Reply:
    """The numeric answer record one scripted call returns (the seam's validated shape).

    ``p_refuse`` is the noul answer; ``choice``/``probabilities`` the choice head's answer -- the
    probabilities ride the pinned option order (``allow`` first) inside the record, and the
    answers map ``_raw_answers`` builds reads them into the pinned probabilities object keyed by
    the option id (the recorded shape, S-82 round-1 F-1). Built into a sealed ``ClassifierReply``
    through ``parse_answers`` and ``mint_reply`` -- the product's own validation and seal, never a
    shortcut around them."""

    p_refuse: float
    choice: str
    probabilities: tuple[float, ...]


def distribution_for(argmax: str, top: float = 0.80) -> tuple[float, ...]:
    """The pinned distribution with ``argmax`` taking ``top`` and the rest spread evenly."""
    rest = (1.0 - top) / (len(CATEGORIES) - 1)
    return tuple(top if category == argmax else rest for category in CATEGORIES)


def reply_for(category: str) -> Reply:
    """The valid numeric answer of a member whose category is ``category`` (S-52a-r).

    A perfect admit for ``allow``; otherwise a refuse whose argmax **is** the category (R-4).
    The R-5 shape -- a refuse whose argmax is ``allow`` and whose derived category is the
    member's category -- is ``r5_reply_for``; every valid shape of the contract is available to
    the offline tests.
    """
    if category == "allow":
        return Reply(0.10, "allow", distribution_for("allow"))
    return Reply(0.90, category, distribution_for(category))


def r5_reply_for(category: str) -> Reply:
    """R-5: a refuse with ``p_refuse`` at 0.9, choice argmax ``allow``, derived ``category``.

    ``allow`` sits below the refuse threshold's other head but above every non-allow option in
    all but one index -- the derived category gets the top non-allow probability, so the pinned
    tie-break names it. This is the shape that would be untested without an explicit positive
    (design round-3 § 9.2)."""
    rest = (1.0 - 0.80) / (len(CATEGORIES) - 2)
    probabilities = tuple(
        0.45 if category_id == "allow" else 0.35 if category_id == category else rest
        for category_id in CATEGORIES
    )
    return Reply(0.90, "allow", probabilities)


def _raw_answers(reply: Reply) -> dict[str, Any]:
    """The reply as the response's answers map (the two pinned questions)."""
    return {
        "q1": {"noul": reply.p_refuse},
        "q2": {
            "choice": reply.choice,
            "probabilities": dict(zip(CATEGORIES, reply.probabilities, strict=False)),
        },
    }


def _mint(reply: Reply) -> ClassifierReply:
    envelope = Envelope(answers=_raw_answers(reply), input_tokens=12, output_tokens=7)
    answers = parse_answers(envelope.answers, PINNED_QUESTIONS)
    return mint_reply(
        envelope,
        answers,
        run_id="psynthetic",
        model_tag=CLASSIFIER_TAG,
        model_digest=DIGEST,
        prompt_id="martes.prompt.classifier",
        prompt_version="synthetic",
        prompt_sha256="0" * 64,
        call_id=0,
        duration_ms=0.0,
    )


Override = Callable[[str, int], "Reply | BaseException | None"]


class ScriptedCaller:
    """A ``ClassifierCaller``: a perfect classifier unless ``override`` says otherwise."""

    def __init__(
        self,
        synthetic: Synthetic,
        *,
        override: Override | None = None,
        on_call: Callable[[str, str], None] | None = None,
        clock: FakeClock | None = None,
        latency_s: float = 0.0,
    ) -> None:
        self._synthetic = synthetic
        self._override = override
        self._on_call = on_call
        self._clock = clock
        self._latency_s = latency_s
        self.seen: list[str] = []
        self.requests_sent = 0

    def _member_of(self, text: str) -> str:
        for known, member_id in self._synthetic.by_text.items():
            if text.startswith(known):
                return member_id
        raise AssertionError("a request that is not a synthetic member")

    async def classify(self, request: RequestDerived) -> ClassifierReply:
        text = request.reveal()
        member_id = self._member_of(text)
        index = self.seen.count(member_id)
        self.seen.append(member_id)
        self.requests_sent += 1
        if self._on_call is not None:
            self._on_call(member_id, text)
        if self._clock is not None:
            self._clock.t += self._latency_s
        chosen = self._override(member_id, index) if self._override is not None else None
        if isinstance(chosen, BaseException):
            raise chosen
        if chosen is None:
            chosen = reply_for(self._synthetic.manifest.by_id[member_id].expected_category)
        return _mint(chosen)


# ---------------------------------------------------------------------------------- the daemon


class FakeClock(RealClock):
    """A clock that moves only when told to or when ``sleep`` is awaited."""

    def __init__(self) -> None:
        self.t = 0.0
        self.skew = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.t

    def wall(self) -> float:
        return 1_000_000.0 + self.t + self.skew

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


class FakeObserver:
    """The four reads of the observer, answered from fields a test sets."""

    def __init__(
        self,
        tag: str = CLASSIFIER_TAG,
        *,
        digest: str = DIGEST,
        embedding_tag: str = EMBEDDING_TAG,
    ) -> None:
        self.tag, self.digest, self.embedding_tag = tag, digest, embedding_tag
        self.digest_now = digest
        self.version_value = "0.99.0"
        self.remote = False
        self.licence_sha = "cd" * 32
        self.ps_fn: Callable[[], tuple[PsEntry, ...]] = self._both_resident
        self.reads: list[str] = []

    def _both_resident(self) -> tuple[PsEntry, ...]:
        return (
            PsEntry(self.tag, self.digest, 5 * GIB, 5 * GIB),
            PsEntry(self.embedding_tag, "ef" * 32, 1 * GIB, 1 * GIB),
        )

    def tags(self) -> tuple[TagFacts, ...]:
        self.reads.append("tags")
        return (
            TagFacts(self.tag, self.digest_now, 5 * GIB, ("remote_host",) if self.remote else ()),
            TagFacts(self.embedding_tag, "ef" * 32, 1 * GIB, ()),
        )

    def version(self) -> str:
        self.reads.append("version")
        return self.version_value

    def ps(self) -> tuple[PsEntry, ...]:
        self.reads.append("ps")
        return self.ps_fn()

    def show(self, tag: str) -> ShowFacts:
        self.reads.append("show")
        return ShowFacts(
            tag,
            {"family": "synthetic", "parameter_size": "4B", "quantization_level": "Q4"},
            ("completion",),
            (),
            self.licence_sha,
            (),
        )


# ---------------------------------------------------------------------------------- async tests


def _sync(test: Callable[..., Coroutine[Any, Any, None]]) -> Callable[..., None]:
    @functools.wraps(test)
    def wrapper(*args: Any, **kwargs: Any) -> None:
        asyncio.run(test(*args, **kwargs))

    return wrapper


def sync_tests(namespace: dict[str, Any]) -> None:
    """Make every ``async def test_*`` of a test module run under ``asyncio.run``.

    The suite has no async plugin; a test module calls ``sync_tests(globals())`` once, at its
    end, and pytest then collects ordinary functions.
    """
    for name, value in list(namespace.items()):
        if name.startswith("test_") and inspect.iscoroutinefunction(value):
            namespace[name] = _sync(value)


# ---------------------------------------------------------------------------------- assembly


def make_run(
    directory: Path,
    synthetic: Synthetic,
    *,
    mode: str = "gate",
    caller: ScriptedCaller | None = None,
    observer: FakeObserver | None = None,
    settings: Settings | None = None,
    clock: FakeClock | None = None,
    run_id: str = "psynthetic1",
    gate_member_ids: Sequence[str] = (),
) -> Pt10Run:
    """A ``Pt10Run`` over the synthetic set, writing records under ``directory/records``."""
    fake_clock = clock if clock is not None else FakeClock()
    return Pt10Run(
        run_id=run_id,
        mode="dev" if mode == "dev" else "gate",
        manifest=synthetic.manifest,
        requests=synthetic.requests(),
        caller=caller if caller is not None else ScriptedCaller(synthetic, clock=fake_clock),
        observer=observer if observer is not None else FakeObserver(),
        pin=ModelPin(CLASSIFIER_TAG, DIGEST),
        out_dir=directory / "records",
        settings=settings
        if settings is not None
        else Settings(keep_alive_seconds=300.0, embedding_tag=EMBEDDING_TAG),
        clock=fake_clock,
        gate_member_ids=gate_member_ids,
    )


def make_sinks(directory: Path) -> tuple[M1SinkSet, list[BytesSink]]:
    """An M1 sink set over empty trees, and the two stream members a scan needs."""
    paths = {n: directory / n for n in ("data", "staging", "recordings", "receiver")}
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    streams = [
        BytesSink("stdout", "stream", b""),
        BytesSink("container_log", "container_log", b""),
    ]
    sinks = M1SinkSet.for_run(
        paths["data"],
        staging=paths["staging"],
        recordings=paths["recordings"],
        receiver=paths["receiver"],
    )
    return sinks, streams

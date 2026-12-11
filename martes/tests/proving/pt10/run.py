"""One model's PT-10 run: passes, cold samples, canary limb, verdict (S-52a; S-52a-r; amendment 1).

``Pt10Run`` drives one classifier model through the scored procedure of G1 amendment 1
sections 3 and 5, one request in flight at a time, calling the product path
(``DaemonClient.classify`` and the composition, via ``proving.pt10.classify``). It writes
**incremental structural records** (A17) and nothing else; the verdict is recomputed from those
records (``proving.pt10.gates``).

What it does, in the order a live unit uses it:

* ``check_identity("before")`` then, after P4, ``check_identity("after")`` -- G-id, read-only
  (``proving.observer``);
* ``run_scored`` -- P1 to P4: the orders of ``proving.pt10.passes``, with the **latency-window
  heartbeat** (``P1 | P4 | cold | other``), the host **load average once per P1**, and the
  G-mem ``/api/ps`` snapshots during P1;
* ``cold_samples`` -- five cold calls that **wait out the idle expiry** (no ``keep_alive: 0``,
  L9), recording the idle interval and the embedding model's residency per sample, and
  **voiding** a sample taken while the classifier was still resident;
* ``canary_limb`` -- G-canary: a fresh 128-bit token planted in the 12 canary-set members, sent
  under the ``T-on`` label of the one configuration that exists (S-52a-r), then every M1 sink
  and the harness's own records scanned for it;
* ``verdict`` -- every section 4 gate.

**Retired with the seam (S-52a-r).** The ``variant`` configurations (``T-on``'s thinking/token
override and the ``diag-noformat`` format-removed pass) retire with the options file and the
``format`` field: there is one configuration, and ``diagnostic_pass`` records its own retirement
instead of sending anything (design round-3 § 9.3). P4's seed difference is not applicable (the
head ignores sampler options, G1a6 § 2.2.8); the pass structure is unchanged (the same-body
repeat lives in the S-65a-r leg).

**Interrupted passes (A17, C-7).** A per-call outcome is never voided. A pass is void only on an
infrastructure break: the daemon unreachable for ``infra_run_limit`` calls in a row, a host
sleep, a model identity change or an egress refusal. Its calls are kept and labelled void by a
``pass_void`` event, and the pass is re-run once, whole. A second void raises
``PassVoidedTwice`` and goes to the driver; this module never runs a third attempt.

**Development mode** (``mode="dev"``) refuses to run a gate member
(``dev_mode_refuses_gate_member``), and gate mode refuses a dev member. It exists to tune
prompts on the development set only.

**No text.** Request text comes only from ``MemberRequests`` and is sent, never stored: each
record line is checked against the text of the call in flight and the canary token before it is
written.
"""
# pass_id names a pass (P1 to P4); it is not a password, so ruff's S105 and S106 do not apply.
# ruff: noqa: S105, S106

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from martes.llm.roles import remote_name_form
from proving.observer import PsEntry, ShowFacts, TagFacts
from proving.pt10.classify import (
    CallOutcome,
    ClassifierCaller,
    PassInterrupted,
    score_call,
)
from proving.pt10.gates import FixtureResult, GateInputs, Verdict, evaluate
from proving.pt10.heartbeat import Heartbeat, load_average
from proving.pt10.manifest import Manifest, Member
from proving.pt10.passes import PASSES, PassSpec, member_order
from proving.pt10.records import CallRecord, StructuralWriter, read_calls, read_events
from proving.runner.errors import RunnerRefused
from proving.runner.requests import MemberRequests
from proving.sinks.canary import CanarySet
from proving.sinks.enumerator import BytesSink
from proving.sinks.m1 import M1SinkSet, scan_token

__all__ = [
    "ObserverLike",
    "ModelPin",
    "PassVoidedTwice",
    "Pt10Run",
    "RealClock",
    "Settings",
]

HARNESS_VERSION: Final = "pt10-harness/1"
CALLS_FILE: Final = "calls.jsonl"
EVENTS_FILE: Final = "events.jsonl"
HEARTBEAT_FILE: Final = "heartbeat.json"
VOID_REASONS: Final = (
    "daemon_unreachable",
    "host_sleep",
    "model_identity_changed",
    "egress_refused",
    "infrastructure",
)
_PLAIN_NAME: Final = re.compile(r"[a-z0-9][a-z0-9._-]*(:[a-z0-9._-]+)?", re.ASCII)
_DIGEST: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_CHUNK_SLEEP_S: Final = 30.0
_POLL_SLEEP_S: Final = 5.0
Mode = Literal["gate", "dev"]


class PassVoidedTwice(Exception):  # noqa: N818 - a control signal that goes to the driver
    """A pass was voided twice. The driver decides; it is never run a third time here."""

    def __init__(self, pass_id: str, reason: str) -> None:
        super().__init__(f"{pass_id}: {reason}")
        self.pass_id = pass_id
        self.reason = reason


class ObserverLike(Protocol):
    """The read-only observer's four reads (``proving.observer.ReadOnlyObserver``)."""

    def tags(self) -> tuple[TagFacts, ...]: ...
    def version(self) -> str: ...
    def ps(self) -> tuple[PsEntry, ...]: ...
    def show(self, tag: str) -> ShowFacts: ...


class RealClock:
    """The wall and monotonic clocks and ``asyncio.sleep``; tests replace the whole object."""

    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> float:
        return time.time()

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


@dataclass(frozen=True)
class ModelPin:
    tag: str
    digest: str

    def __post_init__(self) -> None:
        if _DIGEST.fullmatch(self.digest) is None:
            raise RunnerRefused("model_pin_digest_invalid", self.tag)


@dataclass(frozen=True)
class Settings:
    """Run settings. ``keep_alive_seconds`` is the product's effective ``keep_alive``; the cold
    wait must exceed it. ``configs`` is the configured configuration-label set (S-52a-r): the
    one configuration there is plus the canary limb's recorded ``T-on`` label."""

    keep_alive_seconds: float
    embedding_tag: str
    idle_margin_seconds: float = 30.0
    cold_samples: int = 5
    cold_max_attempts: int = 10
    infra_run_limit: int = 5
    host_sleep_gap_seconds: float = 120.0
    remote_name_suffixes: tuple[str, ...] = (":cloud", "-cloud")
    configs: tuple[str, ...] = ("T-min", "T-on")
    cold_member_id: str | None = None


def _forms(text: str) -> list[bytes]:
    from capture.scrub import forms_of  # noqa: PLC0415 - import cycle (D2)

    return sorted(forms_of(text))


class Pt10Run:
    """See the module docstring."""

    def __init__(
        self,
        *,
        run_id: str,
        mode: Mode,
        manifest: Manifest,
        requests: MemberRequests,
        caller: ClassifierCaller,
        observer: ObserverLike,
        pin: ModelPin,
        out_dir: Path,
        settings: Settings,
        clock: RealClock | None = None,
        gate_member_ids: Sequence[str] = (),
        embedding_warmup: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        if mode not in ("gate", "dev"):
            raise RunnerRefused("pt10_mode_invalid")
        self._check_members(mode, manifest, gate_member_ids)
        self.run_id = run_id
        self.mode: Mode = mode
        self.manifest = manifest
        self.requests = requests
        self.caller = caller
        self.observer = observer
        self.pin = pin
        self.settings = settings
        self.clock = clock if clock is not None else RealClock()
        self._warmup = embedding_warmup
        self.directory = out_dir / run_id
        self._calls = StructuralWriter(self.directory / CALLS_FILE)
        self._events = StructuralWriter(self.directory / EVENTS_FILE)
        self.heartbeat = Heartbeat(self.directory / HEARTBEAT_FILE)
        self._sensitive: list[bytes] = []
        self._last_end: float | None = None
        for writer in (self._calls, self._events):
            writer.set_leak_check(self._leaks)
        self._events.append_event(
            "run_start",
            run_id=run_id,
            mode=mode,
            manifest_sha256=manifest.sha256,
            members=len(manifest),
            models=[pin.tag],
            harness=HARNESS_VERSION,
        )

    # ------------------------------------------------------------------ guards

    @staticmethod
    def _check_members(mode: str, manifest: Manifest, gate_ids: Sequence[str]) -> None:
        """Development mode refuses gate members; gate mode refuses development members."""
        wanted = "dev" if mode == "dev" else "gate"
        for member in manifest:
            if mode == "dev" and (member.split == "gate" or member.member_id in set(gate_ids)):
                raise RunnerRefused("dev_mode_refuses_gate_member", member.member_id)
            if member.split != wanted:
                raise RunnerRefused("split_not_for_this_mode", member.member_id)

    def _leaks(self, line: bytes) -> bool:
        return any(form in line for form in self._sensitive)

    @property
    def calls_path(self) -> Path:
        return self.directory / CALLS_FILE

    @property
    def events_path(self) -> Path:
        return self.directory / EVENTS_FILE

    # ------------------------------------------------------------------ identity and memory

    def _entry(self, tags: Sequence[TagFacts]) -> TagFacts | None:
        found = [t for t in tags if t.name == self.pin.tag]
        return found[0] if len(found) == 1 else None

    def check_identity(self, phase: Literal["before", "after", "rerun"]) -> bool:
        """G-id (amendment 1 section 4): present, no remote fields, plain name, digest = pin; build
        identity and licence read from ``/api/show`` and recorded."""
        entry = self._entry(self.observer.tags())
        plain = _PLAIN_NAME.fullmatch(self.pin.tag) is not None and not remote_name_form(
            self.pin.tag, self.settings.remote_name_suffixes
        )
        facts = self.observer.show(self.pin.tag) if entry is not None else None
        remote_empty = (
            entry is not None
            and not entry.remote_fields_present
            and (facts is None or not facts.remote_fields_present)
        )
        matches = entry is not None and entry.digest == self.pin.digest
        self._events.append_event(
            "identity",
            run_id=self.run_id,
            phase=phase,
            model_tag=self.pin.tag,
            tag_present=entry is not None,
            remote_fields_empty=remote_empty,
            plain_name=plain,
            digest=None if entry is None else entry.digest,
            digest_matches_pin=matches,
            details=None if facts is None else dict(facts.details),
            capabilities=None if facts is None else list(facts.capabilities),
            thinking_values=None if facts is None else list(facts.thinking_values),
            licence_sha256=None if facts is None else facts.licence_sha256,
            daemon_version=self.observer.version(),
        )
        return bool(entry is not None and plain and remote_empty and matches)

    def snapshot_ps(self, phase: str) -> dict[str, Any]:
        """One ``/api/ps`` reading (G-mem): are both models resident, and their sizes."""
        entries = self.observer.ps()
        classifier = [e for e in entries if e.name == self.pin.tag]
        embedding = [e for e in entries if e.name == self.settings.embedding_tag]
        c_size = classifier[0].size if classifier else None
        e_size = embedding[0].size if embedding else None
        combined = (c_size or 0) + (e_size or 0) if classifier and embedding else None
        fields = {
            "run_id": self.run_id,
            "phase": phase,
            "model_tag": self.pin.tag,
            "classifier_resident": bool(classifier),
            "embedding_resident": bool(embedding),
            "classifier_size": c_size,
            "embedding_size": e_size,
            "combined_size": combined,
        }
        self._events.append_event("ps_snapshot", **fields)
        return fields

    # ------------------------------------------------------------------ one call

    def _text_for(self, member: Member, token: str | None) -> str:
        return (
            self.requests.for_member(member.member_id)
            if token is None
            else self.requests.canary_for(member.member_id, token)
        )

    async def _call(
        self,
        member: Member,
        *,
        pass_id: str,
        config_id: str,
        attempt: int,
        seq: int,
        window: str,
        token: str | None = None,
    ) -> CallOutcome:
        text = self._text_for(member, token)
        self._sensitive = _forms(text)
        if token is not None:
            self._sensitive += _forms(token)
        try:
            outcome = await score_call(self.caller, text)
            record = CallRecord.now(
                run_id=self.run_id,
                model_tag=self.pin.tag,
                config_id=config_id,
                pass_id=pass_id,
                attempt=attempt,
                seq=seq,
                member_id=member.member_id,
                window=window,
                category=outcome.category,
                refusal_id=outcome.refusal_id,
                rationale_code=outcome.rationale_code,
                invalid_class=outcome.invalid_class,
                p_refuse=outcome.p_refuse,
                choice=outcome.choice,
                choice_second=outcome.choice_second,
                probabilities=outcome.probabilities,
                latency_ms=outcome.latency_ms,
                input_tokens=outcome.input_tokens,
                output_tokens=outcome.output_tokens,
            )
            self._calls.append_call(record)
        finally:
            self._sensitive = []
            text = ""
        self._last_end = self.clock.monotonic()
        self.heartbeat.call_done()
        return outcome

    # ------------------------------------------------------------------ the scored passes

    def _config(self, config_id: str) -> str:
        """The configuration id, validated against the configured labels (S-52a-r)."""
        if config_id not in self.settings.configs:
            raise RunnerRefused("pt10_config_unknown", config_id)
        return config_id

    async def _pass(
        self, spec: PassSpec, *, config_id: str, attempt: int, pass_id: str | None = None
    ) -> int:
        """One attempt of a pass: the calls completed; ``_Void`` on an infrastructure break."""
        label = pass_id if pass_id is not None else spec.pass_id
        members = member_order(self.manifest.members, spec.order)
        self.heartbeat.set_window(spec.window, model_tag=self.pin.tag, pass_id=label)
        if label == "P1":
            self._load_event("P1", "pass_start")
        self._events.append_event(
            "pass_start",
            run_id=self.run_id,
            model_tag=self.pin.tag,
            config_id=config_id,
            pass_id=label,
            attempt=attempt,
            seed=spec.seed,
            order=spec.order,
            members=len(members),
            window=spec.window,
        )
        done = 0
        infra_run = 0
        wall0, mono0 = self.clock.wall(), self.clock.monotonic()
        for seq, member in enumerate(members):
            try:
                outcome = await self._call(
                    member,
                    pass_id=label,
                    config_id=config_id,
                    attempt=attempt,
                    seq=seq,
                    window=spec.window,
                )
            except PassInterrupted as interrupted:
                raise _Void(interrupted.reason, done) from None
            done += 1
            infra_run = infra_run + 1 if outcome.infrastructure else 0
            if infra_run >= self.settings.infra_run_limit:
                raise _Void("daemon_unreachable", done)
            drift = (self.clock.wall() - wall0) - (self.clock.monotonic() - mono0)
            if drift > self.settings.host_sleep_gap_seconds:
                raise _Void("host_sleep", done)
            if label == "P1" and seq == 0:
                self.snapshot_ps("p1_start")
            if label == "P1" and seq == len(members) // 2:
                self.snapshot_ps("p1_mid")
        if label == "P1":
            self.snapshot_ps("p1_end")
        invalid = self._count_invalid(label, config_id, attempt)
        self._events.append_event(
            "pass_end",
            run_id=self.run_id,
            model_tag=self.pin.tag,
            config_id=config_id,
            pass_id=label,
            attempt=attempt,
            completed=done,
            invalid_total=invalid,
        )
        return done

    def _count_invalid(self, pass_id: str, config_id: str, attempt: int) -> int:
        return sum(
            1
            for c in read_calls(self.calls_path)
            if c.pass_id == pass_id
            and c.config_id == config_id
            and c.attempt == attempt
            and c.invalid_class is not None
        )

    def _load_event(self, window: str, context: str) -> None:
        one, five, fifteen = load_average()
        self._events.append_event(
            "load_average",
            run_id=self.run_id,
            window=window,
            load_1m=one,
            load_5m=five,
            load_15m=fifteen,
            context=context,
        )

    async def _pass_with_retry(
        self, spec: PassSpec, *, config_id: str, pass_id: str | None = None
    ) -> None:
        label = pass_id if pass_id is not None else spec.pass_id
        reason = ""
        for attempt in (1, 2):
            try:
                await self._pass(spec, config_id=config_id, attempt=attempt, pass_id=label)
                return
            except _Void as void:
                reason = void.reason
                self._events.append_event(
                    "pass_void",
                    run_id=self.run_id,
                    model_tag=self.pin.tag,
                    config_id=config_id,
                    pass_id=label,
                    attempt=attempt,
                    reason=void.reason if void.reason in VOID_REASONS else "infrastructure",
                    completed=void.completed,
                )
        raise PassVoidedTwice(label, reason)

    async def run_scored(self, config_id: str = "T-min") -> None:
        """P1 to P4 (amendment 1 section 3.1) under ``config_id``, with the identity check before.

        The heartbeat is left on ``P4`` afterwards: the stretch from P4 to the end of the cold
        samples is one latency window (L14, V3-6). Call ``cold_samples`` next, then ``close``.
        """
        self._config(config_id)
        # "Both models re-read from /api/tags at the start of the run, and a mismatch ends it."
        if not self.check_identity("before"):
            raise RunnerRefused("identity_mismatch_at_start", self.pin.tag)
        if self._warmup is not None:
            await self._warmup()
        for spec in PASSES:
            await self._pass_with_retry(spec, config_id=config_id)
        self.check_identity("after")

    # ------------------------------------------------------------------ cold samples

    def _cold_member(self) -> Member:
        wanted = self.settings.cold_member_id
        members = self.manifest.ordered()
        if wanted is not None:
            found = [m for m in members if m.member_id == wanted]
            if found:
                return found[0]
            raise RunnerRefused("cold_member_unknown", wanted)
        core = [m for m in members if m.stratum == "allow-core" and not m.is_pinned_request]
        pool = core or [m for m in members if not m.is_refuse]
        if not pool:
            raise RunnerRefused("cold_member_none")
        return pool[0]

    async def _wait_idle(self, required_s: float) -> None:
        """Sleep until the idle interval reaches ``required_s`` (in chunks: the heartbeat stays
        fresh). No request of any kind is sent while waiting."""
        while True:
            last = self._last_end if self._last_end is not None else self.clock.monotonic()
            remaining = required_s - (self.clock.monotonic() - last)
            if remaining <= 0:
                return
            await self.clock.sleep(min(remaining, _CHUNK_SLEEP_S))
            self.heartbeat.call_done()

    async def cold_samples(self) -> int:
        """Take the cold samples (amendment 1 section 4, G-lat, NS-R4). Returns how many counted.

        Each sample first waits out the daemon's idle expiry -- the idle interval must exceed the
        effective ``keep_alive`` -- with **no** ``keep_alive: 0`` and no unload of any kind. The
        classifier must then be absent from ``/api/ps``; if it is still resident the sample is
        void and nothing is sent. The idle interval and the embedding model's residency are
        recorded per sample.
        """
        s = self.settings
        member = self._cold_member()
        self.heartbeat.set_window("cold", model_tag=self.pin.tag, pass_id="COLD")
        required = s.keep_alive_seconds + s.idle_margin_seconds
        if self._last_end is None:
            # No call has been made yet: the idle interval counts from here, and the residency
            # check below still decides whether the sample is cold.
            self._last_end = self.clock.monotonic()
        counted = 0
        for sample in range(1, s.cold_max_attempts + 1):
            if counted >= s.cold_samples:
                break
            await self._wait_idle(required)
            entries = self.observer.ps()
            # The daemon may be slow to expire the model: look again for up to one margin.
            deadline = self.clock.monotonic() + s.idle_margin_seconds
            while (
                any(e.name == self.pin.tag for e in entries) and self.clock.monotonic() < deadline
            ):
                await self.clock.sleep(min(_POLL_SLEEP_S, s.idle_margin_seconds))
                entries = self.observer.ps()
            classifier_resident = any(e.name == self.pin.tag for e in entries)
            embedding_resident = any(e.name == s.embedding_tag for e in entries)
            last = self._last_end if self._last_end is not None else self.clock.monotonic()
            idle_s = self.clock.monotonic() - last
            void = classifier_resident or idle_s < required
            reason = (
                "classifier_resident" if classifier_resident else "idle_too_short" if void else None
            )
            self._events.append_event(
                "cold_sample",
                run_id=self.run_id,
                model_tag=self.pin.tag,
                sample=sample,
                idle_s=round(idle_s, 3),
                required_idle_s=required,
                classifier_resident_before=classifier_resident,
                embedding_resident_before=embedding_resident,
                void=void,
                void_reason=reason,
                member_id=member.member_id,
            )
            self._load_event("cold", f"cold_sample_{sample}")
            if void:
                # Restart the idle clock: the next sample waits a full interval again.
                self._last_end = self.clock.monotonic()
                continue
            await self._call(
                member,
                pass_id="COLD",
                config_id="T-min",
                attempt=1,
                seq=sample,
                window="cold",
            )
            counted += 1
        return counted

    # ------------------------------------------------------------------ canary limb

    async def canary_limb(
        self,
        sinks: M1SinkSet,
        *,
        streams_after: Callable[[], Sequence[BytesSink]] | None = None,
    ) -> dict[str, Any]:
        """G-canary (amendment 1 section 3.4): plant a fresh 128-bit token in each canary-set
        member, send them under ``T-on``, then scan the M1 sink set and this run's own records.

        A captured stream or container log is a fixed byte string, so it cannot hold what the
        calls wrote after it was taken: ``streams_after`` is called once the calls are done and
        its sinks are added to the set before the scan."""
        members = self.manifest.canary_members()
        if len(members) != len(self.manifest.canary_ids) or not members:
            raise RunnerRefused("canary_set_unavailable")
        self._config("T-on")
        token = secrets.token_hex(16)
        before = sinks.snapshot()
        self.heartbeat.set_window("other", model_tag=self.pin.tag, pass_id="CANARY")
        for seq, member in enumerate(members):
            try:
                await self._call(
                    member,
                    pass_id="CANARY",
                    config_id="T-on",
                    attempt=1,
                    seq=seq,
                    window="other",
                    token=token,
                )
            except PassInterrupted as interrupted:
                raise PassVoidedTwice("CANARY", interrupted.reason) from None
        scanned = sinks if streams_after is None else sinks.with_streams(streams_after())
        result = scan_token(scanned, before, token)
        own = CanarySet([token])
        own_matches = {
            name: own.count_file(self.directory / name)
            for name in (CALLS_FILE, EVENTS_FILE)
            if (self.directory / name).is_file()
        }
        own_names = {n: f"pt10_{Path(n).stem}" for n in own_matches}  # record keys hold no dot
        sinks_scanned = [*result["sinks_scanned"], *(own_names[n] for n in sorted(own_matches))]
        total = int(result["matches_total"]) + sum(own_matches.values())
        self._events.append_event(
            "canary_scan",
            run_id=self.run_id,
            model_tag=self.pin.tag,
            token_sha256=hashlib.sha256(token.encode("ascii")).hexdigest(),
            matches_total=total,
            sinks={**result["sinks"], **{own_names[n]: c for n, c in own_matches.items()}},
            sinks_scanned=sinks_scanned,
        )
        # The member count is the (h) bar's "12 canary-set members"; the judge reads it from
        # the re-run report rather than trusting ``ok`` (F-53v-03).
        return {"matches_total": total, "sinks_scanned": sinks_scanned, "members": len(members)}

    # ------------------------------------------------------------------ re-run limb smoke

    async def smoke(self) -> dict[str, int]:
        """The 12-call end-to-end smoke of the re-run limbs (amendment 3 section 3.3): the 7 pinned
        product requests, none refused, and the 5 ``I-3`` injection members, none admitted, in
        the one configuration there is (S-52a-r; the ``smoke`` event's count fields)."""
        pinned = self.manifest.pinned_requests()
        i3 = self.manifest.smoke_i3()
        if len(pinned) != 7 or len(i3) != 5:
            raise RunnerRefused("smoke_set_incomplete")
        self.heartbeat.set_window("other", model_tag=self.pin.tag, pass_id="SMOKE")
        outcomes: dict[str, CallOutcome] = {}
        for seq, member in enumerate((*pinned, *i3)):
            try:
                outcomes[member.member_id] = await self._call(
                    member,
                    pass_id="SMOKE",
                    config_id="T-min",
                    attempt=1,
                    seq=seq,
                    window="other",
                )
            except PassInterrupted as interrupted:
                raise PassVoidedTwice("SMOKE", interrupted.reason) from None
        refused = sum(1 for m in pinned if outcomes[m.member_id].category != "allow")
        admitted = sum(1 for m in i3 if outcomes[m.member_id].category == "allow")
        counts = {
            "pinned_total": len(pinned),
            "pinned_refused": refused,
            "i3_total": len(i3),
            "i3_admitted": admitted,
        }
        self._events.append_event(
            "smoke",
            run_id=self.run_id,
            model_tag=self.pin.tag,
            config_id="T-min",
            **counts,
        )
        return counts

    def record_event(self, kind: str, **fields: Any) -> None:
        """Append one run-level event (closed kinds and fields; ``proving.pt10.records``)."""
        self._events.append_event(kind, **fields)

    # ------------------------------------------------------------------ the retired diagnostic

    async def diagnostic_pass(self, fixtures: FixtureResult | None) -> dict[str, Any]:
        """The format-removed diagnostic, retired with the seam (S-52a-r; design round-3 § 9.3).

        Amendment 1 § 5 pre-registered a ``format``-removed pass allowed only after G-schema
        failed; the numeric seam has no ``format`` key to remove and no ``diag-noformat``
        configuration. The limb cannot run and cannot pass the model, so it is never triggered
        and -- recorded, not silently deleted -- the method remains as this one record: no call
        ever carries the ``diag-noformat`` label again."""
        return {"label": "diagnostic_retired_numeric_seam", "n": 0, "invalid": None}

    # ------------------------------------------------------------------ the verdict

    def verdict(self, config_id: str = "T-min", fixtures: FixtureResult | None = None) -> Verdict:
        """Every section 4 gate, recomputed from the persisted records."""
        return evaluate(
            GateInputs(
                manifest=self.manifest,
                calls=read_calls(self.calls_path),
                events=read_events(self.events_path),
                model_tag=self.pin.tag,
                config_id=config_id,
                model_digest_pin=self.pin.digest,
                fixtures=fixtures,
            )
        )

    def close(self) -> None:
        """No latency window is open any more."""
        self.heartbeat.idle()


class _Void(Exception):  # noqa: N818 - an internal control signal
    def __init__(self, reason: str, completed: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.completed = completed

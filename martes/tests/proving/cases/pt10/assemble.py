"""The host-side assembly of one model's PT-10 run (plan S-53a). Test code only.

``open_model_run`` builds what ``Pt10Run`` needs from the live harness: the product's C-06
``DaemonClient`` over a bare-host test layer to the loopback daemon, the read-only observer, the
member requests (text read only to be sent), the M1 sink set and the run settings. The endpoint
is the loopback daemon (``DAEMON_ENDPOINT``); the case never reads or sets any other endpoint, and
never binds a port.

**What is and is not exercised offline.** The layer and the settings are built and checked by
offline tests (``test_pt10_case_assemble``). Opening the client reads ``GET /api/tags`` from the
daemon (the product's own startup check), so that step runs only in a live unit; it is the product's
code, unchanged, reached through the same ``legs_pt1.open_engine`` helper the M0 legs use.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from martes.fixtures.loader import package_fixture_manifest
from proving.cases.legs import LegContext
from proving.cases.pt10.inputs import RunInputs
from proving.cases.pt10.pins import MARTES_ROOT, MODEL_PINS
from proving.cases.site import fill_base, with_overrides, write_layer
from proving.observer import ReadOnlyObserver
from proving.pt10.manifest import CANARY_SCHEMA, Manifest, load_manifest
from proving.pt10.run import ModelPin, Pt10Run, Settings
from proving.runner.errors import RunnerRefused
from proving.runner.requests import MemberRequests, MemberTexts
from proving.runner.session import ProvingSession
from proving.sinks.canary import CanarySet
from proving.sinks.enumerator import REQUIRED_KINDS, BytesSink, SinkReport, SinkSet, SinkSnapshot
from proving.sinks.m1 import M1SinkSet

__all__ = [
    "DAEMON_ENDPOINT",
    "WARMUP_FIXTURE",
    "HOST_ONLY_NOT_APPLICABLE",
    "HostRun",
    "NotApplicableSinkSet",
    "duration_seconds",
    "host_layer_overrides",
    "load_manifest_for",
    "open_model_run",
]

DAEMON_ENDPOINT: Final = "http://127.0.0.1:11434"
"""The host daemon at loopback. The listener check (L3) has already shown it is loopback-only."""
WARMUP_FIXTURE: Final = "contracts.query_spec.01"
"""The one shipped text fixture sent to ``/api/embed`` so the embedding model is resident."""
_DURATION: Final = re.compile(r"(\d+)(s|m|h)", re.ASCII)
_UNITS: Final = {"s": 1, "m": 60, "h": 3600}
_HEX64: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)

HOST_ONLY_NOT_APPLICABLE: Final = ("stream", "container_log")
"""The required sink kinds the bare-host PT-10 shape cannot produce, declared at construction
(the S-65a void, route (b) per the driver's ruling). ``open_model_run`` opens the product over
the ``bare_host`` profile, so ``open_engine`` builds the product's ``DaemonClient`` speaking HTTP
to the loopback daemon: the harness launches no process to capture (``stream``) and starts no
container (``container_log``), and the two ``BytesSink`` kinds have no member on this path. The
full scan records the declared kinds in the report instead of claiming coverage it lacks; any
kind missing from the members that is **not** declared -- or any declared kind that in fact shows
up -- still refuses. See ``NotApplicableSinkSet``."""

_NOT_APPLICABLE_NOTE: Final = "+".join(HOST_ONLY_NOT_APPLICABLE)
"""The value of the ``sinks_not_applicable`` note event: the declaration as a token. Event values
must pass the records token rule (``records._TOKEN``: 1-96 characters of ``[A-Za-z0-9._:/+@=-]``),
so the note carries the bare declaration, never prose -- attempt 2 of the S-65a re-run died at
``record_field_invalid: note.value`` on a 336-character prose sentence under this name (F: the
note-token defect). The prose lives in this docstring: the bare-host shape launches no process and
starts no container (``open_engine`` builds the product's DaemonClient over the loopback daemon),
so these kinds are declared not applicable at construction and the full scan records them in the
report as missing, never as covered. Derived from ``HOST_ONLY_NOT_APPLICABLE`` so the note cannot
drift from the declaration; joining with ``+`` stays token-shaped for every kind name."""


def duration_seconds(text: str) -> float:
    """``daemon.keep_alive`` as seconds (``5m``, ``30s``, ``1h``)."""
    match = _DURATION.fullmatch(text)
    if match is None:
        raise RunnerRefused("keep_alive_unreadable")
    return float(int(match.group(1)) * _UNITS[match.group(2)])


def load_manifest_for(path: Path, *, mode: str, scratch: Path) -> Manifest:
    """``load_manifest`` for a run of ``mode``. The classifier directory's ``canary_ids.json`` names
    **gate** members, so the development manifest cannot be loaded beside it (``manifest_canary_
    id_unknown``); a development run has no canary limb, and loads with an empty canary list."""
    if mode != "dev":
        return load_manifest(path)
    scratch.mkdir(parents=True, exist_ok=True)
    empty = scratch / "no_canary_ids.json"
    if not empty.exists():
        empty.write_text(
            json.dumps({"schema": CANARY_SCHEMA, "canary_member_ids": []}), encoding="utf-8"
        )
    return load_manifest(path, canary_ids=empty)


def host_layer_overrides(
    *, tag: str, digest: str, embedding_digest: str, data_dir: Path
) -> dict[str, Any]:
    """The dotted overrides that turn the plan base layer into the host test layer: the bare-host
    profile, a host data directory, the classifier tag with its pin, and the embedding pin."""
    for value in (digest, embedding_digest):
        if _HEX64.fullmatch(value) is None:
            raise RunnerRefused("pt10_digest_invalid")
    return {
        "deployment.profile": "bare_host",
        "deployment.data_dir": str(data_dir),
        "models.classifier.tag": tag,
        "models.classifier.digest": f"sha256:{digest}",
        "models.embedding.digest": f"sha256:{embedding_digest}",
    }


@dataclass
class HostRun:
    """One model's run and what it needs closed afterwards."""

    run: Pt10Run
    sinks: M1SinkSet
    streams: Callable[[], Sequence[BytesSink]]
    manifest: Manifest
    observer: ReadOnlyObserver
    close: Callable[[], Awaitable[None]]


def _embedding_digest(observer: ReadOnlyObserver, tag: str) -> str:
    found = [t for t in observer.tags() if t.name == tag]
    if len(found) != 1 or found[0].digest is None:
        raise RunnerRefused("embedding_tag_not_listed", tag)
    return found[0].digest


class NotApplicableSinkSet(M1SinkSet):
    """An M1 sink set that records which required kinds this run's execution shape cannot
    produce (the S-65a void, route (b)).

    The declaration is made **at construction** from a fact of the shape -- the bare-host profile
    launches no process and starts no container (see ``HOST_ONLY_NOT_APPLICABLE``) -- never from
    the scan's convenience, and it never becomes a universal escape:

    * a full scan refuses (``coverage_incomplete``, the enumerator's own check) unless every kind
      missing from the members is exactly a declared kind, so a producible kind the scan lacks
      still fails (a container path omitting ``container_log`` raises);
    * a declared kind that in fact has a member contradicts the shape and refuses
      (``not_applicable_kind_present``), at construction and again at scan time;
    * ``with_streams`` carries the declaration over, so the set the canary limb scans stays
      scoped to the shape that built it;
    * the report still lists the declared kinds under ``missing_kinds`` (and the scan refuses to
      claim coverage it lacks): they are recorded as not applicable to this shape, not as seen.
    """

    def __init__(self, inner: SinkSet, not_applicable: Sequence[str]) -> None:
        super().__init__(inner)
        declared = tuple(not_applicable)
        unknown = sorted(set(declared) - set(REQUIRED_KINDS))
        if unknown:
            raise ValueError(f"not_applicable_kind_unknown: {', '.join(unknown)}")
        present = sorted(self._kinds() & set(declared))
        if present:
            raise ValueError(f"not_applicable_kind_present: {', '.join(present)}")
        self._declared = declared

    def _kinds(self) -> set[str]:
        return {m.kind for m in self._inner.trees} | {m.kind for m in self._inner.streams}

    @property
    def not_applicable(self) -> tuple[str, ...]:
        return self._declared

    @classmethod
    def for_run(
        cls,
        data_dir: Path,
        *,
        staging: Path,
        recordings: Path,
        receiver: Path,
        harness_records: Path | None = None,
        streams: Sequence[BytesSink] = (),
        not_applicable: Sequence[str] = (),
    ) -> NotApplicableSinkSet:
        """``M1SinkSet.for_run`` wrapped with the execution shape's not-applicable declaration."""
        return cls(
            M1SinkSet.for_run(
                data_dir,
                staging=staging,
                recordings=recordings,
                receiver=receiver,
                harness_records=harness_records,
                streams=streams,
            )._inner,
            not_applicable,
        )

    def with_streams(self, streams: Sequence[BytesSink]) -> NotApplicableSinkSet:
        return NotApplicableSinkSet(self._inner.with_streams(streams), self._declared)

    def scan(
        self, before: SinkSnapshot, canaries: CanarySet, *, partial: bool = False
    ) -> SinkReport:
        missing = self.missing_kinds()
        unexpected = tuple(k for k in missing if k not in self._declared)
        if unexpected:
            raise ValueError(f"coverage_incomplete: {', '.join(unexpected)}")
        materialised = sorted(self._kinds() & set(self._declared))
        if materialised:
            raise ValueError(f"not_applicable_kind_present: {', '.join(materialised)}")
        return self._inner.scan(before, canaries, partial=partial or bool(missing))


async def open_model_run(
    h: Any,
    inputs: RunInputs,
    tag: str,
    *,
    mode: str,
    manifest_path: Path,
    out_dir: Path,
    run_id: str,
    endpoint: str = DAEMON_ENDPOINT,
    show_tags: Sequence[str] = (),
) -> HostRun:
    """Assemble ``tag``'s run over ``manifest_path``. ``h`` is the case's ``LiveHarness``; the
    caller keeps ``h.session.scope()`` open for the whole run (the product call needs a run)."""
    from proving.cases.runner.legs_pt1 import open_engine  # noqa: PLC0415 - M0 helper, lazily

    if tag not in MODEL_PINS:
        raise RunnerRefused("pt10_model_unpinned", tag)
    session: ProvingSession = h.session
    manifest = load_manifest_for(manifest_path, mode=mode, scratch=out_dir / "scratch")
    requests = MemberRequests(MemberTexts.bind(manifest))
    observer = ReadOnlyObserver(endpoint, show_tags=sorted({tag, inputs.embedding_tag, *show_tags}))
    digest = MODEL_PINS[tag]
    base, _ = fill_base({})
    layer_path = write_layer(
        with_overrides(
            base,
            host_layer_overrides(
                tag=tag,
                digest=digest,
                embedding_digest=_embedding_digest(observer, inputs.embedding_tag),
                data_dir=Path(h.staging) / "pt10-data" / run_id,
            ),
        ),
        Path(h.staging) / "layers" / f"pt10-{run_id}.toml",
    )
    ctx = LegContext(session=session, args={}, layer=layer_path)
    environ = {**session.canary.as_environment(), "MARTES_OLLAMA_URL": endpoint}
    engine = await open_engine(ctx, name="engine", environ=environ)
    fixture = package_fixture_manifest().load(WARMUP_FIXTURE)

    async def warmup() -> None:
        await engine.client.embed([fixture])

    keep_alive = engine.config.snapshot.value("daemon.keep_alive")
    settings = Settings(
        keep_alive_seconds=duration_seconds(str(keep_alive)),
        embedding_tag=inputs.embedding_tag,
        configs=inputs.model(tag).configs,
    )
    receiver = Path(h.staging) / "receiver"
    receiver.mkdir(parents=True, exist_ok=True)
    # The bare-host shape launches no process and starts no container, so the two BytesSink kinds
    # cannot exist here: declare them not applicable at construction (S-65a route (b)) instead of
    # leaving the canary limb's full scan to fail on kinds this path cannot produce.
    sinks = NotApplicableSinkSet.for_run(
        ctx.scratch / "engine",
        staging=Path(h.staging),
        recordings=MARTES_ROOT / "tests" / "recordings",
        receiver=receiver,
        harness_records=out_dir,
        not_applicable=HOST_ONLY_NOT_APPLICABLE,
    )
    run = Pt10Run(
        run_id=run_id,
        mode="dev" if mode == "dev" else "gate",
        manifest=manifest,
        requests=requests,
        caller=engine.client,
        observer=observer,
        pin=ModelPin(tag, digest),
        out_dir=out_dir,
        settings=settings,
        embedding_warmup=warmup,
    )
    run.record_event(
        "note", run_id=run.run_id, name="sinks_not_applicable", value=_NOT_APPLICABLE_NOTE
    )

    async def close() -> None:
        run.close()
        await engine.client.aclose()
        engine.database.close()

    return HostRun(run, sinks, lambda: tuple(h.streams), manifest, observer, close)

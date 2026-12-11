"""S-56: the pin-evidence fetch and the guards that make it a zero-daemon case (S-53a; MF-13).

The fetch runs **inside a keyed ``engine`` one-off** (``docker compose run engine``, C-3 Route
A, the change record) as ``proving.cases.engine.prog_pin_evidence``, shipped as
``python -c <source>`` so the engine image is not rebuilt. The container-side composition it
re-expresses is kept here as the offline-tested reference (``fetch_pin_evidence``): Materials
Project and every listed OPTIMADE provider, through the ``service`` zone, for the 7 pinned
requests' query specs, recording normalised values, retrieval times, database versions and
source URLs. It builds no engine, no ranker and **no daemon transport**, and nothing in its
path makes a ``GET /api/tags``. Three guards hold that, and each *refuses* rather than records:

* ``refuse_daemon_objects`` -- a ``DaemonClient``, ``DaemonZone`` or a transport over one is
  refused (``daemon_transport_refused``) before it is used;
* ``ZeroDaemonGuard`` -- any socket connect to the daemon port is refused
  (``daemon_contact_refused``) and counted, which covers an ``/api/tags`` read (a bootstrap's
  only route to the daemon). The engine program carries a **byte-identical copy** of this class
  (the engine image holds no ``proving`` package); an offline test asserts the two copies and
  both call sites, so the control cannot drift (precondition P2);
* ``refuse_base_site`` -- the host harness's ``base_site()`` (one ``GET /api/tags``) is replaced
  for the case's lifetime by a refusal (``bootstrap_reads_tags_refused``).

The host-side flow runs the fetch program, then a **keyless** test-runner one-off (``relay_body``,
the registered ``legs_prep.pin_evidence`` leg) copies the key-free report from the engine data
volume (``/sinks/data/proving-s56/<run-id>/report.json``, read-only there) into the host staging
tree, where the judge reads it. The engine owns the write side (``/var/lib/martes/proving-s56/
<run-id>/``), its own database, and the daemon counters before/after the fetch; the judge
requires zero.

**B1 (S-56u).** One unplannable spec is *that request's* outcome, never the batch's: a
``EvidenceQueryUnderspecified`` from the product's planner is caught per request and recorded
(``status: "not_plannable"`` with the reason code), so one bad spec no longer kills the six
good requests or the report.

**B2 (S-56u).** The pinned fetch's element anchoring (``pin_preset_elements`` and
``PIN_ANCHOR_ELEMENTS``): the registry presets carry no required element for five pinned
material classes -- or no preset exists at all -- and the product's planner correctly refuses a
spec with none, so the case declares, in its own data, the element each class's fetch is
anchored on. The function and its table ship as a byte-identical copy in the engine program
(the engine image holds no proving package); an offline test asserts the copy.

**B3 (S-56u; S-56v).** A source that publishes no database version is recorded as an explicit
per-source state (``database_version_state``), derived by ``recorded_version_state`` from the
product's own ``database_version`` fact in the source status; and the judge derives the
exemption from the entries' own data (``_version_states``) -- ``not_published`` is honoured
only from an ``ok`` entry that genuinely carries no version, and an entry whose label
disagrees with its own data fails closed, as does a source that publishes a version and loses
it in its rows.

**Amendment 4 (F-6; FU-M1-53).** Availability is recorded, not failed: ``materials_project``
(``REQUIRED_PROVIDER``, the product's own constant) is the one required source and the judge
fails on it alone; every other listed provider is optional and its absence is disclosed
(``providers_unavailable``, provider -> per-request count) -- the disclosure replaces the
failure, nothing is dropped. And the engine one-off's budget is sized from the work
(``pin_evidence_budget``): a conservative allowance at or above the live run's measured
cadence, never the launcher's fixed 600 s default (the budget is threaded through the harness
flow functions into ``_one_off``).

The Materials Project key reaches the engine container only by compose
``env_file`` (the route is a review and security decision, C-3 Route A); the relay holds no
key (N3-6) and the report is key-free by construction (the program's count-only check replaces
any field carrying the key before the file is written). No module here opens a secrets file and
no report records or prints the key. No raw body is stored: rows are the product's normalised
``EvidenceRecord`` fields. The report says where it ran (``EXECUTION_CONTEXT``): the engine
one-off container, truthfully.
"""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from types import TracebackType
from typing import Any, Final

from martes.contracts.query_spec import QuerySpec
from martes.egress import DaemonZone, EgressTransport
from martes.evidence.errors import EvidenceQueryUnderspecified
from martes.evidence.normalize import MP_PROVIDER
from martes.llm import DaemonClient
from martes.obs.counters import counters_delta, counters_snapshot
from martes.state import Database
from martes.state.evidence_schema import ensure_evidence_schema, read_evidence_for_run
from martes.state.runs import RunStart, start_run
from proving.cases.outcome import CaseOutcome
from proving.cases.pt10.judge import slug
from proving.runner.budget import LegBudget
from proving.runner.errors import RunnerRefused

__all__ = [
    "DAEMON_COUNTERS",
    "EXECUTION_CONTEXT",
    "NOT_PUBLISHED_VERSION_STATE",
    "PIN_ANCHOR_ELEMENTS",
    "PIN_EVIDENCE_SCHEMA",
    "REPORT_NAME",
    "REQUESTS_FILE",
    "REQUIRED_PROVIDER",
    "S56_BUDGET_MARGIN_S",
    "S56_BUDGET_PER_REQUEST_S",
    "S56_MEASURED_MAX_PER_REQUEST_S",
    "S56_MEASURED_MEAN_PER_REQUEST_S",
    "SINK_REPORT_ROOT",
    "TAGS_PATH",
    "ZeroDaemonGuard",
    "collect_evidence",
    "daemon_zone_total",
    "fetch_pin_evidence",
    "judge_pin_evidence",
    "load_pinned_specs",
    "pin_evidence_budget",
    "pin_preset_elements",
    "recorded_version_state",
    "refuse_base_site",
    "refuse_daemon_objects",
    "relay_body",
    "spec_payload",
]

PIN_EVIDENCE_SCHEMA: Final = "martes.pin_evidence/1"
TAGS_PATH: Final = "/api/tags"
DAEMON_PORT: Final = 11434
EXECUTION_CONTEXT: Final = "engine_one_off_container"
"""C-3 Route A (the change record): the fetch runs as a keyed ``docker compose run engine``
one-off. No engine *service* is started and no ranker runs; the judge fails on any other
value."""
DAEMON_COUNTERS: Final = ("egress_daemon_admitted_count", "egress_daemon_responses_count")
_EVIDENCE_FIELDS: Final = (
    "evidence_id",
    "kind",
    "provider",
    "source_record_id",
    "formula",
    "space_group",
    "property",
    "value",
    "unit",
    "database_version",
    "source_url",
    "retrieved_at",
    "content_hash",
)
_RUN_START_TS: Final = "2026-01-01T00:00:00.000Z"
_NO_HASH: Final = "0" * 64
_NO_KEY_ID: Final = "0" * 16

REQUESTS_FILE: Final = Path("evals") / "c26_v1" / "products" / "requests.json"
SINK_REPORT_ROOT: Final = Path("/sinks/data") / "proving-s56"
"""The engine data volume from the test-runner's read-only bind: where the engine program's
report lands for the relay to copy."""
REPORT_NAME: Final = "report.json"
RUN_ID_SHAPE: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}", re.ASCII)
"""The run scope of the report path, here and in the engine program: the same shape the runner
validates for a launcher ``run_id``, so the path can never traverse."""

PIN_ANCHOR_ELEMENTS: Final = {
    "wide_gap_semiconductor": ("N",),
    "structural_alloy": ("Al",),
    "photovoltaic_absorber": ("Se",),
    "transparent_conductor": ("Zn",),
    "refractory": ("W",),
}
"""B2 (S-56u): the element anchor each pinned material class's fetch carries, in the case's own
data -- the registry presets supply no required element for these five classes (none exists at
all for three of them), and the product's planner correctly refuses a spec with none. The
anchors are the class's canonical chemistry: nitride wide-gap semiconductors (GaN, AlN, Si3N4);
light Al-based structural alloys; chalcogenide photovoltaic absorbers (CIGSe, kesterites,
Sb2Se3); ZnO-based transparent conductors; W-based refractory materials. A value-equality test
asserts the engine program's copy."""

NOT_PUBLISHED_VERSION_STATE: Final = "not_published"
"""B3 (S-56u): the recorded ``database_version_state`` of a source that publishes no database
version (the OPTIMADE path carries none through the product); its rows are not value gaps. A
value-equality test asserts the engine program's copy."""

REQUIRED_PROVIDER: Final = MP_PROVIDER
"""Amendment 4 § 1 (F-6): the one provider whose absence invalidates the evidence. It is the
product's own ``martes.evidence.normalize.MP_PROVIDER`` -- imported, never copied -- so a
provider rename in the product cannot desynchronise the judge. The judge fails
``source_unavailable_<provider>`` on an entry of this provider only; every other listed
provider is optional, its absence recorded (``providers_unavailable``), never a failure."""

S56_MEASURED_MEAN_PER_REQUEST_S: Final = 121.0
"""FU-M1-53: the live S-56 run's measured cadence over the three fully-bounded requests
(``S-56_live_run_20261130T152213Z.md`` § 4; the maximum observed was 140.7 s)."""

S56_MEASURED_MAX_PER_REQUEST_S: Final = 140.7
"""FU-M1-53: the slowest fully-bounded request of the same run (ud1, 140.7 s)."""

S56_BUDGET_PER_REQUEST_S: Final = 180.0
"""The conservative per-request allowance the engine one-off's budget is sized from: above the
measured mean (121.0 s) and the measured maximum (140.7 s), whose per-request cost is
dominated by the two degraded optional providers' 30 s timeouts. A case value, not a product
constant."""

S56_BUDGET_MARGIN_S: Final = 120.0
"""Amendment 4 § 2: the framework margin atop the sized per-request work (the same one the
``LegBudget`` defaults carry); it covers the container start and the report write."""


def pin_evidence_budget(request_count: int) -> LegBudget:
    """Amendment 4 § 2 (FU-M1-53): the keyed engine one-off's budget, sized from the work --
    ``1 x <request_count> x 180.0 s/request + 120.0 s margin`` (for the seven pinned requests,
    1 x 7 x 180.0 + 120.0 = 1380.0 s), with the arithmetic in the ``basis`` string the run
    record prints. 180 s is conservative against the live run's measured cadence: mean
    121.0 s, maximum 140.7 s, per-request cost dominated by the two degraded optional
    providers' 30 s timeouts. The launcher's fixed 600 s default killed that run with two of
    the seven requests unstarted (the batch needed ~850 s). The budget is never unbounded: a
    budget that is exceeded is still a clean timeout with its own recorded failure class."""
    return LegBudget(
        calls=1,
        requests_per_call=request_count,
        per_request_s=S56_BUDGET_PER_REQUEST_S,
        margin_s=S56_BUDGET_MARGIN_S,
        basis=(
            f"s56.1x{request_count}x{S56_BUDGET_PER_REQUEST_S}s+{S56_BUDGET_MARGIN_S}s"
            f".from.measured.mean={S56_MEASURED_MEAN_PER_REQUEST_S}s"
        ),
    )


def pin_preset_elements(spec: QuerySpec) -> tuple[str, ...]:
    """The pinned fetch's ``preset_required_elements`` for one spec: the registry preset's
    required elements plus the case's own declared anchor elements for the spec's material class
    (``PIN_ANCHOR_ELEMENTS``). A byte-identical copy of this function ships in
    ``proving.cases.engine.prog_pin_evidence`` (the engine image holds no proving package); an
    offline test asserts the copy, so the live fetch is anchored exactly like the census."""
    from martes.orchestrate.settings import resolve_preset  # noqa: PLC0415
    from martes.registry import package_registry  # noqa: PLC0415

    registry = package_registry()
    preset_id = resolve_preset(spec, None, registry)
    preset = None if preset_id is None else registry.get_preset(preset_id)
    from_preset = () if preset is None else tuple(preset.required_elements)
    from_anchor = PIN_ANCHOR_ELEMENTS.get(spec.material_class, ())
    return tuple(sorted({*from_preset, *from_anchor}))


def recorded_version_state(source: Any) -> str:
    """The ``database_version_state`` recorded for one product source status: derived from the
    product's own ``database_version`` fact in that status, never chosen here --
    ``NOT_PUBLISHED_VERSION_STATE`` exactly when the status carries no version. A byte-identical
    copy of this function ships in ``proving.cases.engine.prog_pin_evidence`` (the engine image
    holds no proving package); an offline test asserts the copy and a behavioural test executes
    the engine copy, so the live report's labels and the judge's reading of them agree."""
    return NOT_PUBLISHED_VERSION_STATE if source.database_version is None else "published"


# ------------------------------------------------------------------ the three refusals


def refuse_daemon_objects(*objects: object) -> None:
    """Refuse a daemon client, zone or transport over a daemon zone."""
    for obj in objects:
        if isinstance(obj, DaemonClient | DaemonZone):
            raise RunnerRefused("daemon_transport_refused", type(obj).__name__)
        if isinstance(obj, EgressTransport) and isinstance(getattr(obj, "zone", None), DaemonZone):
            raise RunnerRefused("daemon_transport_refused", type(obj).__name__)


def _port_of(address: object) -> int | None:
    if isinstance(address, tuple) and len(address) >= 2 and isinstance(address[1], int):
        return address[1]
    return None


class ZeroDaemonGuard(AbstractContextManager["ZeroDaemonGuard"]):
    """While active, a socket connect to the daemon port raises ``daemon_contact_refused``.

    Every refused attempt is counted in ``refused`` (a count, never an address). The guard covers
    ``connect`` and ``connect_ex``, which is where an ``/api/tags`` read would have to go. It
    wraps ``socket.socket`` only for its lifetime and restores it on exit."""

    def __init__(self, port: int = DAEMON_PORT) -> None:
        self.port = port
        self.refused = 0
        self._connect: Callable[..., Any] | None = None
        self._connect_ex: Callable[..., Any] | None = None

    def __enter__(self) -> ZeroDaemonGuard:
        self._connect = socket.socket.connect
        self._connect_ex = socket.socket.connect_ex
        guard = self

        def connect(sock: socket.socket, address: Any) -> Any:
            if _port_of(address) == guard.port:
                guard.refused += 1
                raise RunnerRefused("daemon_contact_refused")
            assert guard._connect is not None
            return guard._connect(sock, address)

        def connect_ex(sock: socket.socket, address: Any) -> Any:
            if _port_of(address) == guard.port:
                guard.refused += 1
                raise RunnerRefused("daemon_contact_refused")
            assert guard._connect_ex is not None
            return guard._connect_ex(sock, address)

        socket.socket.connect = connect  # type: ignore[method-assign,assignment]
        socket.socket.connect_ex = connect_ex  # type: ignore[method-assign,assignment]
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._connect is not None:
            socket.socket.connect = self._connect  # type: ignore[method-assign]
        if self._connect_ex is not None:
            socket.socket.connect_ex = self._connect_ex  # type: ignore[method-assign]
        self._connect = self._connect_ex = None


def refuse_base_site(harness: Any) -> None:
    """Replace ``harness.base_site`` by a refusal: it reads ``GET /api/tags`` (its bootstrap).

    ``LiveHarness.layer`` calls ``base_site``, so a case that used ``h.layer`` would read the
    daemon. This case builds its layer from the plan defaults instead (``fill_base`` and
    ``bootstrap_of``), and any call to either method raises ``bootstrap_reads_tags_refused``."""

    def refused(*_args: object, **_kwargs: object) -> Any:
        raise RunnerRefused("bootstrap_reads_tags_refused")

    harness.base_site = refused


# ------------------------------------------------------------------ the fetch


def load_pinned_specs(path: Path) -> list[tuple[str, QuerySpec]]:
    """The pinned requests' ``(request_key, QuerySpec)`` from ``products/requests.json``.

    The file also lists member ids and text hashes; only the structured ``query_spec`` of each
    request is read here. No request text exists in the file, and none is read or kept."""
    document = json.loads(path.read_text(encoding="utf-8"))
    out: list[tuple[str, QuerySpec]] = []
    for request in document["requests"]:
        spec = QuerySpec.model_validate_json(json.dumps(request["query_spec"]))
        out.append((str(request["request_key"]), spec))
    return out


def _rows(database: Database, run_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for stored in read_evidence_for_run(database, run_id):
        data = stored.record.model_dump(mode="json")
        out.append({name: data.get(name) for name in _EVIDENCE_FIELDS})
    return out


async def collect_evidence(
    fetcher: Any,
    database: Database,
    specs: Sequence[tuple[str, QuerySpec]],
    *,
    run_prefix: str,
    preset_elements: Callable[[QuerySpec], Sequence[str]] = lambda _spec: (),
) -> dict[str, Any]:
    """Fetch each spec with ``fetcher`` into ``database`` and read the rows back as data.

    B1 (S-56u): an ``EvidenceQueryUnderspecified`` from the product's planner is *that request's*
    outcome, not the batch's -- the request is recorded ``not_plannable`` with the product's own
    reason code and the fetch continues. B3: every source entry records its
    ``database_version_state``, derived by ``recorded_version_state`` from the product's own
    fact, so the judge can tell a source that publishes no version from one that loses one."""
    ensure_evidence_schema(database)
    refuse_daemon_objects(fetcher)
    requests: dict[str, Any] = {}
    for index, (key, spec) in enumerate(specs):
        run_id = f"{run_prefix}{index}"
        start_run(
            database,
            RunStart(
                run_id=run_id,
                mode="triage",
                started_at=_RUN_START_TS,
                request_byte_length=0,
                request_keyed_hash=_NO_HASH,
                key_id=_NO_KEY_ID,
            ),
        )
        try:
            outcome = await fetcher.fetch(
                spec,
                run_id=run_id,
                database=database,
                preset_required_elements=tuple(preset_elements(spec)),
            )
        except EvidenceQueryUnderspecified as error:
            requests[key] = {
                "status": "not_plannable",
                "reason_code": error.reason_code,
                "sources": [],
                "evidence": [],
            }
            continue
        requests[key] = {
            "sources": [
                {
                    "provider": s.provider,
                    "status": s.status,
                    "reason_code": s.reason_code,
                    "database_version": s.database_version,
                    "database_version_state": recorded_version_state(s),
                    "record_count": s.record_count,
                    "truncated": s.truncated,
                }
                for s in outcome.sources
            ],
            "evidence": _rows(database, run_id),
        }
    return requests


def daemon_zone_total(before: Mapping[str, Any], after: Mapping[str, Any]) -> int:
    """The daemon-zone counter growth between two ``counters_snapshot`` values: every
    ``egress_daemon_*`` series, and every denial whose zone is ``daemon``."""
    delta = counters_delta(before, after)  # type: ignore[arg-type]
    total = sum(sum(delta.get(name, {}).values()) for name in DAEMON_COUNTERS)
    for labels, value in delta.get("egress_denied_count", {}).items():
        if ("zone", "daemon") in labels:
            total += value
    return total


async def fetch_pin_evidence(
    fetcher: Any,
    database: Database,
    specs: Sequence[tuple[str, QuerySpec]],
    *,
    run_prefix: str,
    preset_elements: Callable[[QuerySpec], Sequence[str]],
    daemon_port: int = DAEMON_PORT,
) -> dict[str, Any]:
    """The offline-tested reference composition of the S-56 fetch (re-expressed, guard and all,
    in the engine program ``prog_pin_evidence``, C-3 Route A): fetch under ``ZeroDaemonGuard``,
    then report the counters."""
    refuse_daemon_objects(fetcher)
    before = counters_snapshot()
    with ZeroDaemonGuard(daemon_port) as guard:
        requests = await collect_evidence(
            fetcher, database, specs, run_prefix=run_prefix, preset_elements=preset_elements
        )
    return {
        "schema": PIN_EVIDENCE_SCHEMA,
        "context": EXECUTION_CONTEXT,
        "requests": requests,
        "daemon_zone_total": daemon_zone_total(before, counters_snapshot()),
        "daemon_contact_refused": guard.refused,
        "tags_reads_logged": 0,
        "raw_bodies_stored": 0,
    }


def spec_payload(specs: Sequence[tuple[str, QuerySpec]]) -> bytes:
    """The pinned requests' structural material for the engine program, on its stdin.

    Only ``request_key`` and ``query_spec`` go over the pipe: no member id, no text hash, and
    no text exists in or near this document. The program refuses a request object carrying any
    other key."""
    document = {
        "requests": [
            {"request_key": key, "query_spec": spec.model_dump(mode="json")} for key, spec in specs
        ]
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def relay_body(ctx: Any) -> dict[str, Any]:
    """The S-56 relay leg: copy the engine program's key-free report into the staging tree.

    The leg runs in a **keyless** test-runner one-off (N3-6: the test-runner never receives the
    secrets file). It reads ``/sinks/data/proving-s56/<run-id>/report.json`` -- the engine data
    volume from its read-only bind, under a run-scoped path -- and returns the report as its
    own report, so the host-side judge reads the engine's write. The run scope must match the
    leg's own run id, be of the runner's run-id shape (so the path can never traverse), and the
    file must already carry the S-56 schema. A report holding a credential or a canary is
    replaced by the refusal report before the staging file is written (the dispatcher's own
    check). No member text can be in the file by construction: the engine program reads the
    pinned requests' ``query_spec`` fields only."""
    run_id = ctx.arg("run_id")
    if not isinstance(run_id, str) or RUN_ID_SHAPE.fullmatch(run_id) is None:
        raise RunnerRefused("relay_run_id_invalid")
    if run_id != ctx.run_id:
        raise RunnerRefused("relay_run_id_mismatch")
    path = SINK_REPORT_ROOT / run_id / REPORT_NAME
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RunnerRefused("relay_report_unreadable") from None
    if not isinstance(report, dict) or report.get("schema") != PIN_EVIDENCE_SCHEMA:
        raise RunnerRefused("relay_report_invalid")
    return report


# ------------------------------------------------------------------ the judge


def _version_states(sources: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """The version exemption a request body's own data supports (S-56v, F-1): derived from each
    ``ok`` entry's ``database_version`` -- never from its self-asserted label alone. A provider
    is exempt only while one of its ``ok`` entries carries no version *and* labels itself
    ``not_published``; a single ``ok`` entry with a version removes the exemption, whatever
    order the entries arrive in and whatever the labels say, so a duplicated provider and an
    entry whose label disagrees with its own data both fail closed."""
    exempt: dict[str, str] = {}
    published: set[str] = set()
    for source in sources:
        if source.get("status") != "ok":
            continue
        provider = str(source.get("provider"))
        if source.get("database_version") is not None:
            published.add(provider)
            continue
        if source.get("database_version_state") != NOT_PUBLISHED_VERSION_STATE:
            continue
        exempt[provider] = NOT_PUBLISHED_VERSION_STATE
    for provider in published:
        exempt.pop(provider, None)
    return exempt


def _value_gaps(rows: Iterable[Mapping[str, Any]], *, version_states: Mapping[str, str]) -> int:
    """B3 (S-56u; S-56v): a row missing a database version is a gap unless its provider's own
    ``ok`` source entries derive the exemption (``_version_states``) -- a source that publishes
    no version is not a missing-value fault. The derivation is from the entry's own data, and
    anything else still fails: a source whose entry reports a version, a label that disagrees
    with the data, a entry not ``ok``, or a provider the map never names."""
    gaps = 0
    for row in rows:
        if not (row.get("provider") and row.get("retrieved_at") and row.get("source_url")):
            gaps += 1
            continue
        if not row.get("database_version"):
            if version_states.get(str(row.get("provider"))) != NOT_PUBLISHED_VERSION_STATE:
                gaps += 1
    return gaps


def judge_pin_evidence(
    case_id: str, report: Mapping[str, Any] | None, *, expected_requests: int
) -> CaseOutcome:
    """The S-56 judge (the criterion's checkable parts; the credential scan of the run record is the
    review's closing step and is not a property of this report).

    Amendment 4 § 1 (F-6): availability is recorded, not failed. ``REQUIRED_PROVIDER``
    (``materials_project``) alone is required -- an entry of it that is not ``ok`` fails
    ``source_unavailable_materials_project``, unchanged. Every other listed provider is
    optional: an entry that is not ``ok`` fails nothing, and is disclosed instead -- the
    request's own ``sources`` entry keeps it and the outcome's ``providers_unavailable``
    measure (provider -> per-request count) names it, so the run record can carry it. Rows of
    every ``ok`` provider, optional ones included, are judged exactly as before
    (``value_without_source_time_or_version`` and the ``not_published`` derivation)."""
    if report is None or report.get("schema") != PIN_EVIDENCE_SCHEMA:
        return CaseOutcome.judged(case_id, calls=(), failures=("pin_evidence_report_missing",))
    failures: list[str] = []
    unavailable: dict[str, int] = {}
    requests = report.get("requests", {})
    if len(requests) != expected_requests:
        failures.append("pinned_request_count_mismatch")
    rows = 0
    gaps = 0
    providers: set[str] = set()
    for key, body in sorted(requests.items()):
        evidence = body.get("evidence", [])
        rows += len(evidence)
        gaps += _value_gaps(evidence, version_states=_version_states(body.get("sources", [])))
        if not evidence:
            failures.append(f"no_evidence_{slug(key).replace('-', '_')}")
        for source in body.get("sources", []):
            provider = str(source.get("provider"))
            providers.add(provider)
            if source.get("status") != "ok":
                if provider == REQUIRED_PROVIDER:
                    failures.append(f"source_unavailable_{slug(provider).replace('-', '_')}")
                else:
                    unavailable[provider] = unavailable.get(provider, 0) + 1
    if gaps:
        failures.append("value_without_source_time_or_version")
    if report.get("daemon_zone_total") != 0:
        failures.append("daemon_zone_counter_not_zero")
    if report.get("daemon_contact_refused") != 0:
        failures.append("daemon_contact_attempted")
    if report.get("tags_reads_logged") != 0:
        failures.append("tags_read_logged")
    if report.get("raw_bodies_stored") != 0:
        failures.append("raw_body_stored")
    if report.get("context") != EXECUTION_CONTEXT:
        failures.append("execution_context_not_stated")
    measures: dict[str, Any] = {
        "pinned_requests": len(requests),
        "evidence_rows": rows,
        "rows_missing_source_time_or_version": gaps,
        "providers": sorted(providers),
        "providers_unavailable": dict(sorted(unavailable.items())),
        "daemon_zone_total": report.get("daemon_zone_total"),
        "execution_context": str(report.get("context")),
        "tags_reads_logged": report.get("tags_reads_logged"),
        "raw_bodies_stored": report.get("raw_bodies_stored"),
    }
    calls = tuple(sorted(f"service:{p}" for p in providers)) if rows else ()
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)

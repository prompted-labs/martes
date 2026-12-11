"""``martes doctor``: real dependency checks and the install report (design C-25; plan S-14; DoD 6).

Every line is a ``martes.result/1`` record written through ``martes.obs.emit_result``; nothing
prints (a recorded change, item 4). A record is either a **check** (``record=check``, with
``check``, ``status`` and, on failure, the named error) or a report line (``record=<name>``).

Every check runs through the product's own component for it; none has a switch, a default
answer or a success path of its own:

* ``store`` -- C-22: the data directory (``prepare_data_directory``), the engine lock, the SQLite
  database and a full keyed verify of the audit table, under the audit key from
  ``audit.key_file`` (generated on first use). Doctor holds the engine lock, as every engine
  process that writes state does;
* ``daemon`` and ``daemon_listen`` -- C-06 ``DaemonClient.start``: endpoint check and pinning,
  the bare-host listen check, the version record, the startup role-class check;
* ``role`` -- the daemon's model list read through the client: each role's tag, remote fields and
  digest, and the local-role identity rules of ``martes.llm.identity``;
* ``role_call`` -- one minimal live call to each cloud role through ``DaemonClient.chat`` under a
  ``StructuredInputPass`` over one shipped fixture (B-2). No text is printed or kept;
* ``materials_project`` and ``optimade`` -- the C-04 ``service`` zone clients;
* ``policy_hash`` -- the effective and package-only policy hashes from C-01: the package part
  must match and the hashes may differ only by validated site additions (CP-D0 N-3; see
  ``_policy_hash``);
* ``egress_policy`` -- the C-04 policy every transport here takes (``cli.compose``: package plus
  validated site additions) holds every package and site-added refused range.

A check that cannot run is reported as ``status=not_run`` with its ``reason_code``; it is never
reported as passed. ``not_run`` never fails doctor by itself: it always follows a failed check
(a dependency of it failed) or a structural reason (for example, the host-side listen check in the
container profile). Report lines (versions, log locations, export status, leftover test tags, the
classifier line) are information, not checks.

The exit code is 0 when no check failed, otherwise the exit code of the **first failed check** in
report order (``martes.cli.exit_codes``): a dependency, credential or absent-tag failure is 3.
That includes every egress error of a Materials Project or OPTIMADE probe, named by its error and
reason code: a refusal (a redirect, a denial, an invalid policy), a 429, an auth failure, an
unavailable service. The exit table names most of them (S-48 re-mapped the M0 exit-70 classes,
FU-M0-34) and falls through to 70 for the rest (the ``EgressError`` base, any other subclass);
``_dependency_code`` makes every egress error 3 here, and nothing else: a non-egress error in a
probe keeps the table's own code, 70 for an unnamed one (FU-M0-44).

Report lines added at M1 (S-48, S-48r), all information: ``bind_check`` (the A9 value: observed
on the bare host, ``not_observed_by_engine`` in the container profile), ``audit_key`` (whether
the key file exists, a flag and nothing else), ``classifier`` (tag and digest against the pin),
and ``alerts`` with one ``alert`` line per M1 alert over the stored window (C-23). For DoD 9
the last boot's startup probe is read from its durable artifact (round-3 section 5.5): the
``startup_probe`` line names the recorded boot and its derived keys, and one
``startup_probe_step`` line per step carries the four results -- a step's closed result, its
``duration_ms`` when it ran (step 4's is the cold-start signal) and its reason code on a
failure. When the artifact is absent (or unreadable, or outside the recorded schema --
``read_last`` answers ``None`` for all three) one line says ``not_recorded``. It never runs the
probe and it never exits 6 for it: the line is information, never a check. A tag the startup
role check finds absent fails on the ``role`` row, not on ``daemon`` (FU-M0-63). For the open
vocabulary (V11) one ``vocabulary`` report line carries the latest publication's four persisted
vocabulary numbers, the keyed ``term_mapping`` log head and the ``paper_vocabulary`` audit row's
digest re-read by key; it is information, never a check, and when no publication has been
recorded -- or the ``publications`` table is still at a predecessor shape (v1/v2, a data
directory from before the V2 rebuild) whose columns this build no longer selects -- it says
``not_recorded`` and nothing else. It never migrates that schema; it reports what it can.

``--strict`` is the one option. A ``degraded`` line (below) is then a failure: exit 3.

``degraded`` is a check outcome of its own, distinct from ``ok`` and ``failed`` (G2 plan
amendment 4 item 5 (b); ``S-18_S-26_ruling.md`` sections 2.2 and 2.3; ``S-26_egress_ruling.md``).
It exists for one probe only: an OPTIMADE provider's ``/v1/info``, run through
``OptimadeClient.probe``. The egress layer's ``info_probe_degraded`` decides, from closed codes
on the error and never from message text: this service's own ``egress_timeout`` while awaiting
the response or reading the body, on a verified TLS session, with no redirect; or its own 5xx
with no redirect proven. The line prints the provider, ``degraded``, the reason code and, for a
timeout, the phase (``error.timeout_phase``); the summary counts it. A degraded line alone does
not set exit 3 (``--strict`` does). Every other fault stays failed, exit 3: DNS, connect, TLS,
refused, redirect, denial, 401/403, 429, shape, and a timeout in any other phase. No other check
is ever degraded. Every egress timeout on the probe, degraded or failed, records its phase as a
code.

Reads none of the daemon's files and none of the logs it names. It removes nothing: leftover test
tags are derived from the daemon's own model list and only reported.
"""

from __future__ import annotations

import asyncio
import platform
import re
import secrets
import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from types import MappingProxyType
from typing import Final

from martes.audit import (
    AuditKey,
    AuditKeyMissing,
    AuditKeyUnreadable,
    AuditWriter,
    read_key_file,
    read_rows,
)
from martes.cli.alerts import summary_rows
from martes.cli.compose import (
    REFUSED_MEMBER,
    effective_egress_policy,
    missing_refused_ranges,
    site_extension_fields,
)
from martes.cli.exit_codes import ExitCode, exit_code_for, monitoring_class
from martes.config import PROTECTED, ConfigError, ConfigInvalid, ConfigLocked, LoadedConfig
from martes.config.protected import policy_hash, read_package_policy
from martes.egress import (
    DependencyAuthFailed,
    DependencyUnavailable,
    EgressError,
    EgressPolicy,
    MaterialsProjectClient,
    OptimadeClient,
    info_probe_degraded,
)
from martes.egress.services import MP_SERVICE_ID
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import (
    DaemonClient,
    ModelUnavailable,
    RoleBinding,
    StructuredInputPass,
    build_registry,
)
from martes.llm.identity import TagEntry, TagsUnreadable, check_local_entry, find_entry
from martes.mapping.log import mapping_log_head
from martes.obs import emit_result, get_logger, log_file_path, new_event_loop, run_scope
from martes.obs.results import ResultValue
from martes.obs.schema import send_decision
from martes.obs.startup_probe import read_last
from martes.orchestrate.bind import check_daemon_bind
from martes.orchestrate.compose import OPTIMADE_BASES, optimade_providers
from martes.orchestrate.settings import DEFAULT_PORT
from martes.state import (
    Database,
    acquire_engine_lock,
    prepare_data_directory,
    read_publications,
    read_vocabulary_stats,
)

__all__ = ["COMMAND", "MILESTONE", "OPTIONS", "run"]

COMMAND: Final = "doctor"
MILESTONE: Final = "M0"
_COMPONENT: Final = "martes.cli"

_MAX_TEXT: Final = 240
_MAX_LEFTOVER_NAMES: Final = 16
_SNAKE: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_SERVICE: Final = re.compile(r"[a-z][a-z0-9-]{0,63}")
_LEFTOVER_TAG: Final = re.compile(r"martes-test-[0-9a-z]{1,64}-[0-9a-f]+(:latest)?", re.ASCII)
_TAG_ABSENT: Final = "tag_absent"
_CREDENTIAL_ABSENT: Final = "credential_absent"
_STRICT: Final = "--strict"
OPTIONS: Final = (_STRICT,)
_EGRESS_TIMEOUT: Final = "egress_timeout"
_MP_VARIABLE: Final = "MARTES_MP_KEY"
_EXPORT_VARIABLE: Final = "LOGFIRE_TOKEN"

# Distributions whose versions doctor prints: the package, Pydantic AI, the harness and the SDKs
# the product builds on. The key is the result-field suffix (``version_<key>``).
_DISTRIBUTIONS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "martes": "martes",
        "pydantic_ai": "pydantic-ai-slim",
        "pydantic_ai_harness": "pydantic-ai-harness",
        "pydantic": "pydantic",
        "openai_sdk": "openai",
        "httpx2": "httpx2",
        "logfire_sdk": "logfire",
        "opentelemetry_sdk": "opentelemetry-sdk",
        "qdrant_client": "qdrant-client",
        "pyoxigraph": "pyoxigraph",
    }
)

# One OPTIMADE table for the package: ``martes.orchestrate.compose`` owns it and the fetcher reads
# the same object, so ``doctor`` can never probe a base URL the fetcher does not use (F-01, S-60f).
# The private names stay because the doctor tests pin against them.
_OPTIMADE_BASES = OPTIMADE_BASES
_optimade_providers = optimade_providers

_PROFILE_BANNERS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "container": "container profile: the supported path",
        "bare_host": "bare-host profile: development only; container isolation claims do not hold",
    }
)

# (service, compose profile, where its logs are read). Doctor reads none of them.
_CONTAINER_LOGS: Final = (
    ("engine", "default", "docker compose logs engine (json-file driver, size-capped)"),
    ("qdrant", "default", "docker compose logs qdrant (json-file driver, size-capped)"),
    ("otlp-receiver", "proving", "docker compose logs otlp-receiver (json-file driver)"),
    ("test-runner", "proving", "docker compose logs test-runner (json-file driver)"),
)
_DAEMON_LOG: Final = (
    "the server log in the user's Ollama logs directory on macOS; "
    "the ollama unit's journal on Linux"
)


@dataclass(frozen=True)
class _Probe:
    """The minimal live call for one cloud role: an M0 prompt and one shipped fixture for it."""

    prompt_id: str
    fixture_id: str


_PROBES: Final[Mapping[str, _Probe]] = MappingProxyType(
    {
        "martes": _Probe("martes.prompt.query_spec", "contracts.query_spec.01"),
        "ingestion": _Probe("martes.prompt.extraction_profile", "contracts.extraction_profile.01"),
    }
)

_log = get_logger(_COMPONENT)


# ---------------------------------------------------------------------------------- reporting


def _text(value: object, limit: int = _MAX_TEXT) -> str:
    """A short single-line text: control characters become ``?`` and the length is capped."""
    shown = "".join("?" if ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in str(value))
    return shown[:limit]


def _clean(fields: Mapping[str, ResultValue]) -> dict[str, ResultValue]:
    return {k: _text(v) if isinstance(v, str) else v for k, v in fields.items()}


def _error_fields(exc: BaseException, code: int) -> dict[str, ResultValue]:
    """A failure as result fields: the error's name and stable codes, never its message."""
    reason = getattr(exc, "reason_code", None)
    fields: dict[str, ResultValue] = {
        "error_type": type(exc).__name__,
        "reason_code": reason
        if isinstance(reason, str) and _SNAKE.fullmatch(reason)
        else ("check_failed"),
        "exit_code": code,
        "monitoring_class": monitoring_class(code),
    }
    service = getattr(exc, "service", None)
    if isinstance(service, str) and _SERVICE.fullmatch(service):
        fields["service"] = service
    role = getattr(exc, "role", None)
    if isinstance(role, str) and _SNAKE.fullmatch(role):
        fields["error_role"] = role
    setting = getattr(exc, "key", None)
    if isinstance(setting, str):
        fields["setting"] = setting
    return fields


class _Report:
    """Writes the records and tallies the checks. Nothing here prints."""

    def __init__(self, *, strict: bool = False) -> None:
        self.strict = strict
        self.ok = 0
        self.failed = 0
        self.degraded = 0
        self.not_run = 0
        self.exit_code = 0

    def line(self, record: str, fields: Mapping[str, ResultValue]) -> None:
        emit_result(COMMAND, {"record": record, **_clean(fields)})

    def passed(self, check: str, fields: Mapping[str, ResultValue] | None = None) -> None:
        self.ok += 1
        self.line("check", {"check": check, "status": "ok", **(fields or {})})

    def failed_with(
        self,
        check: str,
        exc: BaseException,
        fields: Mapping[str, ResultValue] | None = None,
        *,
        code: int | None = None,
    ) -> None:
        code = exit_code_for(exc) if code is None else code
        self.failed += 1
        if self.exit_code == 0:
            self.exit_code = code
        _log.exception_event("doctor_check_failed", exc, reason_code="check_failed")
        self.line(
            "check",
            {"check": check, "status": "failed", **_error_fields(exc, code), **(fields or {})},
        )

    def degraded_with(
        self, check: str, exc: BaseException, fields: Mapping[str, ResultValue] | None = None
    ) -> None:
        """Report a degraded outcome (see the module docstring); ``--strict`` makes it a failure."""
        code = exit_code_for(exc)
        self.degraded += 1
        if self.strict and self.exit_code == 0:
            self.exit_code = code
        _log.exception_event("doctor_check_degraded", exc, reason_code="check_degraded")
        self.line(
            "check",
            {"check": check, "status": "degraded", **_error_fields(exc, code), **(fields or {})},
        )

    def skipped(
        self, check: str, reason_code: str, fields: Mapping[str, ResultValue] | None = None
    ) -> None:
        self.not_run += 1
        self.line(
            "check",
            {"check": check, "status": "not_run", "reason_code": reason_code, **(fields or {})},
        )

    def summary(self) -> int:
        failed = self.exit_code != 0
        self.line(
            "summary",
            {
                "checks_ok": self.ok,
                "checks_failed": self.failed,
                "checks_degraded": self.degraded,
                "checks_not_run": self.not_run,
                "strict": self.strict,
                "outcome": "failed" if failed else ("degraded" if self.degraded else "ok"),
                "exit_code": self.exit_code,
                "monitoring_class": monitoring_class(self.exit_code),
            },
        )
        return self.exit_code


# ---------------------------------------------------------------------------- report lines


def _banner(report: _Report, config: LoadedConfig) -> None:
    report.line(
        "banner",
        {
            "milestone": MILESTONE,
            "profile": config.profile,
            "banner": _PROFILE_BANNERS[config.profile],
            "layers_present": ",".join(config.snapshot.layers_present),
        },
    )


def _versions(report: _Report) -> None:
    fields: dict[str, ResultValue] = {"python_version": platform.python_version()}
    missing = 0
    for key, distribution in _DISTRIBUTIONS.items():
        try:
            fields[f"version_{key}"] = metadata.version(distribution)
        except metadata.PackageNotFoundError:
            fields[f"version_{key}"] = "not_installed"
            missing += 1
    fields["distributions_missing"] = missing
    report.line("versions", fields)


def _log_locations(report: _Report, config: LoadedConfig) -> None:
    sink: dict[str, ResultValue] = {"read": False}
    if config.profile == "container":
        sink["engine_log_sink"] = "stdout"
    else:
        sink["engine_log_sink"] = "file"
        sink["engine_log_file"] = str(log_file_path(config.data_dir))
    report.line("log_sink", sink)
    for service, compose_profile, location in _CONTAINER_LOGS:
        report.line(
            "log_location",
            {"container": service, "compose_profile": compose_profile, "location": location,
             "read": False},
        )  # fmt: skip
    report.line(
        "log_location", {"container": "ollama_daemon", "location": _DAEMON_LOG, "read": False}
    )


def _export_status(report: _Report, config: LoadedConfig) -> None:
    """Telemetry export status (PO-R2-02).

    ``off`` when the send decision (C-23's explicit rule over ``LOGFIRE_TOKEN``) is off. When it
    is on, the CLI configures no exporter at M0 and so has no delivery outcome to read: the status
    is ``unverified`` and the reachability probe is reported as not run, never as ``sent``.
    """
    decision = send_decision(config.credentials.get(_EXPORT_VARIABLE))
    target = config.snapshot.text("telemetry.target")
    if decision["send_to_logfire"] is False:
        report.line(
            "export",
            {"export_status": "off", "export_state": decision["state"], "export_target": target},
        )
        return
    report.line(
        "export",
        {
            "export_status": "unverified",
            "export_state": decision["state"],
            "export_target": target,
            "export_probe": "not_run",
            "reason_code": "exporter_not_configured_by_cli",
        },
    )


def _policy_hash(report: _Report, config: LoadedConfig) -> None:
    """The effective and package-only policy hashes, and what may make them differ.

    CP-D0 N-3 section 1 item 4 requires the engine's effective hash to equal the package-only
    hash so that no test overlay reaches product policy; the overlay enters only through a
    transport's ``policy=`` and never through configuration, and the PT-0 engine legs run on the
    default policy (item 3). The G1 card (DoD 2, "C-01 protected set") lets a site layer extend a
    protected member. So the protected **package** part must match, and the hashes may differ
    only by validated site additions:

    * the package files C-01 hashed are the package files C-04 loads (same SHA-256 digests);
    * the package-only hash is recomputed from those digests with no additions;
    * the effective hash is recomputed from the same digests plus the snapshot's site
      additions. With no site addition the two hashes are equal, as N-3 states.

    Any other difference fails with ``ConfigLocked`` (exit 6).
    """
    snapshot = config.snapshot
    hashed = {name for name, member in PROTECTED.items() if member.in_policy_hash}
    additions = {name: snapshot.additions(name) for name in hashed}
    fields: dict[str, ResultValue] = {
        "effective_policy_hash": snapshot.policy_hash,
        "package_policy_hash": snapshot.package_policy_hash,
        "policy_hash_matches_package": snapshot.policy_hash == snapshot.package_policy_hash,
        **site_extension_fields(config),
    }
    try:
        package_digests = dict(read_package_policy().digests)
    except ConfigInvalid as exc:
        report.failed_with("policy_hash", exc, fields)
        return
    reason: str | None = None
    if dict(snapshot.policy_digests) != package_digests:
        reason = "policy_files_not_package"
    elif snapshot.package_policy_hash != policy_hash(package_digests, {n: () for n in hashed}):
        reason = "package_policy_hash_mismatch"
    elif snapshot.policy_hash != policy_hash(package_digests, additions):
        reason = "policy_hash_not_package_plus_site"
    if reason is None:
        report.passed("policy_hash", fields)
        return
    report.failed_with(
        "policy_hash", ConfigLocked("egress.policy", layer="site", reason_code=reason), fields
    )


def _egress_policy(report: _Report, config: LoadedConfig, policy: EgressPolicy) -> None:
    """The policy the transports below take holds every package and site-added refused range."""
    missing = missing_refused_ranges(policy, config)
    fields: dict[str, ResultValue] = {
        "refused_ranges": len(policy.refused.ipv4) + len(policy.refused.ipv6),
        "site_added_refused_ranges": len(config.snapshot.additions(REFUSED_MEMBER)),
        "refused_ranges_missing": missing,
        "site_unapplied_additions": site_extension_fields(config)["site_unapplied_additions"],
    }
    if missing == 0:
        report.passed("egress_policy", fields)
        return
    refusal = ConfigLocked(REFUSED_MEMBER, layer="site", reason_code="site_extension_not_enforced")
    report.failed_with("egress_policy", refusal, fields)


# --------------------------------------------------------------------------------- the store


async def _bind_line(report: _Report, config: LoadedConfig) -> None:
    """The daemon bind line (A9; NQ-6): what the engine observed of the daemon's listeners.

    Bare host: the engine reads the operating system's listener list for the endpoint's port and
    applies the one rule table (``loopback_only``, ``non_loopback_refused`` or ``no_listener``).
    Container profile: ``not_observed_by_engine``. That value is attestation-grade, operator-run
    (the host-side ``check-listener.sh``), point-in-time and prose-dependent; the engine claims
    nothing more. Information, not a check: ``daemon_listen`` is the check. No address, port or
    process name is on the line.
    """
    port = config.endpoint.port if config.endpoint.port is not None else DEFAULT_PORT
    result = await check_daemon_bind(config.profile, port)
    report.line(
        "bind_check",
        {
            "bind_check": result,
            "profile": config.profile,
            "bind_check_label": (
                "attestation-grade, operator-run, point-in-time, prose-dependent"
                if result == "not_observed_by_engine"
                else "observed_by_engine"
            ),
        },
    )


def _audit_key_line(report: _Report, config: LoadedConfig) -> None:
    """Whether the audit key file exists: a presence flag and nothing else (never opened here)."""
    try:
        present = Path(config.snapshot.text("audit.key_file")).is_file()
    except OSError:
        present = False
    report.line("audit_key", {"audit_key_file_present": present})


def _alert_summary(report: _Report, config: LoadedConfig) -> None:
    """The alert summary (C-23): one line per M1 alert over the stored window, then the header.

    A row is ``ok``, ``crossed``, ``failing`` (the export row, F-38), ``not_evaluated`` or
    ``absent`` with its reason. Without a readable window store no run is claimed: every row reads
    as the empty window's, and the header names the store's closed reason code.
    """
    rows, store_problem = summary_rows(config)
    report.line(
        "alerts",
        {
            "alert_rows": len(rows),
            "alert_store": "unreadable" if store_problem else "readable",
            "reason_code": store_problem,
        },
    )
    for row in rows:
        # The summary row names the alert ``alert_key``; a result key ending in ``key`` is a
        # credential key and is refused by the result channel, so the line says ``alert``.
        fields = {("alert" if name == "alert_key" else name): v for name, v in row.items()}
        report.line("alert", fields)


_STARTUP_PROBE_FACTS: Final = (
    "recorded_at",
    "run_id",
    "daemon_version",
    "model_tag",
    "model_digest",
    "polarity_band",
    "cold_load_comparison",
    "pre_load_refusal",
)


def _startup_probe(report: _Report, config: LoadedConfig) -> None:
    """The last boot's startup probe, read from its durable artifact (round-3 section 5.5; DoD 9).

    ``read_last`` answers ``None`` for an absent, unreadable or out-of-schema ``last.json``: the
    ``startup_probe`` line then says ``not_recorded`` and nothing else. When the artifact is
    present, the header line carries the boot's identity facts and the artifact's derived keys,
    and one ``startup_probe_step`` line per step gives the four results in pinned order -- the
    step's closed result, its ``duration_ms`` when the step ran (step 4's is the cold-start
    signal) and its reason code on a failure. Information, never a check: doctor does not run
    the probe and never exits 6 for it. Whatever the artifact holds is printed as it was
    recorded -- a probe failure was written before the failing boot refused, so it is printed
    here exactly as it happened (retrievable after exit, round-3 section 5.5).
    """
    artifact = read_last(config.data_dir)
    steps = artifact.get("steps") if artifact is not None else None
    if artifact is None or not isinstance(steps, list):
        report.line("startup_probe", {"startup_probe": "not_recorded"})
        return
    facts: dict[str, ResultValue] = {}
    for key in _STARTUP_PROBE_FACTS:
        value = artifact.get(key)
        if isinstance(value, str):
            facts[key] = value
    report.line("startup_probe", {"startup_probe": "recorded", **facts})
    for step in steps:
        entry: dict[str, ResultValue] = {}
        if isinstance(step, dict):
            for key in ("step", "result", "reason_code"):
                value = step.get(key)
                if isinstance(value, str):
                    entry[key] = value
            duration = step.get("duration_ms")
            if isinstance(duration, int | float) and not isinstance(duration, bool):
                entry["duration_ms"] = float(duration)
        report.line("startup_probe_step", entry)


@dataclass(frozen=True)
class _Store:
    database: Database
    audit: AuditWriter
    key: AuditKey


def _open_store(report: _Report, config: LoadedConfig, stack: ExitStack) -> _Store | None:
    """Prepare the data directory, take the engine lock, open the database, verify the chain."""
    try:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory))
        database = Database.open(directory)
        stack.callback(database.close)
        key_file = Path(config.snapshot.text("audit.key_file"))
        audit = AuditWriter.from_key_file(database, key_file, data_dir=config.data_dir)
        head = audit.verify()
        key = read_key_file(key_file, data_dir=config.data_dir)
    except Exception as exc:
        # An unusable audit key file is a configuration error (6), not an internal one.
        key_error = isinstance(exc, AuditKeyMissing | AuditKeyUnreadable)
        report.failed_with(
            "store", exc, code=int(ExitCode.CONFIGURATION_ERROR) if key_error else None
        )
        return None
    report.passed(
        "store",
        {
            "store_kind": "sqlite_wal",
            "data_dir": str(config.data_dir),
            "engine_lock": "held",
            "audit_rows": head.count,
            "audit_chain_verified": True,
        },
    )
    return _Store(database, audit, key)


def _vocabulary_checks(report: _Report, store: _Store | None) -> None:
    """The latest publication's four vocabulary numbers, the mapping-log head and its digest.

    Information, never a check: doctor prints what the run persisted (the four ``publications``
    columns V7/V10 write) and the head of the keyed ``term_mapping`` log. The ``vocabulary_digest``
    is the ``paper_vocabulary`` audit row's HMAC ``row_hash`` **re-read by key**, not assumed to
    be the chain's tail (S1): later stages append after it, so a tail comparison would
    false-positive on every normal run. An operator compares that digest with the run's exported
    copy; ``verify_chain`` cannot see a row removed from the tail, so the comparison is the
    control. No label, definition or paper text is printed -- ids, numbers and hashes only. A
    ``publications`` table left at a v1/v2 predecessor shape is reported, not migrated: the
    column the read names is absent and the mismatched select is caught, so the line says
    ``not_recorded`` instead of the mismatch aborting the whole doctor.
    """
    if store is None:
        report.line("vocabulary", {"vocabulary": "not_recorded"})
        return
    # A fresh data directory has no publications table yet; a read-only existence check keeps
    # doctor from applying or migrating a component's schema just to report on it.
    if not store.database.query(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'publications'"
    ):
        report.line("vocabulary", {"vocabulary": "not_recorded"})
        return
    # The table can exist at a predecessor shape: a v1 or v2 ``publications`` table (a data
    # directory from before the V2 rebuild) lacks columns this build selects -- the origin
    # columns (v1) or the four vocabulary stats (v2). The existence guard above does not help,
    # because the table is there and only its column set is wrong. Doctor reports, never
    # migrates a component's schema and never crashes on the shape mismatch, so a data directory
    # predating the rebuild loses this one line and keeps every later check.
    try:
        publications = read_publications(store.database)
        latest = publications[-1] if publications else None
        stats = (
            read_vocabulary_stats(store.database, latest.publication_id)
            if latest is not None
            else None
        )
    except (sqlite3.OperationalError, ValueError):
        # Two shape failures, both reported rather than raised: the column set is wrong (a v1/v2
        # predecessor table, ``sqlite3.OperationalError``) or a stored row no longer satisfies
        # ``martes.publish/2`` (``read_publications`` re-validates on the way out and raises
        # ``ValueError``). A ``ValueError`` escaping here would map to exit 70 and lose every
        # later check (FU-M3-87), so both are the same ``not_recorded`` line.
        report.line("vocabulary", {"vocabulary": "not_recorded"})
        return
    if latest is None or stats is None:  # both read from the same table: unreachable together
        report.line("vocabulary", {"vocabulary": "not_recorded"})
        return
    rows = read_rows(store.database, store.key, kind="paper_vocabulary")
    digests = [
        row.row_hash for row in rows if row.fields.get("publication_id") == latest.publication_id
    ]
    report.line(
        "vocabulary",
        {
            "vocabulary": "recorded",
            "publication_id": latest.publication_id,
            "vocabulary_term_count": stats.term_count,
            "vocabulary_unmapped_count": stats.unmapped_count,
            "vocabulary_conflicted_count": stats.conflicted_count,
            "vocabulary_append_refused_count": stats.append_refused_count,
            "mapping_log_head": mapping_log_head(store.database, store.key),
            "vocabulary_digest": digests[-1] if digests else None,
        },
    )


# -------------------------------------------------------------------------- daemon and roles


def _named(exc: Exception) -> Exception:
    """The daemon startup role check reports a model absent from the daemon's list as a locked
    role (exit 6); DoD 6 names it a dependency failure: ``ModelUnavailable``, exit 3."""
    if (
        isinstance(exc, ConfigLocked)
        and exc.reason_code == _TAG_ABSENT
        and exc.key.startswith("models.")
        and _SNAKE.fullmatch(exc.key.removeprefix("models."))
    ):
        return ModelUnavailable(exc.key.removeprefix("models."), _TAG_ABSENT)
    return exc


def _role_fields(binding: RoleBinding, entry: TagEntry | None) -> dict[str, ResultValue]:
    return {
        "role": binding.role,
        "locality": binding.spec.locality,
        "role_state": binding.status,
        "tag": binding.tag,
        "listed": entry is not None,
        "remote_model": None if entry is None else entry.remote_model,
        "remote_host": None if entry is None else entry.remote_host,
        "digest": None if entry is None else entry.digest,
        "digest_pin": binding.digest_pin,
    }


def _role_problem(
    binding: RoleBinding, entry: TagEntry | None, suffixes: tuple[str, ...]
) -> Exception | None:
    if binding.tag is None:
        return ConfigInvalid(
            f"models.{binding.role}.tag", layer=binding.layer, reason_code="role_tag_unset"
        )
    if entry is None:
        return ModelUnavailable(binding.role, _TAG_ABSENT)
    if binding.spec.locality == "local":
        problem = check_local_entry(binding, entry, suffixes)
        if problem is not None:
            return ConfigLocked(f"models.{binding.role}", layer=binding.layer, reason_code=problem)
    return None


def _leftover_tags(report: _Report, entries: Sequence[TagEntry]) -> None:
    """Leftover temporary test tags (T-4 "Temporary test tags"): reported only, never removed.

    The tag manifest directory is a parameter of the test-only admin client; the product has no
    manifest location. The daemon's own list is the ground truth: any name of the form
    ``martes-test-<run_id>-<hex>`` is reported. A manifest is a hint (CP-D0 C2) and is not read.
    """
    names = sorted(e.name for e in entries if _LEFTOVER_TAG.fullmatch(e.name))
    report.line(
        "leftover_tags",
        {
            "leftover_count": len(names),
            "leftover_names": ",".join(names[:_MAX_LEFTOVER_NAMES]),
            "leftover_names_truncated": len(names) > _MAX_LEFTOVER_NAMES,
            "source": "daemon_model_list",
            "action": "report_only",
            "removed": 0,
        },
    )


def _classifier_line(report: _Report, binding: RoleBinding, entries: Sequence[TagEntry]) -> None:
    """The classifier's tag and digest against its pin (DoD 1, 6; plan S-48), information only.

    Printed only when a classifier tag is configured (an absent one is the ``role`` line's pinned
    text, never faked). ``digest_state`` is ``matches_pin``, ``differs_from_pin``, ``pin_unset``
    (no ``models.classifier.digest``) or ``not_listed`` (the daemon's list lacks the tag); the
    ``role`` check for the same role is what fails on a mismatch.
    """
    if binding.tag is None:
        return
    try:
        entry = find_entry(entries, binding.tag)
    except TagsUnreadable:
        entry = None
    if entry is None:
        state = "not_listed"
    elif binding.digest_pin is None:
        state = "pin_unset"
    else:
        state = "matches_pin" if entry.digest == binding.digest_pin else "differs_from_pin"
    report.line(
        "classifier",
        {
            "tag": binding.tag,
            "digest": None if entry is None else entry.digest,
            "digest_pin": binding.digest_pin,
            "digest_state": state,
            "remote_model": None if entry is None else entry.remote_model,
            "remote_host": None if entry is None else entry.remote_host,
        },
    )


async def _role_call(report: _Report, client: DaemonClient, binding: RoleBinding) -> None:
    """One minimal live call to a cloud role, under ``StructuredInputPass(ShippedFixture)``."""
    probe = _PROBES.get(binding.role)
    fields: dict[str, ResultValue] = {"role": binding.role, "model_tag": binding.tag}
    if probe is None:
        sharing = sorted(r for r in _PROBES if client.registry.binding(r).tag == binding.tag)
        report.skipped(
            "role_call",
            "no_probe_for_role",
            {**fields, "shares_tag_with": ",".join(sharing) or None},
        )
        return
    fields.update({"prompt_id": probe.prompt_id, "fixture_id": probe.fixture_id})
    try:
        fixture = package_fixture_manifest().load(probe.fixture_id)
        granted = StructuredInputPass(fixture)
        result = await client.chat(binding.role, probe.prompt_id, granted)
    except Exception as exc:
        report.failed_with("role_call", exc, fields)
        return
    report.passed(
        "role_call",
        {
            **fields,
            "prompt_version": result.prompt_version,
            "output_mode": result.output_mode,
            "requests": result.requests,
            "input_tokens": result.input_tokens,
            "output_tokens": result.output_tokens,
            "payload_class": granted.payload_class,
            "text_kept": result.persist_text == "allowed",
        },
    )


async def _role_checks(report: _Report, client: DaemonClient) -> None:
    try:
        entries = await client.read_tags()
    except Exception as exc:
        report.failed_with("roles", exc)
        report.skipped("role", "model_list_unreadable")
        report.skipped("role_call", "model_list_unreadable")
        return
    suffixes = client.registry.remote_name_suffixes
    usable: set[str] = set()
    for binding in client.registry.bindings.values():
        if binding.tag is None and binding.role == "classifier":
            # Absent, never faked (SEC-R4-11): the line is the pinned text and nothing more.
            report.line("role", _role_fields(binding, None))
            continue
        try:
            entry = None if binding.tag is None else find_entry(entries, binding.tag)
        except TagsUnreadable as problem:
            report.failed_with("role", problem, _role_fields(binding, None))
            continue
        failure = _role_problem(binding, entry, suffixes)
        fields = _role_fields(binding, entry)
        if failure is None:
            usable.add(binding.role)
            report.passed("role", fields)
        else:
            report.failed_with("role", failure, fields)
    _classifier_line(report, client.registry.binding("classifier"), entries)
    _leftover_tags(report, entries)
    for binding in client.registry.configured("remote"):
        if binding.role not in usable:
            report.skipped(
                "role_call",
                "role_tag_unusable",
                {"role": binding.role, "model_tag": binding.tag},
            )
            continue
        await _role_call(report, client, binding)


def _own_reason(exc: Exception) -> str:
    reason = getattr(exc, "reason_code", None)
    return reason if isinstance(reason, str) and _SNAKE.fullmatch(reason) else "check_failed"


def _startup_stage(exc: Exception, config: LoadedConfig) -> tuple[str, bool]:
    """Where ``DaemonClient.start`` refused, and whether the daemon had answered by then.

    ``start`` builds the role registry (static, no byte sent), pins the endpoint, runs the
    bare-host listen check, reads the version, and only then checks the local roles against the
    daemon's model list. A refusal of a ``models.<role>`` key that the static registry accepts
    therefore came from that last stage: the daemon was reached and answered.
    """
    if not (isinstance(exc, ConfigLocked) and exc.key.startswith("models.")):
        return ("config" if isinstance(exc, ConfigError) else "connect"), False
    try:
        build_registry(config.snapshot)
    except ConfigError:
        return "registry", False
    return "role_check", True


def _role_stage_tag_absent(report: _Report, config: LoadedConfig, error: ModelUnavailable) -> None:
    """A tag the daemon's list lacks, found by the startup role check (FU-M0-63).

    The daemon answered (the endpoint was pinned, the listen check and the version read came before
    the role check), so the failure is the **role's**: it is reported on the ``role`` row, naming
    the role, and not on the ``daemon`` row. The client was not built, so the daemon's facts are not
    available: the ``daemon`` and ``daemon_listen`` rows say ``not_run`` (never passed on
    inference) with ``daemon_reached`` true, and the call that needs the role is blocked by it.
    """
    stage: dict[str, ResultValue] = {"startup_stage": "role_check", "daemon_reached": True}
    for check in ("daemon", "daemon_listen"):
        report.skipped(
            check,
            _TAG_ABSENT,
            {**stage, "blocked_by": "role", "endpoint_form": config.endpoint.form},
        )
    report.failed_with("role", error, {**stage, "role": error.role})
    report.skipped("role_call", _TAG_ABSENT, {**stage, "blocked_by": "role"})


async def _daemon_checks(
    report: _Report, config: LoadedConfig, policy: EgressPolicy, store: _Store
) -> None:
    try:
        client = await DaemonClient.start(
            config, policy=policy, audit=store.audit, database=store.database
        )
    except Exception as exc:
        stage, reached = _startup_stage(exc, config)
        named = _named(exc)
        if (
            stage == "role_check"
            and isinstance(named, ModelUnavailable)
            and named.reason_code == _TAG_ABSENT
        ):
            _role_stage_tag_absent(report, config, named)
            return
        report.failed_with(
            "daemon",
            named,
            {
                "endpoint_form": config.endpoint.form,
                "startup_stage": stage,
                "daemon_reached": reached,
            },
        )
        # The checks that depend on the client say why they did not run: the precise code of a
        # configuration or role refusal (``tag_absent``, ``digest_mismatch``, ...), and
        # ``daemon_unavailable`` only when the daemon itself failed to answer. A daemon that
        # answered is never reported unavailable.
        reason = _own_reason(exc) if isinstance(exc, ConfigError) else "daemon_unavailable"
        for check in ("daemon_listen", "role", "role_call"):
            report.skipped(check, reason, {"blocked_by": "daemon", "daemon_reached": reached})
        return
    try:
        startup = client.startup
        endpoint = startup.endpoint
        report.passed(
            "daemon",
            {
                "endpoint_host": endpoint.host,
                "endpoint_port": endpoint.port,
                "resolved_address": str(endpoint.address),
                "endpoint_form": config.endpoint.form,
                "daemon_reached": True,
                "daemon_version": startup.version.reported,
                "expected_version": startup.version.expected,
                "version_changed": startup.version.changed,
            },
        )
        if startup.listen is None:
            report.skipped(
                "daemon_listen",
                "host_side_check_in_container_profile",
                {"profile": config.profile},
            )
        else:
            report.passed(
                "daemon_listen",
                {
                    "listener_count": len(startup.listen.addresses),
                    "loopback_only": startup.listen.loopback_only,
                },
            )
        await _role_checks(report, client)
    finally:
        await client.aclose()


# ------------------------------------------------------------------------------- the services


async def _materials_project(
    report: _Report, config: LoadedConfig, policy: EgressPolicy, audit: AuditWriter
) -> None:
    key = config.credentials.get(_MP_VARIABLE)
    if key is None:
        report.failed_with(
            "materials_project",
            DependencyAuthFailed(MP_SERVICE_ID, _CREDENTIAL_ABSENT),
            {"credential_present": False},
        )
        return
    client: MaterialsProjectClient | None = None
    try:
        client = MaterialsProjectClient(policy=policy, audit=audit, api_key=key.strip())
        await client.check_auth()
        version = await client.database_version()
    except Exception as exc:
        # Never degraded: only the OPTIMADE ``/v1/info`` probe has that outcome.
        report.failed_with(
            "materials_project", exc, {"credential_present": True}, code=_dependency_code(exc)
        )
    else:
        report.passed(
            "materials_project", {"credential_present": True, "database_version": version}
        )
    finally:
        if client is not None:
            await client.aclose()


def _is_egress_timeout(exc: BaseException) -> bool:
    return isinstance(exc, DependencyUnavailable) and exc.reason_code == _EGRESS_TIMEOUT


def _dependency_code(exc: BaseException) -> int | None:
    """Exit 3 for any egress error of a dependency probe; else ``None`` (the exit table's own)."""
    return int(ExitCode.DEPENDENCY_UNAVAILABLE) if isinstance(exc, EgressError) else None


def _optimade_failure(
    report: _Report, client: OptimadeClient, provider: str, error: EgressError
) -> None:
    """Report a failed ``/v1/info`` probe: ``degraded`` only on the egress layer's evidence.

    ``info_probe_degraded`` is the one classifier (G2 plan amendment 4 item 5 (b); S-26 egress
    ruling): True only for this OPTIMADE service's own ``egress_timeout`` in the awaiting-response
    or reading-body phase with a verified TLS session and no redirect, or its own 5xx with no
    redirect proven. Doctor decides from the error, not from ``InfoProbe.degraded``. Every other
    outcome is failed, exit 3. The phase of every timeout is recorded, as a code, from
    ``error.timeout_phase``.
    """
    fields: dict[str, ResultValue] = {"provider": provider}
    if _is_egress_timeout(error):
        phase = getattr(error, "timeout_phase", None)
        fields["timeout_phase"] = (
            phase if isinstance(phase, str) and _SNAKE.fullmatch(phase) else "unknown"
        )
    if info_probe_degraded(error, service=client.service_id):
        report.degraded_with("optimade", error, fields)
    else:
        report.failed_with("optimade", error, fields, code=_dependency_code(error))


async def _optimade(report: _Report, policy: EgressPolicy, audit: AuditWriter) -> None:
    providers = _optimade_providers(policy)
    if not providers:
        report.skipped("optimade", "no_provider_listed")
        return
    for provider in providers:
        base = _OPTIMADE_BASES.get(provider)
        if base is None:
            report.skipped("optimade", "provider_base_url_unknown", {"provider": provider})
            continue
        client: OptimadeClient | None = None
        try:
            client = OptimadeClient(provider_id=provider, base_url=base, policy=policy, audit=audit)
            probe = await client.probe()
        except Exception as exc:
            # Construction refused (policy) or an error the probe does not classify.
            report.failed_with("optimade", exc, {"provider": provider}, code=_dependency_code(exc))
        else:
            if probe.error is None:
                report.passed(
                    "optimade", {"provider": provider, "optimade_api_version": probe.api_version}
                )
            else:
                _optimade_failure(report, client, provider, probe.error)
        finally:
            if client is not None:
                await client.aclose()


# --------------------------------------------------------------------------------- the command


async def _doctor(config: LoadedConfig, policy: EgressPolicy | None, strict: bool) -> int:
    report = _Report(strict=strict)
    with run_scope(secrets.token_hex(8)), ExitStack() as stack:
        _log.info("doctor_started")
        _banner(report, config)
        _versions(report)
        _policy_hash(report, config)
        _log_locations(report, config)
        _export_status(report, config)
        await _bind_line(report, config)
        store = _open_store(report, config, stack)
        _audit_key_line(report, config)  # after the store check: it creates the key on first use
        _vocabulary_checks(report, store)
        if policy is None:
            try:
                policy = effective_egress_policy(config)
            except Exception as exc:
                report.failed_with("egress_policy", exc)
        if policy is not None:
            _egress_policy(report, config, policy)
        if store is None or policy is None:
            reason = "store_unavailable" if store is None else "egress_policy_unavailable"
            for check in (
                "daemon",
                "daemon_listen",
                "role",
                "role_call",
                "materials_project",
                "optimade",
            ):
                report.skipped(check, reason)
        else:
            await _daemon_checks(report, config, policy, store)
            await _materials_project(report, config, policy, store.audit)
            await _optimade(report, policy, store.audit)
        _alert_summary(report, config)
        _startup_probe(report, config)
        code = report.summary()
        _log.info("doctor_finished")
    return code


def _run(config: LoadedConfig, policy: EgressPolicy | None, strict: bool = False) -> int:
    return asyncio.run(_doctor(config, policy, strict), loop_factory=new_event_loop)


def _parse_arguments(arguments: Sequence[str]) -> bool:
    """``True`` for ``--strict``; any other argument is refused before a check runs (exit 6)."""
    if tuple(arguments) not in {(), (_STRICT,)}:
        raise ConfigInvalid("cli.arguments", layer="per_query", reason_code="argument_unknown")
    return bool(arguments)


def run(arguments: Sequence[str], config: LoadedConfig) -> int:
    """Run every check, write the report, and return the exit code (see the module docstring)."""
    return _run(config, None, _parse_arguments(arguments))

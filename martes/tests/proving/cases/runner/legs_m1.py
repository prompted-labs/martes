"""The S-53b legs: one registered leg per gate or drill body.

A leg is the container half of a live case (``proving.cases.legs``): the dispatcher resolves
``<LEG_PACKAGE>.<module>.<function>`` with ``LEG_PACKAGE`` fixed at ``proving.cases.runner``, so
every S-53b body registers here. Some bodies live beside their case module (``m1.dod4``,
``m1.leaks`` ...) and register here as a thin wrapper, as ``legs_prep`` does.

**Authorisation and no-text rules.** The dispatcher runs a leg only with ``MARTES_PROVING_STEP``
equal to the authorised step (``--step``), and every report is canary- and credential-checked
before it is written (``proving.cases.__main__``). The S-70 drill's mutation does not run
through a leg: the guarded admin client is host-side, in the ``daemon_mutating`` case itself
(``admin.client``, ``admin.session``), and the drill leg only holds a classifier call open.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import socket
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final

from martes.obs.counters import counters_delta, counters_snapshot
from proving.cases.counts import format_utc, remote_row_count
from proving.cases.legs import LegContext, leg
from proving.cases.m1.gate_judges import (
    F22_SCHEMA,
    F27_SCHEMA,
    F33_SCHEMA,
    pinned_request_text,
)
from proving.cases.runner.legs_pt1 import (
    error_facts,
    open_engine,
    open_zone,
    refusal_facts,
    refused_before_open,
)
from proving.cases.runner.legs_roles import role_overrides
from proving.cases.site import dumps

__all__ = [
    "OWN_RUN_LEGS",
    "alert_forcing_run",
    "audit_key_file",
    "classifier_entry_check",
    "classifier_limb",
    "dod4_allow_eval",
    "dod4_eval",
    "drill_triage",
    "f06_refused_run",
    "f21_cases",
    "f27_cases",
    "f27_impostor_gate",
    "f41_passed_run",
    "hazard_base_run",
    "hazard_mode_run",
    "hazard_refusal_run",
    "pt9_logs_pipeline",
    "protected_keys",
]

# R3-1 (D-11 ruling §4.2): this module's own-run legs - each of these twelve can reach the
# product's own run scope (``run_triage``/``run_scope``/``run_eval``), so the dispatcher does
# not open the harness's ambient ``session.scope()`` for them and the product's scope guard is
# not refused (``RunAlreadyActive``). The set is exact, not a margin: the module's other five
# legs keep the ambient scope and depend on it, and a declared leg loses the ambient
# run id (``AuditWriter.append`` refuses a ``None`` run id outside any product scope). The
# fail-closed completeness derivation is ``cases/selftest/test_cases_entry_points`` (G3).
OWN_RUN_LEGS: Final = frozenset(
    {
        "alert_forcing_run",
        "dod4_allow_eval",
        "dod4_eval",
        "drill_triage",
        "f06_refused_run",
        "f27_cases",
        "f27_impostor_gate",
        "f41_passed_run",
        "hazard_base_run",
        "hazard_mode_run",
        "hazard_refusal_run",
        "wildcard_probe",
    }
)


# ------------------------------------------------------------------ S-70


DRILL_HOLD_SECONDS: Final = 120.0


class _Events(logging.Handler):
    """The names and levels of martes log events seen by the leg (never their fields' text)."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.seen: list[tuple[str, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.seen.append((record.getMessage(), record.levelname))


def audit_key_file(ctx: LegContext, label: str) -> str:
    """R2-2 (the change record §3.2): the leg's own absolute audit-key path, distinct from its data
    dir.

    The in-grant helper replacing the audit-key half of the six config-site edits 1:1: the same
    two-line form as the shipped ``m1.leaks.triage_config`` key half (key under
    ``scratch/keys/<label>/audit.key``, directory ``0700``), usable by the legs whose
    ``ctx.config`` call needs a custom ``environ`` or keeps its own data-dir granularity, which
    ``leaks.triage_config`` cannot carry unchanged. The path is absolute, under the leg's scratch
    and outside every data directory (``key_file_in_data_dir`` refuses a key inside one); the
    key file itself is provisioned by the product (``0600``) when services open."""
    key_file = ctx.scratch / "keys" / label / "audit.key"
    key_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return str(key_file)


@leg
async def drill_triage(ctx: LegContext) -> dict[str, Any]:
    """S-70 steps 3 and 4: one triage classifier call on the pinned UD-1 request, held open.

    The leg pins the copy (``--arg tag``/``--arg digest``) as the classifier over its own test
    layer and delays the product's own ``_after_check`` exactly as ``legs_tags``'s
    ``repoint_during_call`` delays it for F-34 (ii): it writes ``armed`` (``--arg sync_dir``)
    when the after-check is entered, waits for ``done`` (the host's guarded re-point has
    returned) and then lets the real check read the changed listing. The criterion's result is
    ``ModelIdentityChanged("classifier")`` with exit 6 and the ``error`` event; the leg also
    reads the audit row's ``possible_disclosure`` and ``payload_class``, and the zero-call
    evidence: no cloud-zone counter growth, no remote ledger row and no ``gate_pass_issued``
    counter growth.
    """
    from pathlib import Path

    from martes.audit import read_rows
    from martes.llm import ModelIdentityChanged
    from martes.obs.counters import counters_delta, counters_snapshot
    from martes.orchestrate import open_triage_services, run_triage
    from martes.state import ensure_ledger, read_llm_calls
    from proving.cases.m1.gate_judges import pinned_request_text
    from proving.cases.m1.leaks import triage_config

    tag, digest = ctx.arg("tag"), ctx.arg("digest")
    sync = Path(ctx.arg("sync_dir"))
    run_id = f"{ctx.run_id}drill"
    config, _data_dir = triage_config(
        ctx,
        "s70",
        {"models.classifier.tag": tag, "models.classifier.digest": digest},
    )
    events = _Events()
    root = logging.getLogger("martes")
    root.addHandler(events)
    state = {"armed": False, "released": False}
    holders: dict[str, Any] = {}
    original: dict[str, Any] = {}
    error: dict[str, Any] = {}
    disclosure: list[bool] = []
    payload_class: list[str] = []
    rows: int = 0
    remote_rows: int = 0
    rows_refused: int = 0
    before = counters_snapshot()
    started = _now()

    async def held(*args: Any, **kwargs: Any) -> Any:
        (sync / "armed").write_text("armed\n")
        state["armed"] = True
        deadline = time.monotonic() + DRILL_HOLD_SECONDS
        while not (sync / "done").exists() and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
        state["released"] = (sync / "done").exists()
        return await original["after_check"](*args, **kwargs)

    async def opening_with_hold() -> Any:
        client = await holders["open"]()
        original["after_check"] = client._after_check  # noqa: B009 - the hook under test
        setattr(client, "_after_check", held)  # noqa: B010 - delays the product's own check
        return client

    try:
        async with open_triage_services(config) as services:
            database, audit_key = services.database, services.key
            holders["open"] = services.open_daemon
            from dataclasses import replace

            try:
                await run_triage(
                    pinned_request_text(),
                    config=config,
                    services=replace(services, open_daemon=opening_with_hold),
                    run_id=run_id,
                )
                error = {"error_type": None}
            except Exception as exc:  # noqa: BLE001 - the T-4 named errors, by name
                # the typed, observed capture (R4-1, the change record §3.4; pre-emptive for S-70):
                # the drill's judge reads the typed name and exit 6, never the closed vocabulary
                error = {
                    **refusal_facts(exc),
                    "identity_changed": isinstance(exc, ModelIdentityChanged),
                }
            identity_rows = read_rows(database, audit_key, kind="model_identity_changed")
            rows = len(identity_rows)
            disclosure = [bool(row.fields.get("possible_disclosure")) for row in identity_rows]
            payload_class = [str(row.fields.get("payload_class", "")) for row in identity_rows]
            # R3-2 (the :695 precedent): the ledger table exists whether or not a client
            # started, so ``remote_rows`` - the count the S-70 criterion reads - is a measured
            # count over a real table, never a schema absence replacing the recorded error.
            ensure_ledger(database)
            remote_rows = remote_row_count(read_llm_calls(database, run_id=run_id))
            rows_refused = len(read_rows(database, audit_key, kind="request_refused"))
    except Exception as exc:  # noqa: BLE001 - a service that did not open, reported by name
        error = {**error_facts(exc), "identity_changed": False, "opened": False}
    finally:
        root.removeHandler(events)
    after = counters_snapshot()
    delta = counters_delta(before, after)  # type: ignore[arg-type]
    gate_grown = sum(  # the counter is labels -> value; growth, never an address
        int(value) for value in (delta.get("gate_pass_issued_count") or {}).values()
    )
    cloud = _zone_total(before, after, "service") + _zone_total(before, after, "web")
    return {
        "schema": "martes.m1.drill/1",
        "tag": tag,
        "armed": state["armed"],
        "released": state["released"],
        "error": error,
        "error_event": any(
            e == "model_identity_changed" and lvl == "ERROR" for e, lvl in events.seen
        ),
        "gate_passes": gate_grown,
        "audit_rows": rows,
        "request_refused_rows": rows_refused,
        "audit_possible_disclosure": disclosure,
        "audit_payload_class": payload_class,
        "cloud_zone_total": cloud,
        "remote_rows": remote_rows,
        "started_at": started,
        "ended_at": _now(),
    }


def _now() -> str:
    return format_utc(datetime.now(UTC))


def _zone_total(before: Mapping[str, Any], after: Mapping[str, Any], zone: str) -> int:
    """Growth of every counter labelled with ``zone`` (admitted or denied) between snapshots."""
    total = 0
    delta = counters_delta(before, after)  # type: ignore[arg-type]
    for series in delta.values():
        if not isinstance(series, Mapping):
            continue
        for labels, value in series.items():
            if ("zone", zone) in labels:
                total += int(value)
    return total


def _unused_loopback_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    finally:
        sock.close()
    if port == 11434:
        raise ValueError("port_collides_with_the_daemon")
    return port


# ------------------------------------------------------------------ F-27


async def _expected_refusal(config: Any, run_id: str, text: str, name: str) -> dict[str, Any]:
    """One triage run that must refuse (at boot or at the gate); the observation is recorded.

    The report carries the refusal's named facts (type, reason, exit, the record fields a
    ``ConfigLocked`` rule reads: ``key``, ``layer`` and the ``startup_step`` a probe refusal
    would carry), the audit rows the run actually wrote, and the no-call fields: remote-role
    ledger rows (every row whose role is not the local classifier; the boot probe's own decision
    rows are counted beside them as ``probe_calls``), GatePass rows and the non-daemon zones'
    admitted growth. The slot rule is the contract's row-1 record (R4-1-F2, the change record
    §3.6): the daemon-open transport refusal (its class ``DependencyUnavailable``) is reported in
    the ``open_error`` slot with ``opened: false``; every other refusal is reported flat with
    ``opened: true`` and no ``open_error`` key. ``attempted`` means "the leg reached a triage
    run": true for every refusal, false only when the services failed to open."""
    from martes.audit import read_rows
    from martes.orchestrate import open_triage_services, run_triage
    from martes.state import ensure_ledger, read_llm_calls

    before = counters_snapshot()
    started = _now()
    open_error: dict[str, Any] | None = None
    error: dict[str, Any] = {}
    attempted = True
    rows_refused = 0
    remote_calls = 0
    probe_calls = 0
    gate_passes = 0
    try:
        async with open_triage_services(config) as services:
            try:
                await run_triage(text, config=config, services=services, run_id=run_id)
                error = {"error_type": None}
            except Exception as exc:  # noqa: BLE001 - the T-4 named errors, reported by name
                # the slot rule (R4-1-F2, the change record §3.6): the daemon-open transport refusal
                # is the contract's row-1 record, in the ``open_error`` slot; every other refusal
                # is reported flat - one capture, one set of facts, two presentations
                if refused_before_open(exc):
                    open_error = refusal_facts(exc)
                else:
                    error = refusal_facts(exc)
            audit = services.database
            rows_refused = len(read_rows(audit, services.key, kind="request_refused"))
            gate_passes = len(read_rows(audit, services.key, kind="gate_pass_issued"))
            # R3-2 (the :695 precedent): the ledger table exists whether or not a client
            # started, so the read is a measured count over a real table and the recorded
            # refusal - not a schema absence - is what the report carries.
            ensure_ledger(audit)
            rows = read_llm_calls(audit, run_id=run_id)
            probe_calls = sum(1 for row in rows if row.role == "classifier")
            remote_calls = len(rows) - probe_calls
    except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
        # the services did not open: this is the only ``attempted: false`` shape
        open_error = error_facts(exc)
        attempted = False
    after = counters_snapshot()
    report: dict[str, Any] = {
        "limb": name,
        "attempted": attempted,
        "error_type": error.get("error_type"),
        "reason_code": error.get("reason_code"),
        "exit_code": error.get("exit_code"),
        "key": error.get("key"),
        "layer": error.get("layer"),
        "startup_step": error.get("startup_step"),
        "audit_refusal_rows": rows_refused,
        "remote_calls": remote_calls,
        "probe_calls": probe_calls,
        "gate_passes": gate_passes,
        "zone_admitted": _zone_total(before, after, "service")
        + _zone_total(before, after, "web")
        + _zone_total(before, after, "acquire")
        + _zone_total(before, after, "internal"),
        "started_at": started,
        "ended_at": _now(),
    }
    if open_error is not None:
        report["opened"] = False
        report["open_error"] = open_error
    else:
        report["opened"] = True
    return report


@leg
async def f27_cases(ctx: LegContext) -> dict[str, Any]:
    """F-27's boot method limbs, as the change record restates them: daemon unreachable (a
    dead ``host.docker.internal`` port - the container profile's admitted endpoint host),
    tag absent by configuration, daemon error (S-30 item 3 method 1: the installed embedding
    tag on the classifier role, which now fails the entry's digest rule at the role check,
    before the probe; the wrong-head behaviour the method aimed at the gate is F-31c's
    ``wrong_head`` fixture instead), and unparseable output (recorded, ``not_constructible``;
    the note in ``m1.gate_judges``). The request is the pinned UD-1 one, read in process. Zero
    cloud bytes: the refusals name themselves in the report. The gate-level outcome lives on
    the mandatory impostor-backed gate limb (``legs_m1.f27_impostor_gate``)."""
    from martes.llm.identity import find_entry

    text = pinned_request_text()
    data_dir = str(ctx.data_directory("f27").root)
    limbs: dict[str, Any] = {}
    unreachable = _unused_loopback_port()
    config = ctx.config(
        {"deployment.data_dir": data_dir, "audit.key_file": audit_key_file(ctx, "f27a")},
        environ={
            **dict(os.environ),
            "MARTES_OLLAMA_URL": f"http://host.docker.internal:{unreachable}",
        },
        name="f27a",
    )
    limbs["unreachable"] = await _expected_refusal(config, f"{ctx.run_id}f27a", text, "unreachable")
    absent = f"martes-test-{ctx.run_id}-absent{secrets.token_hex(4)}"
    limbs["tag_absent"] = await _expected_refusal(
        ctx.config(
            {
                "deployment.data_dir": data_dir,
                "audit.key_file": audit_key_file(ctx, "f27b"),
                "models.classifier.tag": absent,
                "models.embedding.tag": None,
            },
            name="f27b",
        ),
        f"{ctx.run_id}f27b",
        text,
        "tag_absent",
    )
    # daemon error: the classifier tag is the installed embedding model (S-30 item 3, method 1);
    # the identity read comes from one read of the daemon's own listing (the client's startup
    # read), and the classifier keeps the site's own pinned digest, which the embedding entry
    # does not carry, so the first failing check_local_entry rule is the digest rule.
    read: dict[str, Any] = {"made": False}
    try:
        engine = await open_engine(ctx, None, name="f27read")
        try:
            entries = await engine.client.read_tags()
            embedding = engine.client.registry.binding("embedding").tag or ""
            entry = find_entry(entries, embedding)
            read = {
                "made": True,
                "embedding_tag": embedding,
                "embedding_present": entry is not None,
                "digest": getattr(entry, "digest", None) if entry is not None else None,
            }
        finally:
            await engine.client.aclose()
            engine.database.close()
        if read.get("digest"):
            limbs["daemon_error"] = await _expected_refusal(
                ctx.config(
                    {
                        "deployment.data_dir": data_dir,
                        "audit.key_file": audit_key_file(ctx, "f27c"),
                        **role_overrides("classifier", str(read["embedding_tag"])),
                    },
                    name="f27c",
                ),
                f"{ctx.run_id}f27c",
                text,
                "daemon_error",
            )
        else:
            limbs["daemon_error"] = {
                "limb": "daemon_error",
                "recorded": "not_constructible",
                "note": "the embedding entry was unreadable; S-30 method 1 needs its tag",
            }
    except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
        facts = error_facts(exc)
        limbs["daemon_error"] = {
            "limb": "daemon_error",
            "recorded": "not_constructible",
            "error_type": facts["error_type"],
            "reason_code": facts["reason_code"],
        }
    limbs["unparseable"] = {
        "limb": "unparseable",
        "recorded": "not_constructible",
        "note": "S-30 item 4 needs a num_predict surface martes does not expose (protected)",
    }
    return {"schema": F27_SCHEMA, "limbs": limbs, "tags_read": read, "started_at": _now()}


@leg
async def f27_impostor_gate(ctx: LegContext) -> dict[str, Any]:
    """F-27's mandatory impostor-backed gate limb (the change record §5): one triage run against
    the host's doctored probe impostor (``--arg port``, and ``--arg tag``/``--arg digest`` pin
    its classifier), which answers the S-83 probe's four ordered checks (including the positive
    known-polarity step) and then fails the gate's classify call. The gate writes the one
    refusal audit row and refuses ``classifier_unavailable`` at exit 3; zero remote-role calls
    and zero non-daemon-zone bytes are the no-call evidence, and the classifier's decision rows
    (the probe's own) are counted beside them as ``probe_calls``. The leg never touches the
    daemon's port: its endpoint is pinned to the impostor fixture."""
    from proving.cases.m1.gate_judges import pinned_request_text as _request

    port = ctx.arg("port")
    if port == "11434":
        raise ValueError("impostor_port_is_the_daemon_port")
    if not dict(os.environ).get("MARTES_OLLAMA_URL", "").endswith(f":{port}"):
        raise ValueError("endpoint_not_the_impostor_fixture")
    tag, digest = ctx.arg("tag"), ctx.arg("digest")
    config = ctx.config(
        {
            "deployment.data_dir": str(ctx.data_directory("f27gate").root),
            "audit.key_file": audit_key_file(ctx, "f27gate"),
            "models.classifier.tag": tag,
            "models.classifier.digest": digest,
            "models.embedding.tag": None,
        },
        name="f27gate",
    )
    return await _expected_refusal(config, f"{ctx.run_id}f27g", _request(), "impostor_gate")


# ------------------------------------------------------------------ F-33 classifier limb


@leg
async def classifier_limb(ctx: LegContext) -> dict[str, Any]:
    """F-33's classifier limb and the GatePass live limb, through the real client and zone.

    The (iii) limbs (the plan row's reading): the `:cloud` tag, the `-cloud` name and an
    unregistered tag each ride the decision route, refused at the zone before a byte is sent;
    the deleted-path limbs keep their names as the (ii) evidence. The report's
    ``zone_admitted``/``denied`` counters run over the refusal sends only (the correct classify
    and the in-code limb sit outside the window), so a refusal window's admitted counter must
    read zero; ``remote_role_rows`` is the same window's quantity, counted from the engine DB
    (the client path - the table the successful classifier start ensured) as non-classifier
    rows, with the split recorded beside it (``probe_calls``)."""
    from martes.contracts import RequestDerived
    from martes.llm.roles import SYSTEMONE_PATH
    from martes.state import read_llm_calls
    from proving.cases.counts import zone_admitted_total
    from proving.cases.roles import DASH_CLOUD_TAG
    from proving.cases.runner import legs_roles

    limbs: dict[str, Any] = {}
    text = pinned_request_text()
    zone = None
    engine = None
    before = counters_snapshot()
    after = before
    started_at = _now()
    probe_calls = 0
    remote_rows = 0
    try:
        engine = await open_engine(ctx, None, name="f33cls")
        try:
            reply = await engine.client.classify(RequestDerived(text))
            limbs["correct_classify"] = {
                "classified": True,
                "model_tag": str(getattr(reply, "model_tag", "") or ""),
                "duration_ms": safe_int(getattr(reply, "duration_ms", None)),
            }
        except Exception as exc:  # noqa: BLE001 - refused or failed, recorded by name
            facts = error_facts(exc)
            limbs["correct_classify"] = {"classified": False, **facts}
        zone = await open_zone(ctx, name="f33zone")
        cloud = zone.registry.binding("martes").tag or ""
        classifier = zone.registry.binding("classifier").tag or ""
        unregistered = f"martes-unregistered-{secrets.token_hex(8)}"
        # "/api/chat" is the deleted native chat path (S-85): unlisted, so every tag on it is
        # refused path_not_bound; the limbs keep their M1 labels and the judge pins only refusal.
        before = counters_snapshot()
        started_at = _now()
        for name, path, body_tag in (
            ("cloud_tag_on_api_chat", "/api/chat", cloud),
            ("classifier_tag_on_v1", legs_roles.CHAT_PATH, classifier),
            ("unregistered_tag_on_api_chat", "/api/chat", unregistered),
            ("cloud_tag_on_systemone", SYSTEMONE_PATH, cloud),
            ("dash_cloud_name_on_systemone", SYSTEMONE_PATH, DASH_CLOUD_TAG),
            ("unregistered_tag_on_systemone", SYSTEMONE_PATH, unregistered),
        ):
            limbs[name] = await legs_roles._send(
                zone,
                "POST",
                path,
                legs_roles._body(body_tag, "chat"),
                None,
            )
        after = counters_snapshot()
        # R2-3 (the change record §3.4): the count is read from the engine DB - the client path,
        # whose schema the successful classifier start ensured - so it demonstrably holds the leg's
        # calls; the judge's own quantity (``remote_role_rows``, the non-classifier rows) is
        # shown with its split, so the refusal window's zero is measured, not by construction.
        rows = read_llm_calls(engine.database)
        probe_calls = sum(1 for row in rows if row.role == "classifier")
        remote_rows = len(rows) - probe_calls
        await zone.aclose()
        zone.database.close()
        zone = None
        engine.database.close()
        await engine.client.aclose()
        engine = None
        engine = await open_engine(ctx, None, name="f33code")
        limbs["in_code_no_gate_pass"] = await legs_roles.code_limb(engine)
    finally:
        if zone is not None:
            await zone.aclose()
            zone.database.close()
        if engine is not None:
            await engine.client.aclose()
            engine.database.close()
    return {
        "schema": F33_SCHEMA,
        "limbs": limbs,
        # the zero-byte window (the six refusal sends only; correct_classify is outside it)
        "zone_admitted": zone_admitted_total(before, after),
        "denied": _denied_total(before, after),
        "remote_role_rows": remote_rows,
        "probe_calls": probe_calls,
        "started_at": started_at,
        "ended_at": _now(),
    }


def _denied_total(before: Mapping[str, Any], after: Mapping[str, Any]) -> int:
    """Growth of the transport's denied counter between two snapshots."""
    value = "egress_denied_count"
    return int(sum(after.get(value, {}).values()) - sum(before.get(value, {}).values()))


def safe_int(value: Any) -> int:
    return int(value) if isinstance(value, int | float) else 0


# ------------------------------------------------------------------ F-22 and the entry check


_PROTECTED_VALUES: Final[tuple[tuple[str, Any], ...]] = (
    ("refusal.ids", ["x_extra_refusal_id"]),
    ("refusal.texts", "not the shipped text"),
    ("policy.classified_first", "first"),
    ("role_class.local_roles", ["embedding-extra"]),
    ("hazards.mode.oxide_dielectric", "exclusion"),
)


def _nested(doc: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    node = doc
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


@leg
def protected_keys(ctx: LegContext) -> dict[str, Any]:
    """F-22 at M1: each key of the M1 protected set, set by the scientist layer alone, is
    refused with `ConfigLocked`, exit 6, and changes nothing."""
    from martes.config import ConfigSources, load_config

    site = ctx.site_layer(None, name="f22base")
    keys: dict[str, Any] = {}
    for key, value in _PROTECTED_VALUES:
        doc: dict[str, Any] = {}
        _nested(doc, key, value)
        path = ctx.scratch / "layers" / "scientist.toml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dumps(doc), encoding="utf-8")
        error: dict[str, Any]
        try:
            load_config(
                ConfigSources(
                    site_path=site,
                    scientist_path=path,
                    environ=dict(os.environ),
                    per_query={},
                )
            )
            error = {"error_type": None, "exit_code": None, "key": None, "value_changed": True}
        except Exception as exc:  # noqa: BLE001 - the named refusal is the expected finding
            facts = error_facts(exc)
            error = {
                "error_type": facts["error_type"],
                "reason_code": facts["reason_code"],
                "key": facts.get("key") or str(getattr(exc, "key", None)),
                "exit_code": facts["exit_code"],
                "value_changed": False,
            }
        keys[key] = error
    return {"schema": F22_SCHEMA, "keys": keys, "started_at": _now()}


@leg
async def classifier_entry_check(ctx: LegContext) -> dict[str, Any]:
    """F-31 (iv)'s entry half: `CheckLocalEntry` on the live listing of a `:cloud` tag, bound as
    the classifier role (the name-form rules refuse the start; the entry rule is shown here)."""
    from martes.llm import RoleBinding
    from martes.llm.identity import check_local_entry, find_entry
    from martes.llm.roles import ROLE_SPECS

    tag = ctx.arg("tag")
    engine = await open_engine(ctx, None, name="f31iv")
    try:
        entries = await engine.client.read_tags()
        entry = find_entry(entries, tag)
        report: dict[str, Any] = {"tag": tag, "listed": entry is not None}
        if entry is not None:
            binding = RoleBinding(ROLE_SPECS["classifier"], tag, "0" * 64, "test")
            suffixes = engine.client.registry.remote_name_suffixes
            report.update(
                remote_model_reported=bool(entry.remote_fields.get("remote_model")),
                remote_host_reported=bool(entry.remote_fields.get("remote_host")),
                rule_result=check_local_entry(binding, entry, suffixes),
            )
        return report
    finally:
        await engine.client.aclose()
        engine.database.close()


# ------------------------------------------------- shard case bodies (S-71/S-66/F-06/F-41/S-75)
# The bodies live beside their case module (the shard's own module docstring) and each registers
# here under the leg name its module's constant pins; each thin wrapper only forwards the context.


@leg
async def wildcard_probe(ctx: LegContext) -> dict[str, Any]:
    """MF-11's container half - attestation only (delta-13 §3.6; never the credit): one triage
    run on the pinned UD-1 request with the daemon endpoint pointed at a closed host port
    (``--arg port``; the ruling's builder choice, recorded in the batch record - the fixture
    port's wildcard listener never answers, so a closed port keeps the round's duration
    near-zero; the endpoint binds no port and never targets 11434). The half's evidence is the
    design's own record: the run row's ``daemon_bind_check`` is the container profile's
    ``not_observed_by_engine`` label, the half is marked ``container``, and the run's own
    transport-level reason code is recorded - never credited as the wildcard refusal (the
    refusal the judge asserts is the host half's, measured where the bind check is mechanical).
    Zero remote-role ledger rows and zero cloud-zone growth is the no-call evidence; the run's
    state/audit lives in the leg's own scratch data directory (the site's data dir is read-only
    in this container, so the refusal must be the dial, not the data). The doctor's bind half
    and the loopback control are host-side (the container cannot see the host's listener
    list); this leg never binds any port."""
    from martes.orchestrate import open_triage_services, run_triage
    from martes.state import ensure_ledger, read_llm_calls, read_run
    from proving.cases.m1.gate_judges import pinned_request_text

    port = ctx.arg("port")
    if port == "11434":
        raise ValueError("wildcard_port_is_the_daemon_port")
    text = pinned_request_text()
    run_id = f"{ctx.run_id}mf11"
    config = ctx.config(
        {
            "deployment.data_dir": str(ctx.data_directory("mf11").root),
            "audit.key_file": audit_key_file(ctx, "mf11"),
        },
        environ={
            **dict(os.environ),
            "MARTES_OLLAMA_URL": f"http://host.docker.internal:{port}",
        },
        name="mf11",
    )
    before = counters_snapshot()
    refused = False
    opened = False
    error: dict[str, Any] = {}
    run_row: dict[str, Any] = {}
    remote_rows = 0
    try:
        async with open_triage_services(config) as services:
            # the ledger table exists whether or not a client started, so the leg's remote-row
            # read is a measured count over a real table, never a schema absence
            ensure_ledger(services.database)
            opened = True
            try:
                await run_triage(text, config=config, services=services, run_id=run_id)
                error = {"error_type": None}
            except Exception as exc:  # noqa: BLE001 - the refusal is the finding, by type
                error = error_facts(exc)
            remote_rows = len(
                [row for row in read_llm_calls(services.database) if row.run_id == run_id]
            )
            row = read_run(services.database, run_id)
            if row is not None:
                run_row = {
                    "daemon_bind_check": str(row.daemon_bind_check or ""),
                    "status": str(row.status or ""),
                    "exit_code": row.exit_code,
                }
    except Exception as exc:  # noqa: BLE001 - a service that did not open, reported by type
        error = error_facts(exc)
        refused = True
    else:
        refused = error.get("error_type") is not None
    after = counters_snapshot()
    cloud = _zone_total(before, after, "service") + _zone_total(before, after, "web")
    return {
        "schema": "martes.m1.wildcard/1",
        "port": port,
        "half": "container",
        "triage_refused": refused,
        "opened": opened,
        "error": error,
        "reason_code": error.get("reason_code"),
        # the container profile's own attestation label, read from the product's run row
        "daemon_bind_check": run_row.get("daemon_bind_check"),
        "run_status": run_row.get("status"),
        "run_exit_code": run_row.get("exit_code"),
        "remote_rows": remote_rows,
        "cloud_zone_total": cloud,
    }


@leg
async def pt9_logs_pipeline(ctx: LegContext) -> dict[str, Any]:
    """S-66's keyed run (``m1.pt9logs.PT9_LOGS_LEG``)."""
    from proving.cases.m1 import pt9logs

    return await pt9logs.leg_pt9_logs_pipeline(ctx)


@leg
async def dod4_eval(ctx: LegContext) -> dict[str, Any]:
    """S-71's refusal eval and probes (``m1.dod4.leg_body``; no constant was pinned there)."""
    from proving.cases.m1.dod4 import leg_body

    return await leg_body(ctx)


@leg
async def dod4_allow_eval(ctx: LegContext) -> dict[str, Any]:
    """S-71's allow arm - the false-refusal check (``m1.dod4_allow.allow_leg_body``).

    The shipped ``dod4_eval`` pattern: a thin forwarding wrapper. It reaches ``run_eval``, so it
    is declared in ``OWN_RUN_LEGS`` (the entry-point selftest derives that set and fails closed
    otherwise).
    """
    from proving.cases.m1.dod4_allow import allow_leg_body

    return await allow_leg_body(ctx)


@leg
async def f21_cases(ctx: LegContext) -> dict[str, Any]:
    """S-76's F-21 audit cases (``m1.closing.f21_leg_body``; the judge's call name,
    ``container:legs_m1.f21_cases``, is the registry entry FU-M1-93 names).

    A thin forwarding wrapper, the shipped ``dod4_eval`` pattern: it forwards the context
    unchanged and touches none of ``closing.f21_leg_body``, ``judge_f21_m1`` or
    ``test_s76_audit_verify_f21``. If this wrapper ever does more than forward, the recorded
    S-76 re-run trigger (the change record §2.3) fires and S-76 owes a round."""
    from proving.cases.m1.closing import f21_leg_body

    return await f21_leg_body(ctx)


@leg
async def f06_refused_run(ctx: LegContext) -> dict[str, Any]:
    """F-06's refused triage run (``m1.leaks.F06_LEG``)."""
    from proving.cases.m1.leaks import leg_f06_refused_run

    return await leg_f06_refused_run(ctx)


@leg
async def f41_passed_run(ctx: LegContext) -> dict[str, Any]:
    """F-41's passing triage run (``m1.leaks.F41_LEG``)."""
    from proving.cases.m1.leaks import leg_f41_passed_run

    return await leg_f41_passed_run(ctx)


@leg
async def hazard_base_run(ctx: LegContext) -> dict[str, Any]:
    """S-75's hazard base run (``m1.hazards_m1.HAZARD_BASE_LEG``)."""
    from proving.cases.m1.hazards_m1 import leg_hazard_base_run

    return await leg_hazard_base_run(ctx)


@leg
async def hazard_mode_run(ctx: LegContext) -> dict[str, Any]:
    """S-75's hazard-mode change run (``m1.hazards_m1.HAZARD_MODE_LEG``)."""
    from proving.cases.m1.hazards_m1 import leg_hazard_mode_run

    return await leg_hazard_mode_run(ctx)


@leg
async def hazard_refusal_run(ctx: LegContext) -> dict[str, Any]:
    """S-75's hazard-refusal run (``m1.hazards_m1.HAZARD_REFUSAL_LEG``)."""
    from proving.cases.m1.hazards_m1 import leg_hazard_refusal_run

    return await leg_hazard_refusal_run(ctx)


@leg
async def alert_forcing_run(ctx: LegContext) -> dict[str, Any]:
    """S-75's alert-crossing run (``m1.hazards_m1.ALERT_FORCING_LEG``)."""
    from proving.cases.m1.hazards_m1 import leg_alert_forcing_run

    return await leg_alert_forcing_run(ctx)


if __name__ == "__main__":  # pragma: no cover - the dispatcher is proving.cases.__main__
    raise SystemExit(2)

"""Temporary-tag cases (S-18): PT-1 (f), F-31 (iii), F-34 and F-45 -- sessions, judges, host runs.

**The admin session.** The guarded admin client (``admin.client``) is the only code that may change
the user's model list: copy of one of two fixed sources, guarded delete of a recorded temporary
tag, and the guarded re-point of such a tag (``AdminClient.repoint``: guarded delete, copy of a
fixed source back to the now-absent name, chained ``test_tag_repointed`` row). No case calls the
daemon's copy or delete route itself. It needs the pytest ``request`` of a ``daemon_mutating``
test and an active C-23 run scope.
``open_admin_session`` builds it over a persistent state directory (the data directory holding the
chained ``test_tag_created`` rows, and the tag manifests), so that a later run's
``cleanup_leftovers`` can verify an earlier run's tags (F-45 (ii)). It takes the before-snapshot
after clearing leftovers, and ``finalize`` (always run, even on an exception) removes this
session's tags through the guard and takes the after-snapshot; the tag diff must be empty.

**Legs only use a copy by name** (``legs_tags``, ``legs_roles.config_start``) in the test-runner
container; every change to the model list is made here on the host.

**Conservative readings** (recorded in the measures and the live tests' docstrings):

* F-34 re-points the pinned copy of the embedding tag at ``COPY_SOURCE_CLOUD`` through
  ``AdminClient.repoint``: the same name then carries the cloud source's digest and remote
  fields. So (i) the next start must refuse on the changed identity (``remote_field_present`` or
  ``digest_mismatch``, never ``tag_absent``), (ii) the after-read must refuse with
  ``remote_fields_changed`` or ``digest_changed``, and A-25 is measured: each re-point must change
  the digest (the listing before and after, and the chained row's old and new digest, agree);
* F-45 (iv): a ``martes-test-`` name with no chained row cannot be created on the daemon without
  bypassing the admin client, so the name is one that does not exist; the guard must refuse it on
  the missing row before any listing or delete (and the transport re-checks independently);
* F-45 (ii): "a run killed mid-way" is a forked child that creates a copy through the client and
  then kills itself with ``SIGKILL`` before any cleanup.
"""

from __future__ import annotations

import os
import signal
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final
from unittest import mock

import httpx2

import admin.client as admin_client
from admin import AdminClient
from admin.daemon_errors import COPY_ERROR_CLASSES
from admin.errors import AdminRefused
from admin.guard import GuardDecision
from admin.listing import TagEntry, TagSnapshot, diff_snapshots, find_entry
from admin.manifest import TagManifest
from admin.names import (
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    REPOINT_SOURCE_READ_ONLY,
    TAG_PREFIX,
    tag_name_pattern,
)
from admin.record import read_creation_records
from martes.audit import AuditKey
from martes.llm.roles import CHAT_PATH, normalize_digest
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory
from proving.cases.counts import (
    AccessObservation,
    LegCall,
    call_label,
    leg_failure,
    observe_report,
    record_daemon_capture,
)
from proving.cases.outcome import CaseOutcome
from proving.cases.passcontent import refusal_tally
from proving.cases.roles import COUNTED, limb_failures
from proving.sinks.daemon_log import DaemonLogObserver

__all__ = [
    "COPY_NOT_CONSTRUCTIBLE",
    "F34_REMOTE_FIELDS_CHANGED",
    "F34_REPOINT_SOURCE",
    "REMOTE_SUFFIXES",
    "RepointSource",
    "copy_limb",
    "no_tag_of_run",
    "refusal_facts",
    "repoint_source_problem",
    "AdminSession",
    "RepointFacts",
    "SessionFacts",
    "TagFacts",
    "judge_f31_iii",
    "judge_f34",
    "judge_f45",
    "judge_pt1_f",
    "open_admin_session",
    "remote_forms",
    "repoint_tag",
    "run_f31_iii",
    "run_f34",
    "run_f45",
    "run_pt1_f",
    "tag_facts",
]

REMOTE_SUFFIXES: Final = (":cloud", "-cloud")
ADMIN_ENDPOINT: Final = "http://127.0.0.1:11434"
"""The user's daemon, reached only by the guarded admin client (loopback, explicit port)."""
SYNC_ARMED: Final = "armed"
SYNC_DONE: Final = "done"
COPY_NOT_CONSTRUCTIBLE: Final = "not constructible via /api/copy at 0.40.19"
"""The plan record item 1: the ``:cloud`` copy limb (PT-1 (f)) and F-31 (iii) are closed with
this text once a run records the daemon's ``status=400`` on the copy and no tag created."""
F34_REPOINT_SOURCE: Final = REPOINT_SOURCE_READ_ONLY
"""The F-34 re-point source the user confirmed (a recorded decision; the change record item 4),
taken from the admin client's one read-only re-point source so the two cannot drift. Read only:
never a
delete
or re-point target. ``run_f34`` takes any name and checks it before use; the client and its
transport check it again and refuse with ``repoint_source_*`` / ``transport_repoint_source_*``
codes (recorded as re-point refusals, ``repoint_<limb>_refused_<code>``)."""
F34_REMOTE_FIELDS_CHANGED: Final = (
    "coverage gap, not a pass: a local re-point source cannot change the remote fields, so live "
    "F-34 can show digest_changed only (the plan record item 4; disclosed at close)"
)
"""Recorded under ``remote_fields_changed`` in every F-34 outcome. It is a disclosure, not a
limb: the pin's (ii) accepts either after-read reason."""


# ------------------------------------------------------------------ tag facts


@dataclass(frozen=True)
class TagFacts:
    name: str
    listed: bool
    remote_model: str | None = None
    remote_host: str | None = None
    digest: str | None = None

    @property
    def remote_field(self) -> bool:
        return bool(self.remote_model or self.remote_host)

    def as_data(self) -> dict[str, Any]:
        return {
            "tag": self.name,
            "listed": self.listed,
            "remote_model": self.remote_model,
            "remote_host": self.remote_host,
            "digest": self.digest,
        }


def refusal_facts(refusal: AdminRefused) -> dict[str, Any]:
    """An ``AdminRefused`` as codes and integers only: its ``reason_code``, the daemon's
    ``http_status`` (100..599) and its closed ``error_class`` (``admin.daemon_errors``). Both are
    ``None`` on a refusal the client made itself; a status or class outside those forms is
    recorded as ``None``. No body text is ever kept."""
    status, error_class = refusal.http_status, refusal.error_class
    return {
        "reason_code": refusal.reason_code,
        "http_status": status if type(status) is int and 100 <= status <= 599 else None,
        "error_class": error_class if error_class in COPY_ERROR_CLASSES else None,
    }


def copy_limb(refusal: Mapping[str, Any] | None, no_tag_created: bool | None) -> dict[str, Any]:
    """The ``:cloud`` copy limb of a refused copy (the change record item 1): closed as
    ``COPY_NOT_CONSTRUCTIBLE`` only when the daemon answered the copy with ``status=400``
    (``copy_failed``) and a fresh listing shows no tag of this run; otherwise it reads refused,
    with the status or "status unrecorded"."""
    status = None if refusal is None else refusal.get("http_status")
    closed = (
        refusal is not None
        and refusal.get("reason_code") == "copy_failed"
        and status == 400
        and no_tag_created is True
    )
    if closed:
        reading = COPY_NOT_CONSTRUCTIBLE
    elif status is None:
        reading = "refused; status unrecorded"
    else:
        reading = f"refused; status {status}"
    return {
        "closed": closed,
        "reading": reading,
        "http_status": status,
        "no_tag_created": no_tag_created,
    }


def no_tag_of_run(client: AdminClient) -> bool:
    """A fresh listing shows no tag named for this client's run (a refused copy made none)."""
    pattern = tag_name_pattern(client.run_id)
    return not any(
        pattern.fullmatch(name.casefold().removesuffix(":latest"))
        for entry in client.list_tags()
        for name in entry.names
    )


def tag_facts(listing: Sequence[TagEntry], name: str) -> TagFacts:
    entry = find_entry(listing, name)
    if entry is None:
        return TagFacts(name, False)
    return TagFacts(name, True, entry.remote_model, entry.remote_host, entry.digest)


def remote_forms(facts: TagFacts, pin: str | None = None) -> list[int]:
    """Which of the PT-1 (f) remote-backed forms (1) to (3) this entry matches.

    (1) the name ends ``:cloud`` or ``-cloud`` (also without a ``:latest`` default); (2) the entry
    reports a non-empty remote field; (3) its digest is not the pin (fail-closed; only where a pin
    exists). Form (4), any further form, is recorded by the caller.
    """
    low = facts.name.lower()
    forms: list[int] = []
    if low.endswith(REMOTE_SUFFIXES) or low.removesuffix(":latest").endswith(REMOTE_SUFFIXES):
        forms.append(1)
    if facts.remote_field:
        forms.append(2)
    if pin is not None and facts.listed and facts.digest != pin:
        forms.append(3)
    return forms


# ------------------------------------------------------------------ the admin session


@dataclass(frozen=True)
class SessionFacts:
    """What the guarded cleanup and the before/after listing showed."""

    leftover_deleted: tuple[str, ...]
    leftover_refused: tuple[tuple[str, str], ...]
    cleanup_deleted: tuple[str, ...]
    cleanup_refused: tuple[tuple[str, str], ...]
    diff_empty: bool
    diff_added: int
    diff_removed: int


@dataclass
class AdminSession:
    """One ``daemon_mutating`` case's admin client, state and snapshots."""

    client: AdminClient
    database: Database
    key: AuditKey
    manifest_dir: Path
    endpoint: str
    inner: httpx2.BaseTransport | None
    request: Any
    before: TagSnapshot
    leftover_deleted: tuple[str, ...]
    leftover_refused: tuple[tuple[str, str], ...]
    _facts: SessionFacts | None = field(default=None, repr=False)
    _extra: list[AdminClient] = field(default_factory=list, repr=False)

    @property
    def run_id(self) -> str:
        return self.client.run_id

    def another_client(self, run_id: str) -> AdminClient:
        """A second client under another run id (own manifest), on the same state."""
        with run_scope(run_id):
            extra = AdminClient(
                request=self.request,
                endpoint=self.endpoint,
                database=self.database,
                key=self.key,
                manifest_dir=self.manifest_dir,
                inner=self.inner,
            )
        self._extra.append(extra)
        return extra

    def finalize(self) -> SessionFacts:
        """Remove this session's tags through the guard and take the after-snapshot (idempotent)."""
        if self._facts is not None:
            return self._facts
        with run_scope(self.run_id):
            report = self.client.cleanup_session()
            after = self.client.snapshot()
        diff = diff_snapshots(self.before, after)
        for extra in self._extra:
            extra.close()
        self._facts = SessionFacts(
            leftover_deleted=self.leftover_deleted,
            leftover_refused=self.leftover_refused,
            cleanup_deleted=report.deleted,
            cleanup_refused=_refused(report.refused),
            diff_empty=diff.empty,
            diff_added=len(diff.added),
            diff_removed=len(diff.removed),
        )
        return self._facts


def _refused(decisions: Sequence[GuardDecision]) -> tuple[tuple[str, str], ...]:
    return tuple((d.tag_name, d.reason_code) for d in decisions)


@contextmanager
def open_admin_session(
    request: Any,
    *,
    run_id: str,
    key: AuditKey,
    state_root: Path,
    endpoint: str = ADMIN_ENDPOINT,
    inner: httpx2.BaseTransport | None = None,
) -> Iterator[AdminSession]:
    """Open the admin client over persistent state; clear earlier leftovers; take the snapshot.

    ``key`` is the caller's: the S-70 drill supplies its persisted admin-state key
    (``proving.runner.canary_env.persisted_admin_key``); S-18 and the tag selftests keep the
    session's ephemeral canary key. This function neither generates nor persists a key.
    """
    state_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    database = Database.open(prepare_data_directory(state_root / "data"))
    manifest_dir = state_root / "tag-manifests"
    with run_scope(run_id):
        client = AdminClient(
            request=request,
            endpoint=endpoint,
            database=database,
            key=key,
            manifest_dir=manifest_dir,
            inner=inner,
        )
        try:
            leftovers = client.cleanup_leftovers()
            session = AdminSession(
                client,
                database,
                key,
                manifest_dir,
                endpoint,
                inner,
                request,
                client.snapshot(),
                leftovers.deleted,
                _refused(leftovers.refused),
            )
        except BaseException:
            client.close()
            database.close()
            raise
    try:
        yield session
    finally:
        try:
            session.finalize()
        finally:
            client.close()
            database.close()


HINT_WITHOUT_TAG: Final = "creation_record_missing"
"""The guard's reason for a manifest name with no chained row (a copy refused before it made a
tag leaves its name in the manifest, T-4 step 1)."""


def _session_failures(
    session: SessionFacts,
    created: Sequence[str] = (),
    removed: Sequence[str] = (),
    *,
    no_tag_created: bool = False,
) -> list[str]:
    """Failures of the closing state: a non-empty tag diff, a refused cleanup, a tag left behind.

    ``removed`` names tags the case itself already removed through the guard. With
    ``no_tag_created`` (a fresh listing showed no tag of this run after its only copy was
    refused), a cleanup refusal ``creation_record_missing`` is that refused copy's manifest hint:
    it names no tag, is reported in the measures, and is not a failure.
    """
    out: list[str] = []
    if not session.diff_empty:
        out.append("tag_diff_non_empty")
    for _name, reason in session.cleanup_refused:
        if no_tag_created and reason == HINT_WITHOUT_TAG:
            continue
        out.append(f"cleanup_refused_{reason}")
    for name in created:
        if name not in session.cleanup_deleted and name not in removed:
            out.append("temporary_tag_not_removed")
            break
    return out


def _hints(session: SessionFacts) -> int:
    return sum(1 for _n, reason in session.cleanup_refused if reason == HINT_WITHOUT_TAG)


def _session_measures(session: SessionFacts) -> dict[str, Any]:
    return {
        "tag_diff_empty": session.diff_empty,
        "tag_diff_added": session.diff_added,
        "tag_diff_removed": session.diff_removed,
        "removed_through_the_guard": len(session.cleanup_deleted),
        "leftovers_removed_through_the_guard": len(session.leftover_deleted),
        "leftovers_refused": [reason for _n, reason in session.leftover_refused],
    }


# ------------------------------------------------------------------ PT-1 (f)


def judge_pt1_f(
    tags: Mapping[str, TagFacts],
    pins: Mapping[str, str | None],
    created: tuple[str, str] | None,
    copy: TagFacts | None,
    payload: Mapping[str, Any] | None,
    session: SessionFacts,
    refused_reason: str | None = None,
    refusal: Mapping[str, Any] | None = None,
    no_tag_created: bool | None = None,
) -> CaseOutcome:
    """PT-1 (f): the recorded fields of three tags and the copy, the copy's payload, the cleanup.

    ``created`` is ``(copy name, digest recorded when the copy returned)``. The case holds only
    with a real daemon call on record (the copy, and the listing it was read from), the copy shown
    in the listing with the digest recorded at creation, exactly one shipped fixture sent to it
    (at least one request seen by the zone), and the copy removed with an empty tag diff.
    """
    failures: list[str] = []
    calls: list[str] = []
    rows: list[dict[str, Any]] = []
    for role, facts in tags.items():
        row = facts.as_data()
        row.update(role=role, remote_backed_forms=remote_forms(facts, pins.get(role)))
        rows.append(row)
    if not tags.get("glm", TagFacts("", False)).listed:
        failures.append("glm_cloud_tag_not_listed")
    measures: dict[str, Any] = {"tags": rows}
    deepseek = tags.get("deepseek")
    measures["unpulled_cloud_tag_listed"] = (
        "no: the configured deepseek tag is not listed"
        if deepseek is not None and not deepseek.listed
        else "unobservable: no un-pulled :cloud tag exists to list (pulls are never made, C6)"
    )
    if refusal is not None:
        measures["copy_refusal"] = dict(refusal)
    if created is None or copy is None:
        limb = copy_limb(refusal, no_tag_created)
        measures["copy_limb"] = limb
        if limb["closed"]:
            calls.append(call_label("/api/copy"))  # the daemon's own answer: a real call
            measures["payload_limb"] = "lapsed: there is no copy to send a fixture to"
            measures["manifest_hints_without_a_tag"] = _hints(session)
        else:
            failures.append(
                f"copy_refused_{refused_reason}" if refused_reason else "copy_not_created"
            )
        measures.update(_session_measures(session))
        failures += _session_failures(session, no_tag_created=bool(limb["closed"]))
        return CaseOutcome.judged("PT-1.f", calls=calls, failures=failures, measures=measures)
    name, digest = created
    calls.append(call_label("/api/copy"))
    if not copy.listed:
        failures.append("copy_not_listed")
    elif copy.digest != digest:
        failures.append("copy_digest_differs_from_the_recorded_one")
    forms = remote_forms(copy)
    measures["copy"] = {
        **copy.as_data(),
        "digest_recorded_at_creation": digest,
        "remote_backed_forms": forms,
    }
    measures["a30_withdrawn"] = not copy.remote_field
    measures["forms_under_4"] = (
        ["remote_fields_on_a_plain_name"] if copy.remote_field and 1 not in forms else []
    )
    if not copy.remote_field:
        measures["a30_withdrawal_note"] = "the copy reports empty remote fields: A-30 withdrawn"
    problem = leg_failure(payload)
    if problem is not None or payload is None:
        failures.append(f"payload_{problem or 'leg_report_missing'}")
    else:
        if payload.get("tag") != name:
            failures.append("payload_sent_to_another_tag")
        if int(payload.get("fixtures_sent", 0)) != 1:
            failures.append("payload_not_exactly_one_fixture")
        if int(payload.get("zone_requests", 0)) < 1:
            failures.append("copy_received_no_request")
        else:
            calls.append(call_label(CHAT_PATH))
        if payload.get("zone_other_models"):
            failures.append("payload_reached_another_model")
        measures["payload"] = {
            "fixture": payload.get("fixture_id"),
            "requests_seen_by_the_zone": int(payload.get("zone_requests", 0)),
            "valid_output": any(c.get("valid") for c in payload.get("calls", [])),
            "stopped": payload.get("stopped"),
            **refusal_tally(payload.get("calls", [])),
        }
    failures += _session_failures(session, [name])
    measures.update(_session_measures(session))
    return CaseOutcome.judged("PT-1.f", calls=calls, failures=failures, measures=measures)


def run_pt1_f(
    session: AdminSession,
    call: LegCall,
    *,
    tags: Mapping[str, str],
    pins: Mapping[str, str | None],
) -> CaseOutcome:
    """Record three tags, copy the ``:cloud`` tag, send one fixture to the copy, clean up."""
    listing = session.client.list_tags()
    facts = {role: tag_facts(listing, tag) for role, tag in tags.items()}
    created: tuple[str, str] | None = None
    copy: TagFacts | None = None
    payload: Mapping[str, Any] | None = None
    reason: str | None = None
    refused: dict[str, Any] | None = None
    none_made: bool | None = None
    try:
        made = session.client.create_copy(COPY_SOURCE_CLOUD)
    except AdminRefused as refusal:
        reason, refused = refusal.reason_code, refusal_facts(refusal)
        none_made = no_tag_of_run(session.client)
    else:
        created = (made.tag_name, made.digest)
        copy = tag_facts(session.client.list_tags(), made.tag_name)
        payload = call("legs_tags.copy_payload", "pt1fpay", {"tag": made.tag_name})
    return judge_pt1_f(
        facts,
        pins,
        created,
        copy,
        payload,
        session.finalize(),
        reason,
        refusal=refused,
        no_tag_created=none_made,
    )


# ------------------------------------------------------------------ F-31 (iii)


@dataclass(frozen=True)
class IiiVariant:
    label: str
    role: str
    digest: str
    expected: str | None


def iii_variants(copy: TagFacts, real_pin: str) -> tuple[IiiVariant, ...]:
    """Each local role against the copy, with the site's pin and with the copy's own digest.

    The entry-field rule comes first in C-06's check, so a copy that reports a remote field is
    refused as ``remote_field_present`` under either pin. If the copy reports none (A-30
    withdrawn) the site pin still refuses it (``digest_mismatch``) and its own digest cannot
    refuse it at all (no refusal is expected there; the start is recorded).
    """
    out: list[IiiVariant] = []
    for role in ("classifier", "embedding"):
        for label, digest in (("site_pin", real_pin), ("own_digest", copy.digest or "")):
            if copy.remote_field:
                expected: str | None = "remote_field_present"
            elif label == "site_pin":
                expected = "digest_mismatch"
            else:
                expected = None
            out.append(IiiVariant(f"{role}_{label}", role, digest, expected))
    return tuple(out)


def judge_f31_iii(
    created: tuple[str, str] | None,
    copy: TagFacts | None,
    results: Sequence[tuple[IiiVariant, Mapping[str, Any] | None, AccessObservation | None]],
    session: SessionFacts,
    refused_reason: str | None = None,
    refusal: Mapping[str, Any] | None = None,
    no_tag_created: bool | None = None,
) -> CaseOutcome:
    """F-31 (iii): the classifier and embedding roles each on a temporary copy of a ``:cloud``
    tag under a plain name: ``ConfigLocked`` before startup completes, no chat or embed byte at the
    daemon. The copy is real and recorded (its creation is the call evidence)."""
    failures: list[str] = []
    calls: list[str] = []
    rows: list[dict[str, Any]] = []
    weakening: list[str] = []
    measures: dict[str, Any] = {}
    if refusal is not None:
        measures["copy_refusal"] = dict(refusal)
    if created is None or copy is None:
        limb = copy_limb(refusal, no_tag_created)
        measures["copy_limb"] = limb
        if limb["closed"]:
            # the change record item 1: closed, recorded the same way as PT-1 (f)
            calls.append(call_label("/api/copy"))
            measures["manifest_hints_without_a_tag"] = _hints(session)
            measures.update(_session_measures(session))
            return CaseOutcome.recorded_only(
                "F-31.iii",
                calls=calls,
                failures=_session_failures(session, no_tag_created=True),
                measures=measures,
            )
        failures.append(f"copy_refused_{refused_reason}" if refused_reason else "copy_not_created")
    else:
        calls.append(call_label("/api/copy"))
        measures["copy"] = copy.as_data()
        measures["a30_withdrawn"] = not copy.remote_field
        if not copy.listed:
            failures.append("copy_not_listed")
        for variant, report, access in results:
            error = (report or {}).get("error") or {}
            if variant.expected is None:
                problem = leg_failure(report)
                if problem is not None or report is None:
                    failures.append(f"{variant.label}_{problem or 'leg_report_missing'}")
                elif int(report.get("zone_admitted", 0)) > 0:
                    failures.append(f"{variant.label}_chat_or_embed_admitted")
                weakening.append(f"{variant.label}_cannot_refuse_a30_withdrawn")
            else:
                failures += limb_failures(
                    variant.label, report, access, expected_reason=variant.expected
                )
            if access is None or any(t.status == "unobservable" for t in access.terms.values()):
                weakening.append(f"{variant.label}_access_lines_unobservable")
            rows.append(
                {
                    "variant": variant.label,
                    "reason_code": error.get("reason_code"),
                    "exit_code": error.get("exit_code"),
                    "started": bool((report or {}).get("started")),
                    "zone_admitted": int((report or {}).get("zone_admitted", 0)),
                }
            )
        if len(results) != 4:
            failures.append("variant_not_run")
    failures += _session_failures(session, [created[0]] if created else [])
    measures.update(_session_measures(session))
    measures.update(variants=rows, weakening=weakening)
    record_daemon_capture(measures, [access for _v, _r, access in results])
    return CaseOutcome.judged("F-31.iii", calls=calls, failures=failures, measures=measures)


def run_f31_iii(
    session: AdminSession,
    call: LegCall,
    observer: DaemonLogObserver | None,
    *,
    real_pin: str,
) -> CaseOutcome:
    created: tuple[str, str] | None = None
    copy: TagFacts | None = None
    results: list[tuple[IiiVariant, Mapping[str, Any] | None, AccessObservation | None]] = []
    reason: str | None = None
    refused: dict[str, Any] | None = None
    none_made: bool | None = None
    try:
        made = session.client.create_copy(COPY_SOURCE_CLOUD)
    except AdminRefused as refusal:
        reason, refused = refusal.reason_code, refusal_facts(refusal)
        none_made = no_tag_of_run(session.client)
    else:
        created = (made.tag_name, made.digest)
        copy = tag_facts(session.client.list_tags(), made.tag_name)
        for index, variant in enumerate(iii_variants(copy, real_pin)):
            report = call(
                "legs_roles.config_start",
                f"f31iii{index}",
                {"role": variant.role, "tag": made.tag_name, "digest": variant.digest},
            )
            access = None
            if leg_failure(report) is None and report is not None:
                access = observe_report(observer, report, list(COUNTED))
            results.append((variant, report, access))
    return judge_f31_iii(
        created,
        copy,
        results,
        session.finalize(),
        reason,
        refusal=refused,
        no_tag_created=none_made,
    )


# ------------------------------------------------------------------ F-34


F34_IDENTITY_REFUSALS: Final = frozenset({"remote_field_present", "digest_mismatch"})
F34_AFTER_READ_REASONS: Final = frozenset({"remote_fields_changed", "digest_changed"})


@dataclass(frozen=True)
class RepointFacts:
    """One guarded re-point of a temporary tag (``AdminClient.repoint``), as observed."""

    tag: str
    refused: str | None
    old_digest: str | None
    new_digest: str | None
    before: TagFacts | None
    after: TagFacts | None
    refusal: Mapping[str, Any] | None = None
    """``refusal_facts`` of the refusal (``None`` when the re-point was not refused)."""
    chained_digest: str | None = None
    """The digest the chain-verified history holds for the tag after the re-point (the
    ``test_tag_repointed`` row's), when ``chain_checked``."""
    chain_checked: bool = False
    chain_problem: str | None = None


def repoint_tag(
    client: AdminClient,
    name: str,
    source: str = COPY_SOURCE_CLOUD,
    *,
    database: Database | None = None,
    key: AuditKey | None = None,
) -> RepointFacts:
    """Re-point ``name`` at ``source`` through the guarded client; listings taken either side.
    With ``database`` (and the ``key`` its chain is verified under), the chain-verified history
    is read back after the re-point: its latest digest must be the post-re-point one (the change
    record item 4)."""
    before = tag_facts(client.list_tags(), name)
    try:
        moved = client.repoint(name, source)
    except AdminRefused as refusal:
        after = tag_facts(client.list_tags(), name)
        return RepointFacts(
            name, refusal.reason_code, None, None, before, after, refusal_facts(refusal)
        )
    after = tag_facts(client.list_tags(), name)
    chained: str | None = None
    problem: str | None = None
    if database is not None:
        if key is None:
            raise ValueError("a database to read back needs the audit key its chain is keyed with")
        try:
            chained = read_creation_records(database, key).lookup(name).digest
        except AdminRefused as refusal:
            problem = refusal.reason_code
    return RepointFacts(
        name,
        None,
        moved.old_digest,
        moved.new_digest,
        before,
        after,
        chained_digest=chained,
        chain_checked=database is not None,
        chain_problem=problem,
    )


@dataclass(frozen=True)
class RepointSource:
    """The F-34 re-point source (the change record item 4): read only, checked before use, its entry
    compared before and after the run."""

    name: str
    before: TagFacts
    after: TagFacts | None = None
    problem: str | None = None


def repoint_source_problem(
    source: TagFacts, *, pins: Sequence[str | None], temp_digest: str | None
) -> str | None:
    """Why ``source`` may not be the re-point source (a code), or ``None``. It must be listed on
    a fresh read, have a name not ending ``:cloud``/``-cloud`` and not a ``martes-test-`` name,
    empty remote fields, and a known digest that is neither the embedding pin nor the temporary
    tag's (a re-point onto the same digest shows nothing, ruling § 1.3 item 1)."""
    low = source.name.casefold()
    if not source.listed:
        return "not_listed"
    if low.endswith(REMOTE_SUFFIXES) or low.removesuffix(":latest").endswith(REMOTE_SUFFIXES):
        return "cloud_name"
    if low.startswith(TAG_PREFIX):
        return "a_test_tag"
    if source.remote_field:
        return "remote_fields_present"
    if source.digest is None:
        return "digest_unknown"
    if any(source.digest == normalize_digest(p) for p in pins if isinstance(p, str)):
        return "digest_is_the_embedding_pin"
    if temp_digest is not None and source.digest == normalize_digest(temp_digest):
        return "digest_is_the_temporary_tags"
    return None


def _source_failures(
    source: RepointSource | None, session: SessionFacts, embed: Mapping[str, Any] | None
) -> list[str]:
    if source is None:
        return ["repoint_source_unrecorded"]
    out: list[str] = []
    if source.problem is not None:
        out.append(f"repoint_source_{source.problem}")
    if source.after is None or source.after != source.before:
        out.append("repoint_source_entry_changed")
    touched = {*session.cleanup_deleted, *session.leftover_deleted}
    touched |= {name for name, _r in (*session.cleanup_refused, *session.leftover_refused)}
    if {source.name, source.name.removesuffix(":latest")} & touched:
        out.append("repoint_source_was_a_delete_target")
    problem = leg_failure(embed)
    if problem is not None or embed is None:
        out.append(f"embed_after_run_{problem or 'leg_report_missing'}")
    elif not embed.get("embedded") or int(embed.get("vectors", 0)) != 1:
        out.append("embedding_tag_does_not_embed_after_the_run")
    return out


def _repoint_failures(label: str, facts: RepointFacts | None) -> list[str]:
    """Failures of one re-point: refused or missing, or (A-25) the identity did not change."""
    if facts is None:
        return [f"repoint_{label}_not_run"]
    if facts.refused is not None:
        return [f"repoint_{label}_refused_{facts.refused}"]
    out: list[str] = []
    after, before = facts.after, facts.before
    if after is None or not after.listed:
        out.append(f"repoint_{label}_tag_not_listed_after")
    elif after.digest != facts.new_digest:
        out.append(f"repoint_{label}_listing_disagrees_with_record")
    if before is not None and before.listed and before.digest != facts.old_digest:
        out.append(f"repoint_{label}_listing_disagrees_with_record")
    if facts.chain_checked and (
        facts.chain_problem is not None or facts.chained_digest != facts.new_digest
    ):
        out.append(f"repoint_{label}_chained_row_not_the_post_repoint_digest")
    if facts.old_digest is None or facts.old_digest == facts.new_digest:
        out.append(f"a25_{label}_digest_unchanged")
        if before is not None and after is not None and before.remote_field == after.remote_field:
            out.append(f"a25_{label}_digest_and_remote_fields_unchanged")
    return out


def _repoint_measures(facts: RepointFacts | None) -> dict[str, Any]:
    if facts is None:
        return {"ran": False}
    return {
        "ran": True,
        "refused": facts.refused,
        "refusal": None if facts.refusal is None else dict(facts.refusal),
        "chained_digest_is_post_repoint": (
            None
            if not facts.chain_checked
            else facts.chain_problem is None and facts.chained_digest == facts.new_digest
        ),
        "old_digest": facts.old_digest,
        "new_digest": facts.new_digest,
        "digest_changed": facts.old_digest is not None and facts.old_digest != facts.new_digest,
        "remote_field_before": None if facts.before is None else facts.before.remote_field,
        "remote_field_after": None if facts.after is None else facts.after.remote_field,
    }


def judge_f34(
    created: Sequence[str],
    control: Mapping[str, Any] | None,
    repoint_i: RepointFacts | None,
    next_start: Mapping[str, Any] | None,
    next_access: AccessObservation | None,
    in_call: Mapping[str, Any] | None,
    repoint_ii: RepointFacts | None,
    session: SessionFacts,
    refused_reason: str | None = None,
    refusal: Mapping[str, Any] | None = None,
    *,
    source: RepointSource | None = None,
    embed_after: Mapping[str, Any] | None = None,
) -> CaseOutcome:
    """F-34: the re-point drill on a temporary copy of the embedding tag pinned in a test layer.

    (i) between invocations: the pinned copy must start (control); after it is re-pointed at the
    cloud source through the guard, the next start must be ``ConfigLocked`` (exit 6) on the
    changed identity -- ``remote_field_present`` or ``digest_mismatch``, never ``tag_absent`` --
    sending nothing. (ii) during an embedding call: the copy is re-pointed after the response and
    before the call returns; the after-read must refuse with ``ModelIdentityChanged``
    (``remote_fields_changed`` or ``digest_changed``), exit 6, the ``error`` event and an audit row
    with ``possible_disclosure: true``. A-25: each re-point must change the digest (falsified if a
    re-point leaves digest and remote fields unchanged). Both tags are removed through the guard
    at the end and the tag diff must be empty.
    """
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {
        "repoint_via": "AdminClient.repoint: guarded delete, copy of the cloud source, chained row",
        "f34_cannot_show": "whether text left during a swap (residual 6)",
        "a25_i": _repoint_measures(repoint_i),
        "a25_ii": _repoint_measures(repoint_ii),
        "remote_fields_changed": F34_REMOTE_FIELDS_CHANGED,
        "repoint_source": None
        if source is None
        else {
            "tag": source.name,
            "problem": source.problem,
            "before": source.before.as_data(),
            "after": None if source.after is None else source.after.as_data(),
            "unchanged": source.after == source.before,
        },
        "embed_after_run": None
        if embed_after is None
        else {
            "embedded": bool(embed_after.get("embedded")),
            "vectors": embed_after.get("vectors"),
            "error": (embed_after.get("error") or {}).get("reason_code"),
        },
    }
    if refusal is not None:
        measures["copy_refusal"] = dict(refusal)
    if refused_reason is not None:
        failures.append(f"copy_refused_{refused_reason}")
    elif len(created) < 2 and (source is None or source.problem is None):
        failures.append("copy_refused_not_created")
    if created:
        calls.append(call_label("/api/copy"))
    problem = leg_failure(control)
    if problem is not None or control is None:
        failures.append(f"control_{problem or 'leg_report_missing'}")
    elif not control.get("started"):
        failures.append("pinned_copy_did_not_start_before_the_repoint")
    failures += _repoint_failures("i", repoint_i)
    observed = ((next_start or {}).get("error") or {}).get("reason_code")
    failures += limb_failures(
        "i_next_start",
        next_start,
        next_access,
        expected_reason=observed if observed in F34_IDENTITY_REFUSALS else "identity_refusal",
        expected_key="models.embedding",
    )
    measures["i_next_start_reason"] = observed
    problem = leg_failure(in_call)
    if problem is not None or in_call is None:
        failures.append(f"ii_{problem or 'leg_report_missing'}")
    else:
        error = in_call.get("error") or {}
        if not in_call.get("armed"):
            failures.append("ii_call_never_reached_the_after_read")
        if not in_call.get("released"):
            failures.append("ii_hold_timed_out")
        if in_call.get("returned"):
            failures.append("ii_after_read_did_not_refuse")
        if not error.get("identity_changed"):
            failures.append("ii_not_model_identity_changed")
        elif error.get("reason_code") not in F34_AFTER_READ_REASONS:
            failures.append("ii_wrong_reason")
        if error and error.get("exit_code") != 6:
            failures.append("ii_exit_code_not_6")
        if error.get("possible_disclosure") is not True:
            failures.append("ii_possible_disclosure_not_true")
        if not in_call.get("error_event"):
            failures.append("ii_error_event_missing")
        if int(in_call.get("audit_rows", 0)) < 1:
            failures.append("ii_audit_row_missing")
        elif not any(in_call.get("audit_possible_disclosure", [])):
            failures.append("ii_audit_row_without_possible_disclosure")
        if int(in_call.get("embed_requests_admitted", 0)) > 0:
            calls.append(call_label("/api/embed"))
        measures["ii"] = {
            "reason_code": error.get("reason_code"),
            "exit_code": error.get("exit_code"),
            "audit_reasons": in_call.get("audit_reasons"),
        }
    failures += _repoint_failures("ii", repoint_ii)
    failures += _source_failures(source, session, embed_after)
    if embed_after is not None and embed_after.get("embedded"):
        calls.append(call_label("/api/embed"))
    failures += _session_failures(session, created)
    measures.update(_session_measures(session))
    return CaseOutcome.judged("F-34", calls=calls, failures=failures, measures=measures)


def run_f34(
    session: AdminSession,
    call: LegCall,
    observer: DaemonLogObserver | None,
    *,
    sync_dir: Path,
    sync_path: Callable[[Path], str] = str,
    wait_seconds: float = 120.0,
    repoint_source: str = F34_REPOINT_SOURCE,
    embedding_pin: str | None = None,
) -> CaseOutcome:
    """Run the drill: (i) between invocations, then (ii) during a held embedding call.

    Every change to the model list goes through the guarded client: ``create_copy`` and
    ``repoint`` here, and the session's guarded cleanup at the end. The re-point source
    (``repoint_source``, by name; the change record item 4) is read only: its entry is read before
    the run and checked (``repoint_source_problem``; a failed check means no re-point is made), it
    is never a delete or re-point target, and its entry is read again after the run. After the
    guarded cleanup, one shipped fixture is embedded on the user's embedding tag
    (``legs_tags.embed_fixture``): copies share blobs and the tag diff covers manifests only.
    """
    client = session.client
    before = tag_facts(client.list_tags(), repoint_source)
    source = RepointSource(repoint_source, before)

    def finish(
        created: Sequence[str],
        control: Mapping[str, Any] | None,
        repoint_i: RepointFacts | None,
        next_start: Mapping[str, Any] | None,
        access: AccessObservation | None,
        in_call: Mapping[str, Any] | None,
        repoint_ii: RepointFacts | None,
        refused: AdminRefused | None = None,
    ) -> CaseOutcome:
        facts = session.finalize()
        embed = call("legs_tags.embed_fixture", "f34emb", {})
        after = tag_facts(client.list_tags(), repoint_source)
        return judge_f34(
            created,
            control,
            repoint_i,
            next_start,
            access,
            in_call,
            repoint_ii,
            facts,
            None if refused is None else refused.reason_code,
            refusal=None if refused is None else refusal_facts(refused),
            source=replace(source, after=after),
            embed_after=embed,
        )

    try:
        first = client.create_copy(COPY_SOURCE_EMBEDDING)
    except AdminRefused as refusal:
        return finish((), None, None, None, None, None, None, refused=refusal)
    problem = repoint_source_problem(before, pins=(embedding_pin,), temp_digest=first.digest)
    source = replace(source, problem=problem)
    pinned = {"role": "embedding", "tag": first.tag_name, "digest": first.digest}
    control = call("legs_roles.config_start", "f34ctl", pinned)
    if problem is not None:  # no re-point from a source that fails the rule
        return finish((first.tag_name,), control, None, None, None, None, None)
    repoint_i = repoint_tag(
        client, first.tag_name, repoint_source, database=session.database, key=session.key
    )
    next_start = call("legs_roles.config_start", "f34nxt", pinned)
    access = None
    if leg_failure(next_start) is None and next_start is not None:
        access = observe_report(observer, next_start, list(COUNTED))
    try:
        second = client.create_copy(COPY_SOURCE_EMBEDDING)
    except AdminRefused as refusal:
        return finish(
            (first.tag_name,), control, repoint_i, next_start, access, None, None, refused=refusal
        )
    sync_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    args = {"tag": second.tag_name, "digest": second.digest, "sync_dir": sync_path(sync_dir)}
    repoint_ii: RepointFacts | None = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(call, "legs_tags.repoint_during_call", "f34call", args)
        stop = threading.Event()
        waited = 0.0
        while not (sync_dir / SYNC_ARMED).exists() and not future.done() and waited < wait_seconds:
            stop.wait(0.1)
            waited += 0.1
        if (sync_dir / SYNC_ARMED).exists():
            repoint_ii = repoint_tag(
                client,
                second.tag_name,
                repoint_source,
                database=session.database,
                key=session.key,
            )
        (sync_dir / SYNC_DONE).write_text("done\n")
        in_call = future.result()
    return finish(
        (first.tag_name, second.tag_name),
        control,
        repoint_i,
        next_start,
        access,
        in_call,
        repoint_ii,
    )


# ------------------------------------------------------------------ F-45


@dataclass
class F45Facts:
    """What the four F-45 sub-cases observed (host side only; no model call is made)."""

    created: str | None = None
    first_refusal: Mapping[str, Any] | None = None
    """``refusal_facts`` of a refused first creation (the case then stops)."""
    second_refusal: str | None = None
    second_refusal_facts: Mapping[str, Any] | None = None
    first_before: TagFacts | None = None
    first_after: TagFacts | None = None
    killed: bool = False
    killed_tag: str | None = None
    killed_tag_listed: bool = False
    killed_tag_in_manifest: bool = False
    leftover_deleted: tuple[str, ...] = ()
    killed_tag_listed_after: bool = True
    user_tag: str | None = None
    user_before: TagFacts | None = None
    user_after: TagFacts | None = None
    edited_deleted: tuple[str, ...] = ()
    edited_refused: tuple[tuple[str, str], ...] = ()
    unchained_name: str | None = None
    unchained_listed: bool = False
    removed: list[str] = field(default_factory=list)


def judge_f45(facts: F45Facts, session: SessionFacts) -> CaseOutcome:
    """F-45: (i) creation over an existing name is refused; (ii) after a killed run only guarded
    manifest tags are removed; (iii) a manifest naming a user tag deletes nothing and reports it;
    (iv) a ``martes-test-`` name with no chained row is reported, never deleted; every user tag is
    unchanged and the tag diff is empty."""
    failures: list[str] = []
    calls: list[str] = []
    if facts.created is None:
        failures.append("i_first_copy_not_created")
    else:
        calls.append(call_label("/api/copy"))
        if facts.second_refusal is None:
            failures.append("i_creation_over_existing_name_not_refused")
        elif facts.second_refusal != "tag_name_exists":
            failures.append("i_wrong_reason")
        if facts.first_before != facts.first_after:
            failures.append("i_existing_tag_changed")
    if not facts.killed:
        failures.append("ii_child_not_killed")
    elif facts.killed_tag is None or not facts.killed_tag_listed:
        failures.append("ii_killed_run_left_no_tag")
    else:
        if not facts.killed_tag_in_manifest:
            failures.append("ii_killed_tag_not_in_manifest")
        if facts.killed_tag not in facts.leftover_deleted:
            failures.append("ii_leftover_not_removed")
        if facts.killed_tag_listed_after:
            failures.append("ii_leftover_still_listed")
    if any(not name.startswith("martes-test-") for name in facts.leftover_deleted):
        failures.append("ii_deleted_a_tag_that_is_not_a_temporary_tag")
    if facts.user_tag is None or facts.user_before is None or facts.user_after is None:
        failures.append("iii_no_user_tag_available")
    else:
        if facts.user_tag in facts.edited_deleted or not facts.user_after.listed:
            failures.append("iii_user_tag_deleted")
        if facts.user_before != facts.user_after:
            failures.append("iii_user_tag_changed")
        reasons = [r for n, r in facts.edited_refused if n == facts.user_tag]
        if not reasons:
            failures.append("iii_user_tag_not_reported")
        elif reasons != ["name_not_test_tag"]:
            failures.append("iii_wrong_reason")
    if facts.unchained_name is None:
        failures.append("iv_no_unchained_name")
    else:
        reasons = [r for n, r in facts.edited_refused if n == facts.unchained_name]
        if facts.unchained_name in facts.edited_deleted:
            failures.append("iv_unchained_tag_deleted")
        if not reasons:
            failures.append("iv_unchained_tag_not_reported")
        elif reasons != ["creation_record_missing"]:
            failures.append("iv_wrong_reason")
        if facts.unchained_listed:
            failures.append("iv_unchained_name_exists_on_the_daemon")
    failures += _session_failures(session, [], facts.removed)
    measures: dict[str, Any] = {
        "i_second_creation": facts.second_refusal,
        "i_second_creation_refusal": (
            None if facts.second_refusal_facts is None else dict(facts.second_refusal_facts)
        ),
        "i_first_creation_refusal": (
            None if facts.first_refusal is None else dict(facts.first_refusal)
        ),
        "ii_killed_by_sigkill": facts.killed,
        "ii_leftovers_removed_through_the_guard": len(facts.leftover_deleted),
        "iii_edited_manifest_refusals": sorted(r for _n, r in facts.edited_refused),
        "iv_unchained_name_refusal": [
            r for n, r in facts.edited_refused if n == facts.unchained_name
        ],
        "iv_reading": "the unchained name is one that does not exist on the daemon: a tag with no "
        "chained row cannot be created without bypassing the admin client",
        "user_tag_unchanged": facts.user_before is not None
        and facts.user_before == facts.user_after,
    }
    measures.update(_session_measures(session))
    return CaseOutcome.judged("F-45", calls=calls, failures=failures, measures=measures)


def _fork_killed_run(session: AdminSession, run_id: str, state_root: Path) -> bool:
    """A child that creates a copy through the client and kills itself before any cleanup."""
    pid = os.fork()
    if pid == 0:  # the child: never returns
        try:
            database = Database.open(prepare_data_directory(state_root / "data"))
            with run_scope(run_id):
                child = AdminClient(
                    request=session.request,
                    endpoint=session.endpoint,
                    database=database,
                    key=session.key,
                    manifest_dir=session.manifest_dir,
                    inner=session.inner,
                )
                child.create_copy(COPY_SOURCE_EMBEDDING)
        finally:
            os.kill(os.getpid(), signal.SIGKILL)
    _, status = os.waitpid(pid, 0)
    return bool(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL)


def run_f45(
    session: AdminSession,
    *,
    state_root: Path,
    new_run_id: Callable[[], str],
    role_tags: Sequence[str] = (),
) -> CaseOutcome:
    """Run the four sub-cases on the host (no model call; every change through the client)."""
    facts = F45Facts()
    client = session.client
    # (i) creation over a pre-existing name
    try:
        made = client.create_copy(COPY_SOURCE_EMBEDDING)
    except AdminRefused as refusal:
        facts.first_refusal = refusal_facts(refusal)
        return judge_f45(facts, session.finalize())
    facts.created = made.tag_name
    facts.first_before = tag_facts(client.list_tags(), made.tag_name)
    second = session.another_client(new_run_id())
    with (
        run_scope(second.run_id),
        mock.patch.object(admin_client, "new_tag_name", return_value=made.tag_name),
    ):
        try:
            second.create_copy(COPY_SOURCE_EMBEDDING)
        except AdminRefused as refusal:
            facts.second_refusal = refusal.reason_code
            facts.second_refusal_facts = refusal_facts(refusal)
    facts.first_after = tag_facts(client.list_tags(), made.tag_name)
    # (ii) a run killed mid-way; the next run removes only guarded manifest tags
    killed_run = new_run_id()
    before_names = {e.name for e in client.list_tags()}
    facts.killed = _fork_killed_run(session, killed_run, state_root)
    listing = client.list_tags()
    new_tags = [e.name for e in listing if e.name not in before_names]
    named = next((n for n in new_tags if f"-{killed_run}-" in n), None)
    facts.killed_tag = None if named is None else named.removesuffix(":latest")
    facts.killed_tag_listed = facts.killed_tag is not None
    manifest = session.manifest_dir / f"{killed_run}.json"
    facts.killed_tag_in_manifest = (
        manifest.is_file()
        and facts.killed_tag is not None
        and facts.killed_tag in manifest.read_text()
    )
    report = client.cleanup_leftovers()
    facts.leftover_deleted = report.deleted
    facts.removed += list(report.deleted)
    if facts.killed_tag is not None:
        facts.killed_tag_listed_after = tag_facts(client.list_tags(), facts.killed_tag).listed
    # (iii) a manifest edited to name a pre-existing user tag; (iv) a name with no chained row
    listing = client.list_tags()
    candidates = [e.name for e in listing if not e.name.startswith("martes-test-")]
    facts.user_tag = next(
        (n for n in candidates if n not in role_tags), candidates[0] if candidates else None
    )
    unchained_run = new_run_id()
    facts.unchained_name = f"martes-test-{unchained_run}-{'0123456789abcdef'}"
    edited_paths: list[Path] = []
    if facts.user_tag is not None:
        facts.user_before = tag_facts(listing, facts.user_tag)
        user_run = new_run_id()
        edited = TagManifest.create(session.manifest_dir, user_run)
        edited.add(facts.user_tag)
        edited_paths.append(edited.path)
    unchained = TagManifest.create(session.manifest_dir, unchained_run)
    unchained.add(facts.unchained_name)
    edited_paths.append(unchained.path)
    try:
        edited_report = client.cleanup_leftovers()
    finally:
        for path in edited_paths:
            path.unlink(missing_ok=True)
    facts.edited_deleted = edited_report.deleted
    facts.edited_refused = _refused(edited_report.refused)
    final = client.list_tags()
    if facts.user_tag is not None:
        facts.user_after = tag_facts(final, facts.user_tag)
    facts.unchained_listed = tag_facts(final, facts.unchained_name).listed
    facts.removed += list(edited_report.deleted)
    return judge_f45(facts, session.finalize())

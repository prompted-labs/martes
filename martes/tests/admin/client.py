"""The test-only admin client (design T-4 "Temporary test tags" steps 1 to 7; A13).

The client is the only code in martes that may change the user's model list, and it can do
exactly two things to it: **copy** a fixed source tag to a temporary name (an absent one; the
drill's overwrite is the one named exception below), and **delete** a temporary tag that passes
the guard. It has no pull, push, create, run, generate,
chat, embed, stop or unguarded delete, and its transport has no route for any of them.

Protocol (T-4):

Plus one composite, ``repoint`` (F-34 / A-25): make a tag **this run created** point at a
fixed source's model under the same name. It is a guarded delete of that tag followed by an
ordinary copy to the then-absent name, plus a chained ``test_tag_repointed`` row (old and new
digest). An ordinary copy never names an existing destination: the transport's "a copy
destination must be absent" rule holds for ``create_copy`` and ``repoint``.

**The S-70 drill pair** (a recorded decision; the change record): ``create_drill_copy`` copies
``qwen3:4b`` (and only it) to a test name; ``overwrite_repoint`` copies ``gpt-oss-safeguard:20b``
(and only it) *onto* that name. ``/api/copy`` onto an existing name overwrites it, so the
drill is two copies and, afterwards, one guarded delete: no delete in the middle. The overwrite is
the one copy the transport lets name an existing destination, and only a tag the delete guard
would pass (this run's, an accepted chained history, listed digest equal to the latest). Both
sources must be listed plain (no remote field): zero cloud calls. A failure at or after a copy
carries the leftover test name on ``AdminRefused.leftover_tag``. Every guarded delete is chained
as a ``test_tag_deleted`` row (FU-M0-51).

1. ``create_copy`` names the tag ``martes-test-<run_id>-<hex>`` and writes the name to this
   session's manifest **before** creating it;
2. it refuses if the fresh listing already holds that name (exactly or case-folded): the daemon
   silently overwrites a copy destination, so this check is what keeps existing tags intact;
3. it creates only by ``POST /api/copy`` from one of the two copy constants;
4. (payloads to the copy are the proving case's business, through the product client: this
   client sends nothing to a model);
5. ``cleanup_session`` deletes every name in this session's manifest through the guard, and is
   meant for the case's ``finally`` block;
6. ``cleanup_leftovers`` does the same for names in earlier sessions' manifests;
7. ``snapshot`` and ``admin.listing.diff_snapshots`` compare the full listing before and after.

When the copy returns, the client reads the new entry's digest and appends the C-22
``test_tag_created`` row (C2). Every delete re-reads the chain and the listing, then asks the
guard (``admin.guard``); only a ``guard_passed`` decision is sent, and the transport re-checks it
independently. Every refusal is **reported** (a ``GuardDecision``), never escalated into a
deletion. The chain or the list being unreadable is a refusal like any other.

The network leg is the ``inner`` transport parameter (default ``httpx2.HTTPTransport``); offline
tests pass an in-process fake. It sits behind ``AdminTransport``, so it never sees a request the
transport refused.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from types import TracebackType
from typing import Final
from urllib.parse import urlsplit

import httpx2

from admin.daemon_errors import classify_copy_failure
from admin.errors import AdminRefused
from admin.guard import GuardDecision, check_delete, check_orphan_delete, refusal
from admin.listing import TagEntry, TagSnapshot, find_entry, name_is_absent, parse_tags, snapshot_of
from admin.log import admin_log
from admin.manifest import TagManifest, open_manifest, scan_manifests
from admin.names import (
    COPY_SOURCE_EMBEDDING,
    COPY_SOURCES,
    DRILL_CREATE_SOURCE,
    DRILL_OVERWRITE_SOURCE,
    READ_ONLY_REPOINT_SOURCES,
    REPOINT_SOURCES,
    TAG_PREFIX,
    check_run_id,
    new_tag_name,
    run_id_of,
    tag_name_pattern,
)
from admin.record import (
    CreationRecord,
    creation_writer,
    read_chain_tag_names,
    read_creation_records,
    record_creation,
    record_deletion,
    record_orphan_deletion,
    record_repoint,
)
from admin.session import require_daemon_mutating_session
from admin.transport import AdminTransport
from martes.audit import AuditKey
from martes.obs import counter, current_run_id
from martes.state import Database

__all__ = [
    "AdminClient",
    "CleanupReport",
    "CreatedTag",
    "OrphanDeletion",
    "RepointedTag",
    "check_orphan_delete",
    "require_loopback_endpoint",
]

DEFAULT_TIMEOUT_S: Final = 30.0
_LOOPBACK: Final = frozenset({"127.0.0.1", "::1", "localhost"})
_log = admin_log()


def require_loopback_endpoint(endpoint: object) -> str:
    """Refuse any endpoint whose host is not exactly ``127.0.0.1``, ``::1`` or ``localhost``.

    The client's own check (S28-10), made at construction before the transport, the HTTP client
    or the manifest exist. It parses with ``urllib.parse``, independently of the transport's
    ``httpx2`` parse (``admin.transport.parse_endpoint``), and both must accept.
    """
    if not isinstance(endpoint, str):
        raise AdminRefused("endpoint_not_loopback")
    try:
        parts = urlsplit(endpoint)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise AdminRefused("endpoint_not_loopback") from None
    if parts.scheme != "http" or host not in _LOOPBACK or port is None:
        raise AdminRefused("endpoint_not_loopback")
    return endpoint


def _copy_failed(response: httpx2.Response, source: str) -> AdminRefused:
    """``copy_failed`` carrying the daemon's status and a closed error class (never its text)."""
    status, error_class = classify_copy_failure(response, source=source)
    counter("admin_copy_failed_count").add(
        1, http_status=status if status is not None else 0, error_class=error_class
    )
    _log.warning("admin_copy_failed", reason_code=error_class)
    return AdminRefused("copy_failed", http_status=status, error_class=error_class)


_REMOTE_SUFFIXES: Final = (":cloud", "-cloud")


def _require_read_only_source(
    listing: tuple[TagEntry, ...], source: str, temporary_digest: str
) -> None:
    """The pre-use checks on the read-only re-point source (the change record), on one read.

    A plain name (not a ``:cloud``/``-cloud`` form, not a temporary name), empty remote fields,
    a usable digest, and a digest that differs from both the embedding tag's and the temporary
    tag's recorded one. Any doubt refuses; nothing has been sent for the copy yet.
    """
    low = source.casefold()
    if low.endswith(_REMOTE_SUFFIXES) or low.removesuffix(":latest").endswith(_REMOTE_SUFFIXES):
        raise AdminRefused("repoint_source_cloud_name")
    if low.startswith(TAG_PREFIX):
        raise AdminRefused("repoint_source_a_test_tag")
    entry = find_entry(listing, source)
    if entry is None:
        raise AdminRefused("copy_source_absent")
    if entry.remote_model or entry.remote_host:
        raise AdminRefused("repoint_source_remote_fields")
    if entry.digest is None:
        raise AdminRefused("repoint_source_digest_unverifiable")
    embedding = find_entry(listing, COPY_SOURCE_EMBEDDING)
    if embedding is None or embedding.digest is None:
        raise AdminRefused("repoint_source_pin_unverifiable")
    if entry.digest == embedding.digest:
        raise AdminRefused("repoint_source_digest_is_the_embedding_pin")
    if entry.digest == temporary_digest:
        raise AdminRefused("repoint_source_digest_is_the_temporary_tags")


@dataclass(frozen=True)
class CreatedTag:
    tag_name: str
    source: str
    digest: str
    record: CreationRecord


@dataclass(frozen=True)
class RepointedTag:
    """A re-pointed tag: same name, now the source's content; ``record`` is its new history."""

    tag_name: str
    source: str
    old_digest: str
    new_digest: str
    record: CreationRecord


@dataclass(frozen=True)
class CleanupReport:
    """One decision per name considered, plus manifest files that could not be read."""

    decisions: tuple[GuardDecision, ...]
    unreadable_manifests: tuple[Path, ...] = ()

    @property
    def deleted(self) -> tuple[str, ...]:
        return tuple(d.tag_name for d in self.decisions if d.allowed)

    @property
    def refused(self) -> tuple[GuardDecision, ...]:
        return tuple(d for d in self.decisions if not d.allowed)

    @property
    def unrecorded(self) -> tuple[str, ...]:
        """Names the daemon deleted but whose chained ``test_tag_deleted`` row was not written."""
        return tuple(d.tag_name for d in self.decisions if d.allowed and not d.audit_recorded)


@dataclass(frozen=True)
class OrphanDeletion:
    """One delete under the orphan rule (SEC-R4-02b): what was removed and what the chain holds.

    ``decision`` is the orphan authorizer's verdict (``check_orphan_delete``), never
    ``check_delete``'s. ``digest`` is the digest the live listing carried. ``audit_recorded`` is
    False when the daemon deleted the tag but the chained ``test_tag_orphan_deleted`` row could
    not be written -- the K2-over-K1 state refuses every append at the tail check. In that case
    ``record_reason_code`` names why, and the delete is **less** audited than a normal delete:
    the caller must persist ``tag_name`` and ``digest`` to a durable artifact, never describe it
    as recorded (D18 §1.6; G2 delta-17 §2.4).
    """

    tag_name: str
    digest: str | None
    decision: GuardDecision
    audit_recorded: bool = True
    record_reason_code: str | None = None

    @property
    def deleted(self) -> bool:
        return self.decision.allowed


class AdminClient:
    """Copy and guarded delete of temporary tags, for one S-18 ``daemon_mutating`` case.

    Construction runs the session gate (``admin.session``), refuses any endpoint that is not
    loopback (``require_loopback_endpoint``; the transport re-checks independently), takes the
    run id from the active C-23 run scope, registers both history kinds on its own audit writer
    and creates this run's manifest in ``manifest_dir``.
    """

    def __init__(
        self,
        *,
        request: object,
        endpoint: str,
        database: Database,
        key: AuditKey,
        manifest_dir: Path,
        inner: httpx2.BaseTransport | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        require_daemon_mutating_session(request)
        require_loopback_endpoint(endpoint)
        run_id = current_run_id()
        if run_id is None:
            raise AdminRefused("run_scope_missing")
        self._run_id = check_run_id(run_id)
        self._database = database
        self._key = key
        self._writer = creation_writer(database, key)
        self._manifest_dir = manifest_dir
        # Every compensating orphan delete this client carried out (F-2). The caller persists
        # the entries to a durable artifact; they are not themselves the audit record.
        self._compensations: list[OrphanDeletion] = []
        transport = AdminTransport(
            endpoint=endpoint, run_id=self._run_id, database=database, key=key, inner=inner
        )
        transport.enable_orphan_path(manifest_dir)
        self._http = httpx2.Client(
            transport=transport,
            base_url=endpoint,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout_s,
        )
        try:
            self._manifest = TagManifest.create(manifest_dir, self._run_id)
        except BaseException:
            self._http.close()
            raise

    # -- context --------------------------------------------------------------------------

    def __enter__(self) -> AdminClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def manifest(self) -> TagManifest:
        return self._manifest

    # -- reads ----------------------------------------------------------------------------

    def list_tags(self) -> tuple[TagEntry, ...]:
        """``GET /api/tags``, parsed strictly. Refuses (``tag_list_unreadable``) on any doubt."""
        response = self._send("GET", "/api/tags", None)
        if response.status_code != 200:
            raise AdminRefused("tag_list_unreadable")
        return parse_tags(response.content)

    def snapshot(self) -> TagSnapshot:
        """The full listing (names, digests, remote fields) for the before-and-after diff."""
        return snapshot_of(self.list_tags())

    def probe_show_absent(self) -> int:
        """``POST /api/show`` on a fresh, never-created temporary name; return the status code.

        The name is checked absent from a fresh listing first (here and in the transport).
        """
        name = new_tag_name(self._run_id)
        if not name_is_absent(self.list_tags(), name):
            raise AdminRefused("show_name_listed")
        return self._send("POST", "/api/show", {"model": name}).status_code

    # -- copy -----------------------------------------------------------------------------

    def create_copy(self, source: str) -> CreatedTag:
        """Copy ``source`` (one of the two constants) to a fresh temporary name and record it."""
        if source not in COPY_SOURCES:
            raise AdminRefused("copy_source_not_allowed")
        return self._create(source, plain_source=False)

    def create_drill_copy(self) -> CreatedTag:
        """Copy ``qwen3:4b`` (the S-70 drill's creation source, and only it) to a test name.

        The source must be listed plain: a remote field would make the copy a cloud proxy, and
        the drill makes zero cloud calls (a recorded decision).
        """
        return self._create(DRILL_CREATE_SOURCE, plain_source=True)

    def _create(self, source: str, *, plain_source: bool) -> CreatedTag:
        name = new_tag_name(self._run_id)
        self._manifest.add(name)  # T-4 step 1: the name is on disk before the tag exists
        listing = self.list_tags()
        entry = find_entry(listing, source)
        if entry is None:
            raise AdminRefused("copy_source_absent")
        if plain_source and (entry.remote_model or entry.remote_host):
            raise AdminRefused("drill_source_remote_fields")
        if not name_is_absent(listing, name):
            raise AdminRefused("tag_name_exists")
        # ``leftover`` is the name the refusal reports. It stays set until the tag is proven
        # removed; a successful compensation clears it, so the caller is never told about a
        # leftover that no longer exists (F-2; A-i limb 6).
        leftover: str | None = name
        try:
            response = self._send("POST", "/api/copy", {"source": source, "destination": name})
            if response.status_code != 200:
                raise _copy_failed(response, source)
            created = find_entry(self.list_tags(), name)
            if created is None:
                raise AdminRefused("copy_not_listed")
            if created.digest is None:
                raise AdminRefused("digest_unverifiable")
            try:
                record = record_creation(
                    self._writer, run_id=self._run_id, tag_name=name, digest=created.digest
                )
            except AdminRefused:
                # F-2: the row could not be written after a 200 copy whose listing entry
                # exists. Compensate through the ORPHAN authorizer, never check_delete (which
                # cannot pass a zero-row name), then re-raise the creation refusal.
                compensation = self._compensate(name)
                if compensation.deleted:
                    leftover = None  # the tag is gone; nothing is left behind
                elif compensation.decision.reason_code == "manifest_unreadable":
                    # FU-M1-120 F2: the refusal is the manifest directory's, not the creation
                    # record's. Name that cause on the error the caller sees, so the diagnostic
                    # does not send an operator to a chain that is fine.
                    raise AdminRefused(
                        "creation_record_refused_manifest_unreadable",
                        leftover_tag=leftover,
                    ) from None
                raise
            stored = read_creation_records(self._database, self._key).lookup(name)
            if stored.row_hash != record.row_hash or stored.digest != created.digest:
                raise AdminRefused("creation_record_unreadable")
        except AdminRefused as error:
            if leftover is None:
                raise
            raise error.with_leftover(name) from None
        counter("admin_tags_created_count").add()
        return CreatedTag(tag_name=name, source=source, digest=created.digest, record=stored)

    # -- re-point -------------------------------------------------------------------------

    def repoint(self, tag_name: str, source: str) -> RepointedTag:
        """Re-point ``tag_name`` (a tag this run created) at ``source`` (a copy constant).

        Steps, each failing closed with ``AdminRefused``:

        1. ``tag_name`` fullmatches this run's pattern and its chained history is accepted;
           ``source`` is a copy constant listed now (checked before anything changes);
        2. the tag is deleted **through the guard** (every delete check applies, including the
           current digest equalling the latest recorded one); a refusal is raised as
           ``repoint_delete_refused_<reason>`` and nothing has changed;
        3. the name goes back into this session's manifest (before the copy, T-4 step 1);
        4. a fresh listing must show the name absent (exactly and case-folded), then the copy is
           sent; the transport re-checks source, pattern and absence independently;
        5. the new entry's digest is read and a ``test_tag_repointed`` row (old, new) appended,
           then read back through the chain-verified reader.

        If step 4 or 5 fails after the delete, the tag is gone or unrecorded: it is never left
        deletable on a wrong record (an unrecorded re-creation fails the guard's digest check).
        """
        if (
            not isinstance(tag_name, str)
            or tag_name_pattern(self._run_id).fullmatch(tag_name) is None
        ):
            raise AdminRefused("repoint_not_this_run")
        if source not in REPOINT_SOURCES:
            raise AdminRefused("copy_source_not_allowed")
        old = read_creation_records(self._database, self._key).lookup(tag_name)
        if old.run_id != self._run_id:
            raise AdminRefused("repoint_not_this_run")
        before = self.list_tags()
        if find_entry(before, source) is None:
            raise AdminRefused("copy_source_absent")
        if source in READ_ONLY_REPOINT_SOURCES:
            _require_read_only_source(before, source, old.digest)
        removed = self.delete(tag_name)
        if not removed.allowed:
            raise AdminRefused(f"repoint_delete_refused_{removed.reason_code}")
        self._manifest.add(tag_name)
        listing = self.list_tags()
        if find_entry(listing, source) is None:
            raise AdminRefused("copy_source_absent")
        if source in READ_ONLY_REPOINT_SOURCES:
            _require_read_only_source(listing, source, old.digest)  # again, on the fresh read
        if not name_is_absent(listing, tag_name):
            raise AdminRefused("tag_name_exists")
        try:
            response = self._send("POST", "/api/copy", {"source": source, "destination": tag_name})
            if response.status_code != 200:
                raise _copy_failed(response, source)
            entry = find_entry(self.list_tags(), tag_name)
            if entry is None:
                raise AdminRefused("copy_not_listed")
            if entry.digest is None:
                raise AdminRefused("digest_unverifiable")
            row = record_repoint(
                self._writer,
                run_id=self._run_id,
                tag_name=tag_name,
                old_digest=old.digest,
                new_digest=entry.digest,
            )
            stored = read_creation_records(self._database, self._key).lookup(tag_name)
            if stored.row_hash != row.row_hash or stored.digest != entry.digest:
                raise AdminRefused("repoint_record_unreadable")
        except AdminRefused as error:
            raise error.with_leftover(tag_name) from None
        counter("admin_tags_repointed_count").add()
        return RepointedTag(
            tag_name=tag_name,
            source=source,
            old_digest=old.digest,
            new_digest=entry.digest,
            record=stored,
        )

    def overwrite_repoint(self, tag_name: str) -> RepointedTag:
        """Re-point ``tag_name`` in place with ``gpt-oss-safeguard:20b`` (the S-70 drill).

        ``/api/copy`` onto an existing destination overwrites it (C-1 (d)), so this is one
        copy and no delete: the drill's only delete stays the final guarded one (a recorded
        decision). The
        source is the fixed ``DRILL_OVERWRITE_SOURCE``; there is no parameter for another.

        Refuses, before anything is sent, unless the guard's own preconditions hold for
        ``tag_name`` (this run's pattern, in the manifest, an accepted chained history, listed
        once with a digest equal to the history's latest: a tag the guard would let you delete)
        and the source is plain-listed, with no remote field and a different digest. The
        transport re-checks all of it independently. After the copy the new digest must differ
        from the old (``overwrite_not_applied`` otherwise: the daemon did not overwrite) and a
        ``test_tag_repointed`` row (old, new) is appended and read back. A failure at or after
        the copy carries the leftover test name (``AdminRefused.leftover_tag``).
        """
        if (
            not isinstance(tag_name, str)
            or tag_name_pattern(self._run_id).fullmatch(tag_name) is None
        ):
            raise AdminRefused("repoint_not_this_run")
        decision, listing = self._decide(tag_name)
        if not decision.allowed or decision.record is None:
            raise AdminRefused(f"repoint_overwrite_refused_{decision.reason_code}")
        old = decision.record
        source = DRILL_OVERWRITE_SOURCE
        source_entry = find_entry(listing, source)
        if source_entry is None:
            raise AdminRefused("copy_source_absent")
        if source_entry.remote_model or source_entry.remote_host:
            raise AdminRefused("drill_source_remote_fields")
        if source_entry.digest is None:
            raise AdminRefused("digest_unverifiable")
        if source_entry.digest == old.digest:
            raise AdminRefused("overwrite_source_digest_is_the_temporary_tags")
        try:
            response = self._send("POST", "/api/copy", {"source": source, "destination": tag_name})
            if response.status_code != 200:
                raise _copy_failed(response, source)
            entry = find_entry(self.list_tags(), tag_name)
            if entry is None:
                raise AdminRefused("copy_not_listed")
            if entry.digest is None:
                raise AdminRefused("digest_unverifiable")
            if entry.digest == old.digest:
                raise AdminRefused("overwrite_not_applied")
            row = record_repoint(
                self._writer,
                run_id=self._run_id,
                tag_name=tag_name,
                old_digest=old.digest,
                new_digest=entry.digest,
            )
            stored = read_creation_records(self._database, self._key).lookup(tag_name)
            if stored.row_hash != row.row_hash or stored.digest != entry.digest:
                raise AdminRefused("repoint_record_unreadable")
        except AdminRefused as error:
            raise error.with_leftover(tag_name) from None
        counter("admin_tags_repointed_count").add()
        return RepointedTag(
            tag_name=tag_name,
            source=source,
            old_digest=old.digest,
            new_digest=entry.digest,
            record=stored,
        )

    # -- guarded delete -------------------------------------------------------------------

    def delete(self, tag_name: str) -> GuardDecision:
        """Delete ``tag_name`` only if the guard passes it; otherwise report why not."""
        decision, _listing = self._decide(tag_name)
        if not decision.allowed:
            if decision.reason_code == "tag_absent":
                self._forget(decision.tag_name)
            return self._refused(decision)
        try:
            response = self._send("DELETE", "/api/delete", {"model": decision.tag_name})
        except AdminRefused as error:
            return self._refused(refusal(tag_name, error.reason_code))
        if response.status_code != 200:
            return self._refused(refusal(tag_name, "delete_failed"))
        self._forget(decision.tag_name)
        counter("admin_tags_deleted_count").add()
        return self._record_deletion(decision)

    def _decide(self, tag_name: str) -> tuple[GuardDecision, tuple[TagEntry, ...]]:
        """The guard's decision on ``tag_name`` and the listing it was made on.

        The listing is the last request this client sent (the transport's freshness rule for a
        delete or a copy). A chain or a list that cannot be read is a refusal, with no listing.
        """
        scan = scan_manifests(self._manifest_dir)
        try:
            records = read_creation_records(self._database, self._key)
            listing = self.list_tags()
        except AdminRefused as error:
            return refusal(tag_name, error.reason_code), ()
        decision = check_delete(
            tag_name, records=records, manifest_names=scan.names, listing=listing
        )
        return decision, listing

    def _record_deletion(self, decision: GuardDecision) -> GuardDecision:
        """Chain the delete that just happened (FU-M0-51). The row's run id is the history's."""
        record = decision.record
        if record is None:  # an allowed decision always carries its record
            return replace(decision, audit_recorded=False)
        try:
            record_deletion(
                self._writer, run_id=record.run_id, tag_name=record.tag_name, digest=record.digest
            )
        except AdminRefused as error:
            counter("admin_delete_unrecorded_count").add(1, reason_code=error.reason_code)
            _log.warning("admin_delete_unrecorded", reason_code=error.reason_code)
            return replace(decision, audit_recorded=False)
        return decision

    # -- orphan delete (SEC-R4-02b) -------------------------------------------------------

    def _delete_orphan(self, tag_name: str) -> OrphanDeletion:
        """Delete a zero-row name under the orphan rule. Reachable **only** when called by name.

        This is the explicitly invoked routine of SEC-R4-02b -- ``cleanup_session`` and
        ``cleanup_leftovers`` never call it, so a stray manifest cannot trigger a delete. It
        re-reads the three facts at decision time (the manifests, the raw unfiltered chain names,
        the live listing) and asks ``check_orphan_delete``; the transport re-checks the same five
        conditions independently. A manifest that did not parse refuses before the guard runs
        (``manifest_unreadable``): condition 2 counts the manifests naming the tag, an unreadable
        file may be one, and so the readable half alone cannot establish "exactly one". The
        ``test_tag_orphan_deleted`` row is attempted first; when it cannot be written the report
        says ``audit_recorded: false`` and the existing ``admin_delete_unrecorded_count`` fires.
        """
        scan = scan_manifests(self._manifest_dir)
        if scan.unreadable:
            return OrphanDeletion(
                tag_name=tag_name,
                digest=None,
                decision=refusal(tag_name, "manifest_unreadable"),
            )
        try:
            chain_names = read_chain_tag_names(self._database)
            listing = self.list_tags()
        except AdminRefused as error:
            return OrphanDeletion(
                tag_name=tag_name,
                digest=None,
                decision=refusal(tag_name, error.reason_code),
            )
        decision = check_orphan_delete(
            tag_name,
            manifests=tuple((run, names) for _path, run, names in scan.by_file),
            chain_tag_names=chain_names,
            listing=listing,
        )
        if not decision.allowed:
            return OrphanDeletion(tag_name=tag_name, digest=None, decision=decision)
        try:
            entry = find_entry(listing, decision.tag_name)
        except AdminRefused as error:
            return OrphanDeletion(
                tag_name=decision.tag_name,
                digest=None,
                decision=refusal(decision.tag_name, error.reason_code),
            )
        digest = None if entry is None else entry.digest
        try:
            response = self._send("DELETE", "/api/delete", {"model": decision.tag_name})
        except AdminRefused as error:
            return OrphanDeletion(
                tag_name=decision.tag_name,
                digest=digest,
                decision=refusal(decision.tag_name, error.reason_code),
            )
        if response.status_code != 200:
            return OrphanDeletion(
                tag_name=decision.tag_name,
                digest=digest,
                decision=refusal(decision.tag_name, "delete_failed"),
            )
        self._forget(decision.tag_name)
        counter("admin_tags_deleted_count").add()
        counter("admin_orphan_tags_deleted_count").add()
        audit_recorded, record_reason = self._record_orphan_deletion(decision.tag_name, digest)
        return OrphanDeletion(
            tag_name=decision.tag_name,
            digest=digest,
            decision=decision,
            audit_recorded=audit_recorded,
            record_reason_code=record_reason,
        )

    def _compensate(self, tag_name: str) -> OrphanDeletion:
        """Run the orphan routine for a compensation and keep its report when it deleted."""
        deletion = self._delete_orphan(tag_name)
        if deletion.deleted:
            self._compensations.append(deletion)
        return deletion

    def _record_orphan_deletion(self, tag_name: str, digest: str | None) -> tuple[bool, str | None]:
        """Attempt the orphan-delete row first; return (recorded, why-not)."""
        run = run_id_of(tag_name)
        if digest is None or run is None:
            return False, "orphan_deletion_record_refused"
        try:
            record_orphan_deletion(self._writer, run_id=run, tag_name=tag_name, digest=digest)
        except AdminRefused as error:
            counter("admin_delete_unrecorded_count").add(1, reason_code=error.reason_code)
            _log.warning("admin_delete_unrecorded", reason_code=error.reason_code)
            return False, error.reason_code
        return True, None

    def cleanup_session(self) -> CleanupReport:
        """Delete this session's manifest names through the guard (T-4 step 5: ``finally``)."""
        return CleanupReport(decisions=tuple(self.delete(n) for n in self._manifest.names))

    def cleanup_leftovers(self) -> CleanupReport:
        """Delete names left in earlier sessions' manifests, through the guard (T-4 step 6)."""
        scan = scan_manifests(self._manifest_dir)
        decisions = [
            self.delete(name)
            for path, _run, names in scan.by_file
            if path != self._manifest.path
            for name in names
        ]
        return CleanupReport(decisions=tuple(decisions), unreadable_manifests=scan.unreadable)

    # -- internals ------------------------------------------------------------------------

    def _send(self, method: str, path: str, body: dict[str, str] | None) -> httpx2.Response:
        try:
            if body is None:
                return self._http.request(method, path)
            return self._http.request(method, path, json=body)
        except httpx2.HTTPError:
            raise AdminRefused("daemon_request_failed") from None

    def _forget(self, tag_name: str) -> None:
        """Drop a name that is gone from the daemon from every manifest that lists it."""
        self._manifest.discard(tag_name)
        for path, _run, names in scan_manifests(self._manifest_dir).by_file:
            if path != self._manifest.path and tag_name in names:
                other = open_manifest(path)
                if other is not None:
                    other.discard(tag_name)

    def _refused(self, decision: GuardDecision) -> GuardDecision:
        counter("admin_delete_refused_count").add(1, reason_code=decision.reason_code)
        _log.warning("admin_delete_refused", reason_code=decision.reason_code)
        return decision

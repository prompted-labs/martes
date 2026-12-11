"""The admin client's own transport: point two of the SEC-R4-02 guard (SEC-R4-01).

An ``httpx2`` transport with no C-04 or C-06 dependency. It wraps a network transport (by
default ``httpx2.HTTPTransport`` with no environment proxies and no retries) and checks every
request **before** handing it on. A refused request raises ``AdminRefused`` and never reaches
the network.

**Exactly four routes** (method and raw path compared exactly, so no query string, trailing
slash, case variant or percent-encoding passes): ``GET /api/tags``, ``POST /api/copy``,
``DELETE /api/delete``, ``POST /api/show``. Scheme, host and port are pinned to one endpoint;
the host must be exactly ``127.0.0.1``, ``::1`` or ``localhost`` (S28-10);
userinfo, ``Authorization``, ``Proxy-Authorization`` and ``Cookie`` are refused. There is no
route for pull, push, create, run, generate, chat, embed, stop or any other path.

**Body checks.** Bodies are JSON objects with exactly the route's keys (duplicate keys refused,
so a second ``model`` or the deprecated ``name`` key cannot ride along) and string values.

**Freshness.** Copy, delete and show each require that the request immediately before it,
through this transport, was a successful ``GET /api/tags``; the decision uses that listing,
and any request consumes it.

* copy: ``source`` is one of the two copy constants and is listed (or the read-only re-point
  source, only as the second half of a guarded re-point: the destination must already have an
  accepted history of this run, and the source entry must pass the pre-use checks);
  ``destination`` fullmatches this session's ``^martes-test-<run_id>-[0-9a-f]+$`` and is
  absent (exactly and case-folded), so no existing tag is overwritten by an ordinary copy. A
  re-point (``AdminClient.repoint``) is a guarded delete followed by an ordinary copy to the
  then-absent name, so this rule holds for it unchanged. **One exception, the S-70 drill's
  in-place re-point** (a recorded decision; the change record): a copy whose source is exactly
  ``gpt-oss-safeguard:20b`` may name an *existing* destination, and only if the destination is
  a tag this run created whose listed digest equals its chain's latest (a tag the delete guard
  would pass) and the source is plain-listed, with no remote field and a different digest. The
  drill's creation source ``qwen3:4b`` is an ordinary copy to an absent name, also with no
  remote field. No other source reaches an existing name;
* delete: ``model`` fullmatches ``martes-test-<R>-<hex>``; the chain verifies, and the name's
  history in it is exactly one ``test_tag_created`` row written under run ``R``, then only
  ``test_tag_repointed`` rows of that run, each starting from the digest before it; the listing
  holds exactly one entry for the name, with no differently-cased conflict, and its digest
  equals the history's **latest** digest;
* show: ``model`` fullmatches this session's pattern and is absent from the listing.

The delete check is written separately from ``admin.guard`` (it shares no decision code with
it) so that one defect cannot open both points. It reads the chain through the S-06a primitive.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import httpx2

from admin.errors import AdminRefused
from admin.log import admin_log
from admin.manifest import scan_manifests
from admin.names import (
    COPY_SOURCE_EMBEDDING,
    COPY_SOURCES,
    DRILL_CREATE_SOURCE,
    DRILL_OVERWRITE_SOURCE,
    DRILL_SOURCES,
    READ_ONLY_REPOINT_SOURCES,
    check_run_id,
    run_id_of,
    tag_name_pattern,
)
from admin.record import read_chain_tag_names
from martes.audit import AuditChainBroken, AuditKey, AuditRow, read_rows
from martes.obs import counter
from martes.state import Database

__all__ = ["LOOPBACK_HOSTS", "ROUTES", "AdminTransport", "parse_endpoint"]

ROUTE_TAGS: Final = ("GET", b"/api/tags")
ROUTE_COPY: Final = ("POST", b"/api/copy")
ROUTE_DELETE: Final = ("DELETE", b"/api/delete")
ROUTE_SHOW: Final = ("POST", b"/api/show")
ROUTES: Final = frozenset({ROUTE_TAGS, ROUTE_COPY, ROUTE_DELETE, ROUTE_SHOW})

LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_REQUEST_BODY: Final = 4096
MAX_LISTING_BODY: Final = 8 * 1024 * 1024
_FORBIDDEN_HEADERS: Final = frozenset({"authorization", "proxy-authorization", "cookie"})
_TEST_TAG: Final = re.compile(r"martes-test-([0-9a-z]{1,64})-[0-9a-f]+", re.ASCII)
_DIGEST: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_CREATED: Final = "test_tag_created"
_REPOINTED: Final = "test_tag_repointed"
_HISTORY_KINDS: Final = frozenset({_CREATED, _REPOINTED})
_log = admin_log()

# One listing entry as this transport sees it: names, digest, whether a remote field is set.
_Listing = tuple[tuple[frozenset[str], object, bool], ...]


def parse_endpoint(endpoint: str) -> httpx2.URL:
    """``http://<host>:<port>`` with an explicit port and nothing else; refuse anything else.

    ``host`` must be exactly ``127.0.0.1``, ``::1`` or ``localhost`` (S28-10): the mutation
    routes can only ever reach the loopback daemon. Spellings that a resolver might map to
    loopback (``127.1``, ``2130706433``, ``0x7f.0.0.1``, ``localhost.``, ``::ffff:127.0.0.1``)
    and every other loopback address (``127.0.0.2``) are refused too. There is no parameter
    that widens the set.
    """
    try:
        url = httpx2.URL(endpoint)
    except (httpx2.InvalidURL, TypeError):
        raise AdminRefused("endpoint_invalid") from None
    if (
        url.scheme != "http"
        or not url.host
        or url.port is None
        or url.userinfo
        or url.raw_path not in (b"", b"/")
        or url.query
        or url.fragment
    ):
        raise AdminRefused("endpoint_invalid")
    if url.host not in LOOPBACK_HOSTS:
        raise AdminRefused("transport_endpoint_not_loopback")
    return url


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise AdminRefused("request_body_invalid")
    return dict(pairs)


def _body(request: httpx2.Request, keys: frozenset[str]) -> dict[str, str]:
    content = request.read()
    if len(content) > MAX_REQUEST_BODY:
        raise AdminRefused("request_body_invalid")
    try:
        payload = json.loads(content, object_pairs_hook=_reject_duplicates)
    except (ValueError, UnicodeDecodeError):
        raise AdminRefused("request_body_invalid") from None
    if (
        not isinstance(payload, dict)
        or set(payload) != keys
        or not all(isinstance(v, str) for v in payload.values())
    ):
        raise AdminRefused("request_body_invalid")
    return payload


def _forms(name: str) -> frozenset[str]:
    return frozenset({name}) if ":" in name else frozenset({name, f"{name}:latest"})


def _parse_listing(body: bytes) -> _Listing | None:
    """The listing's names and digests, or ``None`` if the body is not the documented shape."""
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(models, list):
        return None
    entries: list[tuple[frozenset[str], object, bool]] = []
    for item in models:
        if not isinstance(item, dict):
            return None
        names = {item.get("name"), item.get("model", item.get("name"))}
        if not all(isinstance(n, str) and n for n in names):
            return None
        remote = bool(item.get("remote_model")) or bool(item.get("remote_host"))
        entries.append((frozenset(str(n) for n in names), item.get("digest"), remote))
    return tuple(entries)


def _hex(value: object) -> str:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise AdminRefused("creation_record_invalid")
    return value


def _latest_digest(rows: list[AuditRow], name_run: str) -> str:
    """The digest a tag's chained history ends on; refuse any history that is not exactly
    one creation row followed by re-point rows of the same run, each continuing the last."""
    if not rows:
        raise AdminRefused("creation_record_missing")
    first, *later = rows
    if first.kind != _CREATED:
        raise AdminRefused("repoint_history_invalid")
    if first.run_id != name_run:
        raise AdminRefused("run_id_mismatch")
    digest = _hex(first.fields.get("digest"))
    for row in later:
        if row.kind == _CREATED:
            raise AdminRefused("creation_record_ambiguous")
        if row.run_id != first.run_id or _hex(row.fields.get("old_digest")) != digest:
            raise AdminRefused("repoint_history_invalid")
        digest = _hex(row.fields.get("new_digest"))
    return digest


def _require_plain_source(source: str, listing: _Listing) -> str:
    """The drill source's digest, if it is plain-listed once with no remote field (zero cloud).

    A source with a remote field would make the copy a proxy to a cloud model, which a recorded
    decision forbids ("zero cloud calls"); any doubt refuses.
    """
    found = [(d, r) for names, d, r in listing if source in names]
    if len(found) != 1:
        raise AdminRefused("tag_list_ambiguous")
    digest, remote = found[0]
    if remote:
        raise AdminRefused("transport_drill_source_remote_fields")
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise AdminRefused("transport_drill_source_digest_unverifiable")
    return digest


def _denoting(listing: _Listing, name: str) -> list[object]:
    """Digests of the entries that denote ``name``; refuse a case-folded-only conflict."""
    exact = _forms(name)
    folded = {f.casefold() for f in exact}
    found: list[object] = []
    for names, digest, _remote in listing:
        if names & exact:
            found.append(digest)
        elif any(n.casefold() in folded for n in names):
            raise AdminRefused("tag_list_ambiguous")
    return found


class AdminTransport(httpx2.BaseTransport):
    """Checks every request against the four-route allowlist and the body rules, then sends."""

    def __init__(
        self,
        *,
        endpoint: str,
        run_id: str,
        database: Database,
        key: AuditKey,
        inner: httpx2.BaseTransport | None = None,
    ) -> None:
        url = parse_endpoint(endpoint)
        self._scheme = url.scheme
        self._host = url.host
        self._port = url.port
        self._run_id = check_run_id(run_id)
        self._session_tag = re.compile(
            "martes-test-" + re.escape(self._run_id) + "-[0-9a-f]+", re.ASCII
        )
        self._database = database
        self._key = key
        self._inner = inner if inner is not None else httpx2.HTTPTransport(trust_env=False)
        # The orphan path's manifest source (SEC-R4-02b), set by ``enable_orphan_path``. The
        # constructor signature is frozen by ``test_no_parameter_widens_the_loopback_set``; a
        # transport that was never enabled refuses the orphan path rather than guessing.
        self._manifest_dir: Path | None = None
        self._lock = threading.Lock()
        self._listing: _Listing | None = None

    def enable_orphan_path(self, manifest_dir: Path) -> None:
        """Give point two the manifest source the orphan rule needs (called by ``AdminClient``).

        The manifest is the rule's necessary-never-sufficient bound; point two re-reads it and
        the raw chain names itself, sharing no decision code with ``admin.guard``.
        """
        self._manifest_dir = manifest_dir

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        with self._lock:
            previous, self._listing = self._listing, None
            try:
                route = self._check(request, previous)
            except AdminRefused as error:
                counter("admin_transport_refused_count").add(1, reason_code=error.reason_code)
                _log.warning("admin_transport_refused", reason_code=error.reason_code)
                raise
            response = self._inner.handle_request(request)
            if route == ROUTE_TAGS and response.status_code == 200:
                body = response.read()
                if len(body) <= MAX_LISTING_BODY:
                    self._listing = _parse_listing(body)
            return response

    def close(self) -> None:
        self._inner.close()

    # -- checks ------------------------------------------------------------------------------

    def _check(self, request: httpx2.Request, previous: _Listing | None) -> tuple[str, bytes]:
        url = request.url
        if (
            url.scheme != self._scheme
            or url.host != self._host
            or url.port != self._port
            or url.userinfo
            or url.fragment
        ):
            raise AdminRefused("endpoint_not_pinned")
        route = (request.method, url.raw_path)
        if route not in ROUTES:
            raise AdminRefused("route_not_allowed")
        if any(h.lower() in _FORBIDDEN_HEADERS for h in request.headers):
            raise AdminRefused("header_not_allowed")
        checks: dict[tuple[str, bytes], Callable[[httpx2.Request, _Listing | None], None]] = {
            ROUTE_TAGS: self._check_tags,
            ROUTE_COPY: self._check_copy,
            ROUTE_DELETE: self._check_delete,
            ROUTE_SHOW: self._check_show,
        }
        checks[route](request, previous)
        return route

    def _check_tags(self, request: httpx2.Request, previous: _Listing | None) -> None:
        if request.read():
            raise AdminRefused("request_body_invalid")

    def _check_copy(self, request: httpx2.Request, previous: _Listing | None) -> None:
        body = _body(request, frozenset({"source", "destination"}))
        source, destination = body["source"], body["destination"]
        read_only = source in READ_ONLY_REPOINT_SOURCES
        drill_create = source == DRILL_CREATE_SOURCE
        drill_overwrite = source == DRILL_OVERWRITE_SOURCE
        if source not in COPY_SOURCES and not (read_only or drill_create or drill_overwrite):
            raise AdminRefused("copy_source_not_allowed")
        if self._session_tag.fullmatch(destination) is None:
            raise AdminRefused("copy_destination_invalid")
        if previous is None:
            raise AdminRefused("listing_not_fresh")
        if not any(source in names for names, _d, _r in previous):
            raise AdminRefused("copy_source_absent")
        if drill_overwrite:
            # The one request that may name an existing destination (S-70, C-1 (d)).
            self._check_drill_overwrite(source, destination, previous)
            return
        if _denoting(previous, destination):
            raise AdminRefused("tag_name_exists")
        if drill_create:
            _require_plain_source(source, previous)
        if read_only:
            self._check_read_only_repoint(source, destination, previous)

    def _chain_rows(self, name: str) -> list[AuditRow]:
        try:
            return [
                row
                for row in read_rows(self._database, self._key)
                if row.kind in _HISTORY_KINDS and row.fields.get("tag_name") == name
            ]
        except AuditChainBroken:
            raise AdminRefused("chain_unverifiable") from None
        except sqlite3.Error:
            raise AdminRefused("chain_unreadable") from None

    def _check_drill_overwrite(self, source: str, destination: str, previous: _Listing) -> None:
        """A copy onto an existing name, for the S-70 drill's in-place re-point only.

        All of these must hold, each refusal carrying a ``transport_overwrite_`` or the shared
        history code: the chain verifies and the destination's history is accepted (a tag this
        run created); the listing holds exactly one entry for it, with a digest equal to the
        history's latest (so only a tag the delete guard would pass can be overwritten); the
        source is plain-listed once with no remote field, and its digest differs from the tag's
        recorded one (an overwrite that would change nothing is refused).
        """
        recorded = _latest_digest(self._chain_rows(destination), self._run_id)
        listed = _denoting(previous, destination)
        if len(listed) != 1:
            raise AdminRefused(
                "transport_overwrite_destination_absent" if not listed else "tag_list_ambiguous"
            )
        current = listed[0]
        if not isinstance(current, str) or _DIGEST.fullmatch(current) is None:
            raise AdminRefused("digest_unverifiable")
        if current != recorded:
            raise AdminRefused("digest_mismatch")
        digest = _require_plain_source(source, previous)
        if digest == recorded:
            raise AdminRefused("transport_overwrite_source_digest_is_the_temporary_tags")

    def _check_read_only_repoint(self, source: str, destination: str, previous: _Listing) -> None:
        """The read-only source may only re-create a re-pointed temporary tag (the change record).

        The destination must already have an accepted history of this run (so the copy is the
        second half of a guarded re-point, never a fresh ``create_copy``), and the source entry
        must be plain-listed exactly once, with no remote field and a digest that is neither the
        history's latest nor the embedding tag's. Its refusal codes carry a ``transport_``
        prefix so that a refusal here is told apart from the client's own pre-use checks.
        """
        try:
            rows = [
                row
                for row in read_rows(self._database, self._key)
                if row.kind in _HISTORY_KINDS and row.fields.get("tag_name") == destination
            ]
        except AuditChainBroken:
            raise AdminRefused("chain_unverifiable") from None
        except sqlite3.Error:
            raise AdminRefused("chain_unreadable") from None
        if not rows:
            raise AdminRefused("read_only_source_not_for_create")
        recorded = _latest_digest(rows, self._run_id)
        found = [(d, r) for names, d, r in previous if source in names]
        if len(found) != 1:
            raise AdminRefused("tag_list_ambiguous")
        digest, remote = found[0]
        if remote:
            raise AdminRefused("transport_repoint_source_remote_fields")
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise AdminRefused("transport_repoint_source_digest_unverifiable")
        pins = [d for names, d, _r in previous if COPY_SOURCE_EMBEDDING in names]
        if len(pins) != 1 or not isinstance(pins[0], str) or _DIGEST.fullmatch(pins[0]) is None:
            raise AdminRefused("transport_repoint_source_pin_unverifiable")
        if digest == pins[0]:
            raise AdminRefused("transport_repoint_source_digest_is_the_embedding_pin")
        if digest == recorded:
            raise AdminRefused("transport_repoint_source_digest_is_the_temporary_tags")

    def _check_show(self, request: httpx2.Request, previous: _Listing | None) -> None:
        name = _body(request, frozenset({"model"}))["model"]
        if self._session_tag.fullmatch(name) is None:
            raise AdminRefused("show_name_invalid")
        if previous is None:
            raise AdminRefused("listing_not_fresh")
        if _denoting(previous, name):
            raise AdminRefused("show_name_listed")

    def _check_delete(self, request: httpx2.Request, previous: _Listing | None) -> None:
        name = _body(request, frozenset({"model"}))["model"]
        match = _TEST_TAG.fullmatch(name)
        if match is None:
            raise AdminRefused("delete_name_invalid")
        if previous is None:
            raise AdminRefused("listing_not_fresh")
        try:
            self._check_recorded_delete(name, previous, match.group(1))
        except AdminRefused as recorded_refusal:
            # SEC-R4-02b, point two: a name the recorded path refuses may still be deleted
            # under the orphan rule, and only when its own five conditions hold here. The
            # decision code is separate (``_check_orphan_delete``); when it refuses, the
            # recorded refusal stands unchanged, so every existing delete refusal keeps its
            # reason code exactly.
            try:
                self._check_orphan_delete(name, previous)
            except AdminRefused:
                raise recorded_refusal from None

    def _check_recorded_delete(self, name: str, previous: _Listing, name_run: str) -> None:
        try:
            rows = [
                row
                for row in read_rows(self._database, self._key)
                if row.kind in _HISTORY_KINDS and row.fields.get("tag_name") == name
            ]
        except AuditChainBroken:
            raise AdminRefused("chain_unverifiable") from None
        except sqlite3.Error:
            raise AdminRefused("chain_unreadable") from None
        recorded = _latest_digest(rows, name_run)
        listed = _denoting(previous, name)
        if len(listed) != 1:
            raise AdminRefused("tag_absent" if not listed else "tag_list_ambiguous")
        current = listed[0]
        if not isinstance(current, str) or _DIGEST.fullmatch(current) is None:
            raise AdminRefused("digest_unverifiable")
        if current != recorded:
            raise AdminRefused("digest_mismatch")

    def _check_orphan_delete(self, name: str, previous: _Listing) -> None:
        """The orphan rule at point two, independent of ``admin.guard``'s decision code.

        The same five conditions (G1-a9 §A.1), read here from the manifest directory, the raw
        unfiltered chain read and the fresh listing. A transport built without a manifest
        directory refuses: it does not guess. A manifest that did not parse also refuses
        (``manifest_unreadable``): condition 2 counts the manifests naming the tag, an unreadable
        file may be one, and so the readable half alone cannot establish "exactly one".
        """
        if self._manifest_dir is None:
            raise AdminRefused("orphan_path_unavailable")
        run = run_id_of(name)
        if run is None:
            raise AdminRefused("delete_name_invalid")
        scan = scan_manifests(self._manifest_dir)
        if scan.unreadable:
            raise AdminRefused("manifest_unreadable")
        listed_by = sorted(
            {manifest_run for _p, manifest_run, names in scan.by_file if name in names}
        )
        if not listed_by:
            raise AdminRefused("not_in_manifest")
        if len(listed_by) > 1:
            raise AdminRefused("orphan_in_multiple_manifests")
        manifest_run = listed_by[0]
        if manifest_run != run or tag_name_pattern(manifest_run).fullmatch(name) is None:
            raise AdminRefused("run_id_mismatch")
        if name in read_chain_tag_names(self._database):
            raise AdminRefused("orphan_chain_rows_present")
        listed = _denoting(previous, name)
        if len(listed) != 1:
            raise AdminRefused("tag_absent" if not listed else "tag_list_ambiguous")
        current = listed[0]
        if not isinstance(current, str) or _DIGEST.fullmatch(current) is None:
            raise AdminRefused("digest_unverifiable")
        anchors: set[str] = set()
        for source in sorted(COPY_SOURCES | DRILL_SOURCES):
            anchors.update(
                d
                for d in _denoting(previous, source)
                if isinstance(d, str) and _DIGEST.fullmatch(d) is not None
            )
        if current not in anchors:
            raise AdminRefused("digest_mismatch")

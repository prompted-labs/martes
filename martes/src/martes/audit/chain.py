"""The C-22 audit chain: an append-only, HMAC-chained table (design C-22).

**Rows.** ``seq`` (1, 2, 3, ...), ``ts``, ``run_id``, ``kind``, ``key_id`` and the kind's closed
fields as canonical JSON, then ``prev_hash`` and ``row_hash``. ``row_hash`` is HMAC-SHA-256, under
the audit key, over the previous row's hash and the row's canonical form, so editing, inserting,
removing or reordering any row breaks every later link, and a link cannot be recomputed without the
key. The first row's ``prev_hash`` is 64 zeros. Each row records the **key id** of the key that
signed it, never the key.

**The claim, scoped (plan A10; MF-8).** The chain gives tamper-evidence against edits made without
the key, for martes's own writers and for operator misconfiguration. It is not "tamper-proof", and
it is not a defence against same-user programs (a recorded decision): a program that can read the key file can
sign rows. ``verify_chain`` cannot see rows removed from the tail; comparing the head to an
exported copy is a site procedure.

**Keys.** The key comes from ``audit.key_file`` (``martes.audit.key``). The writer **fails
closed**: with no key it appends nothing and raises ``AuditKeyMissing`` (``audit_key_absent``).
``verify_chain`` needs the key too: a missing key raises ``AuditKeyMissing``, a row written under
another key raises ``AuditChainBroken`` (``audit_key_mismatch``), a link made without a key
(the plain SHA-256 links of M0) raises it with ``audit_link_unkeyed``, and any other failed link
is ``audit_chain_broken``. A chain belongs to one key: there is no rotation inside a chain
(a new key starts a fresh data directory).

**Closed kind registry.** The writer accepts only the kinds in ``PRODUCT_KINDS``. Anything else
is refused with ``AuditKindRefused``, unconditionally. The one way to add kinds is
``AuditWriter.register_kind_extension``, the extension hook for test fixtures that live under
``martes/tests/``. No product module calls it (a repository scan), and the engine image holds no
test code (an image scan), so in the engine the registry stays closed. A chain that does
hold such rows (a test run's) verifies by the same keyed rule, and ``verify_chain``
reports every kind by name and, separately, the kinds outside ``PRODUCT_KINDS``.

**Append-only.** Triggers abort any UPDATE or DELETE on the table through a normal connection.
They are a guard against mistakes, not against file access: anyone who can rewrite the database
file can drop the triggers, and the keyed chain is what then shows the edit (``verify_chain``).
``append`` checks the tail row's own link; ``verify_chain`` and ``read_rows`` check every row.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections import Counter as _Tally
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from martes.audit.errors import (
    AuditChainBroken,
    AuditKeyInvalid,
    AuditKeyMissing,
    AuditKindRefused,
    AuditRowInvalid,
)
from martes.audit.key import KEY_ID_LENGTH, AuditKey, provision_key, read_key_file
from martes.audit.kinds import PRODUCT_KINDS, KindSpec, validate_fields
from martes.obs import counter, current_run_id, get_logger
from martes.obs.context import RUN_ID_PATTERN
from martes.obs.records import format_ts
from martes.state import Database

__all__ = [
    "AUDIT_COMPONENT",
    "AUDIT_SCHEMA_VERSION",
    "GENESIS_HASH",
    "AuditRow",
    "AuditWriter",
    "ChainHead",
    "read_rows",
    "verify_chain",
    "verify_chain_with_key_file",
]

AUDIT_COMPONENT: Final = "audit_chain"
AUDIT_SCHEMA_VERSION: Final = 1
GENESIS_HASH: Final = "0" * 64
MAX_FIELDS_JSON_BYTES: Final = 2048

_UNKEYED_LABEL: Final = b"martes.audit.chain/1\x00"  # the M0 plain SHA-256 links
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_KEY_ID: Final = re.compile(rf"[0-9a-f]{{{KEY_ID_LENGTH}}}")
_TS: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
_KIND: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")

_DDL: Final = (
    """
    CREATE TABLE audit_chain (
        seq INTEGER PRIMARY KEY,
        ts TEXT NOT NULL,
        run_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        key_id TEXT NOT NULL,
        fields_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        row_hash TEXT NOT NULL UNIQUE
    ) STRICT
    """,
    """
    CREATE TRIGGER audit_chain_no_update BEFORE UPDATE ON audit_chain
    BEGIN SELECT RAISE(ABORT, 'audit_chain_append_only'); END
    """,
    """
    CREATE TRIGGER audit_chain_no_delete BEFORE DELETE ON audit_chain
    BEGIN SELECT RAISE(ABORT, 'audit_chain_append_only'); END
    """,
)
_SELECT_ALL: Final = (
    "SELECT seq, ts, run_id, kind, key_id, fields_json, prev_hash, row_hash"
    " FROM audit_chain ORDER BY seq"
)
_SELECT_RUN_KIND: Final = "SELECT 1 FROM audit_chain WHERE run_id = ? AND kind = ? LIMIT 1"
_SELECT_TAIL: Final = (
    "SELECT seq, ts, run_id, kind, key_id, fields_json, prev_hash, row_hash"
    " FROM audit_chain ORDER BY seq DESC LIMIT 1"
)
_INSERT: Final = (
    "INSERT INTO audit_chain (seq, ts, run_id, kind, key_id, fields_json, prev_hash, row_hash)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)
_log = get_logger("martes.audit")


@dataclass(frozen=True)
class AuditRow:
    """One chained row as stored. ``fields`` is read-only."""

    seq: int
    ts: str
    run_id: str
    kind: str
    key_id: str
    fields: Mapping[str, str | int | bool]
    prev_hash: str
    row_hash: str


@dataclass(frozen=True)
class ChainHead:
    """The verified end of the chain.

    ``count`` and ``head_hash`` are the row count and the last row's hash; ``key_id`` is the key
    every row verified under. ``kind_counts`` reports every kind by name and ``test_kind_counts``
    those not in ``PRODUCT_KINDS`` (test kinds: verified by the same keyed rule, never exempt).
    """

    count: int
    head_hash: str
    key_id: str = ""
    kind_counts: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))
    test_kind_counts: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))


def _canonical_fields(fields: Mapping[str, Any]) -> str:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _body(*, seq: int, ts: str, run_id: str, kind: str, key_id: str, fields_json: str) -> bytes:
    """The row's canonical form that a link covers."""
    return json.dumps(
        {
            "seq": seq,
            "ts": ts,
            "run_id": run_id,
            "kind": kind,
            "key_id": key_id,
            "fields": fields_json,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def _unkeyed_link(prev_hash: str, body: bytes) -> str:
    """The plain SHA-256 link of M0's chain: recognised only to refuse it by name."""
    return hashlib.sha256(_UNKEYED_LABEL + prev_hash.encode("ascii") + b"\x00" + body).hexdigest()


def _require_key(key: object) -> AuditKey:
    if key is None:
        raise AuditKeyMissing
    if not isinstance(key, AuditKey):
        raise AuditKeyInvalid
    return key


def _check_row(
    raw: tuple[Any, ...], expected_prev: str, expected_seq: int, key: AuditKey
) -> AuditRow:
    """Verify one stored row against its predecessor; raise ``AuditChainBroken`` if it fails."""
    seq, ts, run_id, kind, key_id, fields_json, prev_hash, row_hash = raw
    at = seq if isinstance(seq, int) and not isinstance(seq, bool) else expected_seq
    if seq != expected_seq:
        raise AuditChainBroken(at, "sequence")
    texts = (ts, run_id, kind, key_id, fields_json, prev_hash, row_hash)
    if not all(isinstance(v, str) for v in texts):
        raise AuditChainBroken(at, "column_type")
    if (
        _TS.fullmatch(ts) is None
        or RUN_ID_PATTERN.fullmatch(run_id) is None
        or _KIND.fullmatch(kind) is None
        or _KEY_ID.fullmatch(key_id) is None
        or _HEX64.fullmatch(prev_hash) is None
        or _HEX64.fullmatch(row_hash) is None
    ):
        raise AuditChainBroken(at, "column_shape")
    if prev_hash != expected_prev:
        raise AuditChainBroken(at, "link")
    if key_id != key.key_id:
        raise AuditChainBroken(at, "key_id_mismatch")
    body = _body(seq=seq, ts=ts, run_id=run_id, kind=kind, key_id=key_id, fields_json=fields_json)
    if not hmac.compare_digest(key.link(prev_hash, body), row_hash):
        if hmac.compare_digest(_unkeyed_link(prev_hash, body), row_hash):
            raise AuditChainBroken(at, "unkeyed_link")
        raise AuditChainBroken(at, "row_hash")
    try:
        parsed = json.loads(fields_json)
    except ValueError:
        raise AuditChainBroken(at, "fields_json") from None
    if not isinstance(parsed, dict) or _canonical_fields(parsed) != fields_json:
        raise AuditChainBroken(at, "fields_json")
    return AuditRow(
        seq=seq,
        ts=ts,
        run_id=run_id,
        kind=kind,
        key_id=key_id,
        fields=MappingProxyType(parsed),
        prev_hash=prev_hash,
        row_hash=row_hash,
    )


def _verified_rows(database: Database, key: AuditKey | None) -> list[AuditRow]:
    try:
        checked = _require_key(key)
    except (AuditKeyMissing, AuditKeyInvalid) as error:
        counter("audit_verify_refused_count").add(1, reason_code=error.reason_code)
        _log.exception_event("audit_verify_refused", error, reason_code=error.reason_code)
        raise
    rows: list[AuditRow] = []
    prev = GENESIS_HASH
    try:
        for index, raw in enumerate(database.query(_SELECT_ALL), start=1):
            row = _check_row(raw, prev, index, checked)
            rows.append(row)
            prev = row.row_hash
    except AuditChainBroken as error:
        counter("audit_chain_broken_count").add()
        _log.exception_event("audit_chain_broken", error, reason_code=error.reason_code)
        raise
    return rows


def verify_chain(database: Database, key: AuditKey | None) -> ChainHead:
    """Verify every row (sequence, links, keyed hashes, canonical form) under ``key``.

    Raises ``AuditKeyMissing`` when ``key`` is ``None`` and ``AuditChainBroken`` for a chain that
    does not verify (see the module docstring for the reason codes). An empty chain verifies with
    ``count == 0``, the genesis hash as its head and the key's id. The check cannot see rows
    removed from the tail: comparing the head to an exported copy is a site procedure.
    """
    rows = _verified_rows(database, key)
    kinds = _Tally(row.kind for row in rows)
    return ChainHead(
        count=len(rows),
        head_hash=rows[-1].row_hash if rows else GENESIS_HASH,
        key_id=_require_key(key).key_id,
        kind_counts=MappingProxyType(dict(sorted(kinds.items()))),
        test_kind_counts=MappingProxyType(
            {k: n for k, n in sorted(kinds.items()) if k not in PRODUCT_KINDS}
        ),
    )


def verify_chain_with_key_file(database: Database, key_file: Path, *, data_dir: Path) -> ChainHead:
    """``audit verify``'s logic: read the key from ``key_file`` (never creating it) and verify.

    A missing key file raises ``AuditKeyMissing``, loudly, before any row is read; an unusable
    one raises ``AuditKeyUnreadable``.
    """
    try:
        key = read_key_file(key_file, data_dir=data_dir)
    except (AuditKeyMissing, AuditKeyInvalid) as error:
        counter("audit_verify_refused_count").add(1, reason_code=error.reason_code)
        _log.exception_event("audit_verify_refused", error, reason_code=error.reason_code)
        raise
    return verify_chain(database, key)


def read_rows(
    database: Database,
    key: AuditKey | None,
    *,
    kind: str | None = None,
    run_id: str | None = None,
) -> list[AuditRow]:
    """Read rows in chain order, optionally one kind and/or one run.

    The whole chain is verified first, under ``key``; a chain that does not verify raises
    ``AuditChainBroken`` (``AuditKeyMissing`` when there is no key) and no row is returned.
    """
    return [
        row
        for row in _verified_rows(database, key)
        if (kind is None or row.kind == kind) and (run_id is None or row.run_id == run_id)
    ]


class AuditWriter:
    """Appends rows to the chain, for the registered kinds only, under the audit key.

    One writer per ``Database`` and audit key; the engine holds the data-directory lock, so a
    single writer appends at a time (and ``append`` takes the SQLite write lock besides).

    **Fails closed.** A writer without a key (``key=None``) appends nothing: ``append`` raises
    ``AuditKeyMissing`` (``audit_key_absent``) before it looks at the row. ``from_key_file`` is the
    product path: it loads the key, generating it on first use.
    """

    def __init__(self, database: Database, key: AuditKey | None) -> None:
        if key is not None and not isinstance(key, AuditKey):
            raise AuditKeyInvalid
        self._db = database
        self._key = key
        self._kinds: dict[str, KindSpec] = dict(PRODUCT_KINDS)
        database.apply_schema(AUDIT_COMPONENT, AUDIT_SCHEMA_VERSION, _DDL)

    @classmethod
    def from_key_file(cls, database: Database, key_file: Path, *, data_dir: Path) -> AuditWriter:
        """A writer under the key in ``key_file``, generated there on first use (``provision_key``).

        Raises ``AuditKeyUnreadable`` (a fixed ``key_file_*`` reason code) when the key cannot be
        loaded or created; no row is then appendable.
        """
        return cls(database, provision_key(key_file, data_dir=data_dir))

    @property
    def key_id(self) -> str | None:
        """The id of the key this writer signs with, or ``None`` when it has no key."""
        return None if self._key is None else self._key.key_id

    def verify(self) -> ChainHead:
        """Verify the whole chain under this writer's key (``AuditKeyMissing`` without one)."""
        return verify_chain(self._db, self._key)

    def append(self, kind: str, /, *, run_id: str | None = None, **fields: Any) -> AuditRow:
        """Append one row of a registered ``kind`` and return it.

        ``ts`` is the writer's clock and ``run_id`` defaults to the current C-23 run; neither is
        a kind field. Raises ``AuditKeyMissing`` when the writer has no key,
        ``AuditKindRefused`` for an unregistered kind and ``AuditRowInvalid`` for fields that do
        not fit the kind's shape (or a second row of a once-per-run kind in one run).
        """
        key = self._key
        if key is None:
            counter("audit_rows_refused_count").add(1, reason_code="audit_key_absent")
            missing = AuditKeyMissing()
            _log.exception_event("audit_row_refused", missing, reason_code=missing.reason_code)
            raise missing
        spec = self._kinds.get(kind) if isinstance(kind, str) else None
        if spec is None:
            counter("audit_rows_refused_count").add(1, reason_code="kind_not_registered")
            refusal = AuditKindRefused("kind_not_registered")
            _log.exception_event("audit_row_refused", refusal, reason_code=refusal.reason_code)
            raise refusal
        run = run_id if run_id is not None else current_run_id()
        try:
            if run is None or RUN_ID_PATTERN.fullmatch(run) is None:
                raise AuditRowInvalid("run_id_invalid", "run_id")
            clean = validate_fields(spec, fields)
            fields_json = _canonical_fields(clean)
            if len(fields_json.encode()) > MAX_FIELDS_JSON_BYTES:
                raise AuditRowInvalid("fields_too_large")
            ts = format_ts(time.time())
            with self._db.transaction() as conn:
                if spec.once_per_run and conn.execute(_SELECT_RUN_KIND, (run, kind)).fetchone():
                    raise AuditRowInvalid("kind_once_per_run")
                tail = conn.execute(_SELECT_TAIL).fetchone()
                if tail is None:
                    seq, prev = 1, GENESIS_HASH
                else:
                    # the tail's own link only, under this key: a tail written under another key
                    # or without one is refused here, so the chain is never silently forked.
                    prior = _check_row(tuple(tail), tail[6], tail[0], key)
                    seq, prev = prior.seq + 1, prior.row_hash
                row_hash = key.link(
                    prev,
                    _body(
                        seq=seq,
                        ts=ts,
                        run_id=run,
                        kind=kind,
                        key_id=key.key_id,
                        fields_json=fields_json,
                    ),
                )
                conn.execute(_INSERT, (seq, ts, run, kind, key.key_id, fields_json, prev, row_hash))
        except AuditRowInvalid as error:
            counter("audit_rows_refused_count").add(1, reason_code=error.reason_code)
            _log.exception_event("audit_row_refused", error, reason_code=error.reason_code)
            raise
        counter("audit_rows_appended_count").add(1, kind=kind)
        _log.debug("audit_row_appended")
        return AuditRow(
            seq=seq,
            ts=ts,
            run_id=run,
            kind=kind,
            key_id=key.key_id,
            fields=MappingProxyType(dict(clean)),
            prev_hash=prev,
            row_hash=row_hash,
        )

    def register_kind_extension(self, spec: KindSpec) -> None:
        """The extension hook: add a kind this writer will then accept (test fixtures only).

        Called only by test code under ``martes/tests/`` (the two test-fixture kinds of plan
        A4). It cannot replace a registered kind: a name already in use is refused unless the
        spec is identical (registering the same spec twice is a no-op). The extension's fields
        go through the same closed field types, so a test kind cannot hold a path, a URL part
        or text either. Every call logs ``audit_kind_extension_registered`` at warning level:
        the engine never emits it, so its presence in an engine log is itself a finding.
        """
        existing = self._kinds.get(spec.name)
        if existing is not None:
            if existing == spec and spec.name not in PRODUCT_KINDS:
                return
            counter("audit_rows_refused_count").add(1, reason_code="kind_already_registered")
            refusal = AuditKindRefused("kind_already_registered")
            _log.exception_event("audit_row_refused", refusal, reason_code=refusal.reason_code)
            raise refusal
        self._kinds[spec.name] = spec
        _log.warning("audit_kind_extension_registered")

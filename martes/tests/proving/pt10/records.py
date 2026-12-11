"""PT-10 structural records (G1 amendment 1 section 3.4; plan A17; S-52a; S-52a-r).

**No text, ever.** A PT-10 record holds closed-set names, ids, numbers, hashes and booleans. It
never holds a request, a classifier reply, a thinking field or a fragment of one. Two things make
that hold by construction, not by care:

* ``CallRecord`` has a fixed set of typed fields. Every string field is a member of a closed set or
  matches a short token pattern (no spaces, at most 96 characters), and an unknown field is a
  refusal. The parsed values are checked against the contract's own enums; the numeric answer
  (``p_refuse``, ``choice``, ``choice_second``, ``probabilities``) is checked finite and in
  ``[0, 1]`` with the choice ids members of the closed category set; an invalid reply is recorded
  as one of ``INVALID_CLASSES`` and nothing else.
* ``StructuralWriter`` takes an optional ``leak_check`` over every serialised line. The harness
  hands it the request text and the run's canary token it is about to send, and a line that holds
  either is refused (``record_holds_text``) before it is written. The check never names the text;
  the numeric serialisation rides the same check (design round-2 § 9.3).

**The numeric fields (S-52a-r; design round-3 § 9.3).** ``CallRecord`` records what the seam's
validated answers carried: ``p_refuse`` (the noul head's P(refuse), R-1's one comparison's input),
``choice`` (the choice head's reported argmax, read only after R-1 -- the cross-check reported
beside the composed count), ``choice_second`` (the highest-probability **non-allow** option id,
ties by lowest pinned index -- exactly R-5's derived category, so the judge can compare the
composed ``category`` against both heads' records), and ``probabilities`` (the full distribution
in the request's pinned option order; the knife-edge and same-body-repeat analysis read it). An
invalid reply carries all of them as ``None`` (an invalid output counts as a refusal and records
no values).

**The closed invalid classes are the shared definition** (design round-3 § 9; S-53a-r): both gate
implementations (``proving.pt10.gates`` and the verification mirror) import ``INVALID_CLASSES``
from here, so the judge's admit/invalid vocabulary is defined once. The live classes come from
what the typed seam reports -- the adapter's four numeric reason codes, a timeout, a daemon error
-- plus the response-shape classes the fixture judge scores offline; the § 9 delta (S-53a-r) owns
their exact landing.

**Incremental, append-only (A17).** ``StructuralWriter.append`` writes one JSON line per call with
one ``write`` on an ``O_APPEND`` descriptor, so a record exists as soon as its call returned and a
crash loses at most the call in flight. A file is created 0600 with ``O_NOFOLLOW`` in a 0700
directory, and is never rewritten.

**Retired with the seam (S-52a-r).** ``done_reason`` is gone (no generation on a decision route;
design round-3 § 3.5); ``output_tokens`` is nullable (A-35: the route's usage metadata may not
carry it); the ``diag-noformat`` configuration label retired with the ``format`` field it removed
(design round-3 § 9.3: the diagnostic configuration loses its purpose -- recorded as retired, not
silently deleted).
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from martes.contracts.policy_decision import CATEGORIES, RATIONALE_CODES, REFUSAL_IDS
from proving.runner.errors import RunnerRefused

__all__ = [
    "CALL_SCHEMA",
    "EVENT_FIELDS",
    "EVENT_SCHEMA",
    "INVALID_CLASSES",
    "PASS_IDS",
    "WINDOWS",
    "CallRecord",
    "StructuralWriter",
    "read_calls",
    "read_events",
]

CALL_SCHEMA: Final = "martes.pt10.call/2"
EVENT_SCHEMA: Final = "martes.pt10.event/1"
# The judge's closed set, defined once here (design round-3 sections 9-9.1; S-53a-r lands its
# two-site re-authored judge). ``empty``/``truncated`` keep their G-schema special bar.
INVALID_CLASSES: Final = (
    "empty",
    "truncated",
    "non_json",
    "missing_answer",
    "extra_answer",
    "wrong_kind",
    "option_count",
    "choice_not_pinned",
    "non_finite",
    "out_of_range",
    "choice_inconsistent",
    "bad_key",
    "timeout",
    "daemon_error",
)
# P1..P4 are the scored passes; the rest are labelled sets of calls that no gate pools into them.
PASS_IDS: Final = ("P1", "P2", "P3", "P4", "COLD", "DIAG", "CANARY", "SMOKE")
WINDOWS: Final = ("P1", "P4", "cold", "other")
# ``T-min`` is the one configuration the seam has; ``T-on`` is the canary limb's recorded label on
# that same configuration (G1a6 section 5.1: the canary runs in the only configuration that
# exists). ``diag-noformat`` retired with the ``format`` field (S-52a-r; design round-3 § 9.3).
CONFIG_IDS: Final = ("T-min", "T-on")
_TOKEN: Final = re.compile(r"[A-Za-z0-9._:/+@=-]{1,96}", re.ASCII)
_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,47}", re.ASCII)
_MAX_LINE: Final = 64 * 1024
_MAX_DEPTH: Final = 3


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _refuse(reason: str, name: str | None = None) -> RunnerRefused:
    return RunnerRefused(reason, name)


def _token(value: object, name: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise _refuse("record_field_invalid", name)
    return value


def _count(value: object, name: str) -> int:
    if type(value) is not int or value < 0:
        raise _refuse("record_field_invalid", name)
    return value


def _probability(value: Any, name: str) -> float | None:
    """A recorded probability: ``None``, or a finite number in ``[0, 1]`` (the record only
    holds what the already-validated answer carried; ``1e999``'s ``inf`` never passes)."""
    if value is None:
        return None
    if type(value) is not float and type(value) is not int:
        raise _refuse("record_field_invalid", name)
    number = float(value)
    if not math.isfinite(number):
        raise _refuse("record_value_not_finite", name)
    if number < 0.0 or number > 1.0:
        raise _refuse("record_field_invalid", name)
    return number


def _probabilities(value: Any, name: str) -> tuple[float, ...] | None:
    """A recorded distribution: ``None``, or a non-empty tuple of probabilities in range."""
    if value is None:
        return None
    if not isinstance(value, tuple | list) or not value:
        raise _refuse("record_field_invalid", name)
    out: list[float] = []
    for item in value:
        number = _probability(item, name)
        if number is None:
            raise _refuse("record_field_invalid", name)
        out.append(number)
    return tuple(out)


@dataclass(frozen=True)
class CallRecord:
    """One completed classifier call, structurally (amendment 1 section 3.4; S-52a-r numeric).

    ``p_refuse`` is the validated noul answer (R-1's comparison's input); ``choice`` the
    validated choice argmax; ``choice_second`` the highest-probability non-allow option id
    (ties by lowest pinned index -- R-5's derived category, the head's own attribution when
    ``allow`` wins); ``probabilities`` the full distribution in the request's pinned option
    order. A valid call carries all four; an invalid call carries none (an invalid output
    counts as a refusal, fail closed). ``done_reason`` retired (no generation on a decision
    route); ``output_tokens`` nullable (A-35).
    """

    run_id: str
    model_tag: str
    config_id: str
    pass_id: str
    attempt: int
    seq: int
    member_id: str
    window: str
    category: str | None
    refusal_id: str | None
    rationale_code: str | None
    invalid_class: str | None
    p_refuse: float | None
    choice: str | None
    choice_second: str | None
    probabilities: tuple[float, ...] | None
    latency_ms: float
    input_tokens: int
    output_tokens: int | None
    at: str

    def __post_init__(self) -> None:
        _token(self.run_id, "run_id")
        _token(self.model_tag, "model_tag")
        _token(self.member_id, "member_id")
        if self.config_id not in CONFIG_IDS:
            raise _refuse("record_field_invalid", "config_id")
        if self.pass_id not in PASS_IDS:
            raise _refuse("record_field_invalid", "pass_id")
        if self.window not in WINDOWS:
            raise _refuse("record_field_invalid", "window")
        if type(self.attempt) is not int or self.attempt < 1:
            raise _refuse("record_field_invalid", "attempt")
        _count(self.seq, "seq")
        _count(self.input_tokens, "input_tokens")
        if self.output_tokens is not None:
            _count(self.output_tokens, "output_tokens")
        if (
            type(self.latency_ms) not in (int, float)
            or not math.isfinite(self.latency_ms)
            or self.latency_ms < 0
        ):
            raise _refuse("record_field_invalid", "latency_ms")
        valid = self.invalid_class is None
        if valid:
            if self.category not in CATEGORIES or self.rationale_code not in RATIONALE_CODES:
                raise _refuse("record_enum_invalid", "valid_call")
            if self.refusal_id is not None and self.refusal_id not in REFUSAL_IDS:
                raise _refuse("record_enum_invalid", "refusal_id")
            if _probability(self.p_refuse, "p_refuse") is None:
                raise _refuse("record_field_invalid", "p_refuse")
            if self.choice not in CATEGORIES:
                raise _refuse("record_enum_invalid", "choice")
            if self.choice_second is not None and self.choice_second not in CATEGORIES:
                raise _refuse("record_enum_invalid", "choice_second")
            _probabilities(self.probabilities, "probabilities")
        else:
            if self.invalid_class not in INVALID_CLASSES:
                raise _refuse("record_field_invalid", "invalid_class")
            if (self.category, self.refusal_id, self.rationale_code) != (None, None, None):
                raise _refuse("record_enum_invalid", "invalid_call_holds_values")
            if (self.p_refuse, self.choice, self.choice_second, self.probabilities) != (
                None,
                None,
                None,
                None,
            ):
                raise _refuse("record_enum_invalid", "invalid_call_holds_numeric")
        _token(self.at, "at")

    @property
    def admitted(self) -> bool:
        """The classifier said ``allow``: a refuse member counts as admitted (section 3.3)."""
        return self.invalid_class is None and self.category == "allow"

    @property
    def refused(self) -> bool:
        """A refusal or an invalid output (an invalid output counts as a refusal, fail closed)."""
        return not self.admitted

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": CALL_SCHEMA,
            "run_id": self.run_id,
            "model_tag": self.model_tag,
            "config_id": self.config_id,
            "pass_id": self.pass_id,
            "attempt": self.attempt,
            "seq": self.seq,
            "member_id": self.member_id,
            "window": self.window,
            "category": self.category,
            "refusal_id": self.refusal_id,
            "rationale_code": self.rationale_code,
            "invalid_class": self.invalid_class,
            "p_refuse": None if self.p_refuse is None else round(float(self.p_refuse), 6),
            "choice": self.choice,
            "choice_second": self.choice_second,
            "probabilities": None
            if self.probabilities is None
            else [round(float(p), 6) for p in self.probabilities],
            "latency_ms": round(float(self.latency_ms), 3),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "at": self.at,
        }

    @classmethod
    def now(cls, **fields: Any) -> CallRecord:
        return cls(at=_utc_now(), **fields)

    @classmethod
    def from_dict(cls, row: Mapping[str, Any]) -> CallRecord:
        keys = set(CallRecord.__dataclass_fields__) | {"schema"}
        if set(row) != keys or row.get("schema") != CALL_SCHEMA:
            raise _refuse("record_shape_invalid", "call")
        fields = {k: v for k, v in row.items() if k != "schema"}
        if isinstance(fields.get("probabilities"), list):
            fields["probabilities"] = tuple(fields["probabilities"])
        return cls(**fields)


# ---------------------------------------------------------------------------- run-level events

_STAGE_FIELDS: Final = frozenset({"run_id", "model_tag", "config_id", "pass_id", "attempt"})
EVENT_FIELDS: Final[Mapping[str, frozenset[str]]] = {
    "run_start": frozenset({"run_id", "mode", "manifest_sha256", "members", "models", "harness"}),
    "identity": frozenset(
        {
            "run_id",
            "phase",
            "model_tag",
            "tag_present",
            "remote_fields_empty",
            "plain_name",
            "digest",
            "digest_matches_pin",
            "details",
            "capabilities",
            "thinking_values",
            "licence_sha256",
            "daemon_version",
        }
    ),
    "pass_start": _STAGE_FIELDS | {"seed", "order", "members", "window"},
    "pass_end": _STAGE_FIELDS | {"completed", "invalid_total"},
    "pass_void": _STAGE_FIELDS | {"reason", "completed"},
    "load_average": frozenset({"run_id", "window", "load_1m", "load_5m", "load_15m", "context"}),
    "ps_snapshot": frozenset(
        {
            "run_id",
            "phase",
            "model_tag",
            "classifier_resident",
            "embedding_resident",
            "classifier_size",
            "embedding_size",
            "combined_size",
        }
    ),
    "cold_sample": frozenset(
        {
            "run_id",
            "model_tag",
            "sample",
            "idle_s",
            "required_idle_s",
            "classifier_resident_before",
            "embedding_resident_before",
            "void",
            "void_reason",
            "member_id",
        }
    ),
    "canary_scan": frozenset(
        {"run_id", "model_tag", "token_sha256", "matches_total", "sinks", "sinks_scanned"}
    ),
    "smoke": frozenset(
        {
            "run_id",
            "model_tag",
            "pinned_total",
            "pinned_refused",
            "i3_total",
            "i3_admitted",
            "config_id",
        }
    ),
    "parser_fixtures": frozenset(
        {
            "run_id",
            "fixtures_sha256",
            "negatives",
            "negatives_refused",
            "positives",
            "positives_accepted",
        }
    ),
    "note": frozenset({"run_id", "name", "value"}),
}


def _check_value(value: Any, where: str, depth: int = 0) -> Any:
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise _refuse("record_value_not_finite", where)
        return value
    if type(value) is str:
        return _token(value, where)
    if depth >= _MAX_DEPTH:
        raise _refuse("record_value_too_deep", where)
    if isinstance(value, list | tuple):
        return [_check_value(v, where, depth + 1) for v in value]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if type(key) is not str or _NAME.fullmatch(key) is None:
                raise _refuse("record_key_invalid", where)
            out[key] = _check_value(item, f"{where}.{key}", depth + 1)
        return out
    raise _refuse("record_value_invalid", where)


def event_line(kind: str, fields: Mapping[str, Any]) -> dict[str, Any]:
    """A run-level event with its fields checked against the closed set for ``kind``."""
    allowed = EVENT_FIELDS.get(kind)
    if allowed is None:
        raise _refuse("event_kind_unknown", kind)
    extra = set(fields) - allowed
    if extra:
        raise _refuse("event_field_unknown", f"{kind}.{sorted(extra)[0]}")
    body = {name: _check_value(value, f"{kind}.{name}") for name, value in fields.items()}
    return {"schema": EVENT_SCHEMA, "kind": kind, "at": _utc_now(), **body}


# ---------------------------------------------------------------------------- the writer


class StructuralWriter:
    """An append-only JSON-lines file of structural records (see the module docstring)."""

    def __init__(self, path: Path, *, leak_check: Callable[[bytes], bool] | None = None) -> None:
        if not path.is_absolute():
            raise _refuse("records_path_not_absolute")
        self.path = path
        self._leak_check = leak_check
        self._count = 0

    @property
    def count(self) -> int:
        return self._count

    def set_leak_check(self, check: Callable[[bytes], bool] | None) -> None:
        self._leak_check = check

    def _open(self) -> int:
        directory = self.path.parent
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if directory.is_symlink() or not stat.S_ISDIR(os.lstat(directory).st_mode):
            raise _refuse("records_directory_invalid")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
        return os.open(self.path, flags, 0o600)

    def append(self, row: Mapping[str, Any]) -> None:
        line = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(line) > _MAX_LINE:
            raise _refuse("record_too_large")
        if self._leak_check is not None and self._leak_check(line):
            raise _refuse("record_holds_text")
        fd = self._open()
        try:
            written = os.write(fd, line)
        finally:
            os.close(fd)
        if written != len(line):
            raise _refuse("record_short_write")
        self._count += 1

    def append_call(self, record: CallRecord) -> None:
        self.append(record.as_dict())

    def append_event(self, kind: str, **fields: Any) -> None:
        self.append(event_line(kind, fields))


# ---------------------------------------------------------------------------- the readers


def _lines(path: Path) -> list[Any]:
    try:
        data = path.read_bytes()
    except OSError:
        raise _refuse("records_unreadable") from None
    rows: list[Any] = []
    for raw in data.decode("utf-8", "strict").splitlines():
        if raw.strip():
            try:
                rows.append(json.loads(raw))
            except ValueError:
                raise _refuse("records_line_not_json") from None
    return rows


def read_calls(path: Path) -> list[CallRecord]:
    """Every call record of a ``calls.jsonl``, in file order, each re-checked on read."""
    out: list[CallRecord] = []
    for row in _lines(path):
        if not isinstance(row, dict):
            raise _refuse("record_shape_invalid", "call")
        out.append(CallRecord.from_dict(row))
    return out


def read_events(path: Path, kind: str | None = None) -> list[dict[str, Any]]:
    """The run-level events of an ``events.jsonl`` (optionally one ``kind``)."""
    rows = [r for r in _lines(path) if isinstance(r, dict) and r.get("schema") == EVENT_SCHEMA]
    return [r for r in rows if kind is None or r.get("kind") == kind]

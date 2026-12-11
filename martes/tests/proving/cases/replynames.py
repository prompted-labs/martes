"""The reply-name measurement (S-19 security ruling, ``S-19_reply_model_ruling.md`` section 2).

A **test-side, in-process** observer on the cloud calls PT-4 and PT-1 (c) glm already make. It adds
no request of any kind. While a leg runs inside ``observing(observer)`` it sees:

* every reply the remote-role model returns -- ``ModelResponse.model_name``, read *after* the
  product's own ``LedgeredModel.request`` returned it (the product's checks, ledger row and content
  record have all run; the observer changes nothing and never raises into the product);
* every request the product's ``LedgeredModel.request`` refuses with ``PassContentRefused`` (F2,
  G2 plan amendment 6 item 2 (c)): the call, the role and the ``pass_content_*`` code only, and the
  refusal is re-raised unchanged so the leg records its typed outcome;
* every ``/api/tags`` read the product itself makes (``DaemonClient.read_tags``: the start-up
  local-role check and any role report), from which only ``remote_model`` and ``remote_host`` of
  each **remote** role's tag are taken.

**Limits (all of the ruling's):**

* Only ``model_name``, ``remote_model`` and ``remote_host`` are recorded, plus equality booleans,
  counts, the call's run id, the daemon version and (re-ruling 1) each remote tag's listed
  digest, so the session-end model-list read can check all three against these start-up values
  (``proving.cases.sessiontags``). No reply content, no usage, no header, no other
  ``/api/tags`` field.
* A name is recorded verbatim only if it matches ``^[A-Za-z0-9._:/-]{1,128}$``; otherwise only
  ``nonconforming``, its length and its SHA-256 (a provider-controlled string is untrusted input).
* Nothing is logged through ``martes.obs``; the product log, ledger and audit are untouched.
* The payload leaves the leg only if the session's canary set scores **0** on it (``gate``), and
  the host stages it as an evidence artifact only after its own canary scan also scores 0
  (``stage``). The case outcome carries counts and flags only, never a name.

**Fact the ruling did not have (recorded, not worked around).** The remote-role chat path makes
no ``/api/tags`` read around a call (only ``embed`` brackets its call that way); within these
legs the product's only model-list read is the start-up local-role check. ``remote_model`` and
``remote_host`` are therefore taken from that read, and ``reads`` says how many there were. No
read is added to obtain an "after" value.

``equals_base_tag`` compares with ``base_tag(tag)``: the daemon's own rule, verified by interop at
v0.40.19 (``internal/modelref/modelref.go``, ``parseSourceSuffix``; S-19 re-ruling 1). Split at the
last colon; a ``cloud`` or ``local`` suffix (case-insensitive) sets the source and is removed;
legacy ``-cloud`` counts only at the end of a suffix after a colon (``llama3:8b-cloud`` gives
``llama3:8b``); a bare ``x-cloud`` with no colon is not a source suffix; nested suffixes are
rejected (no base).
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol

from proving.cases.passcontent import CODE_FIELD, pass_content_code

__all__ = [
    "ARTIFACT_DIRECTORY",
    "BASE_RULE",
    "NAME_FORM",
    "PAYLOAD_KEY",
    "REPLY_NAME_LEGS",
    "SCHEMA",
    "ReplyNameObserver",
    "base_tag",
    "entry_for",
    "gate",
    "name_fact",
    "observing",
    "stage",
]

NAME_FORM: Final = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
SCHEMA: Final = "martes.proving.reply_names/1"
PAYLOAD_KEY: Final = "reply_names"
ARTIFACT_DIRECTORY: Final = "reply_names"
REPLY_NAME_LEGS: Final = frozenset(
    {"legs_pt1.window_series", "legs_pt1.series", "legs_pt2_pt4.transcribe_pages"}
)
BASE_RULE: Final = (
    "ollama 0.40.19 parseSourceSuffix: split at the last colon; suffix cloud or local "
    "(case-insensitive) removed; legacy -cloud only after a colon; nested suffixes rejected"
)
_SOURCES: Final = ("cloud", "local")
_LEGACY: Final = "-cloud"


class Canaries(Protocol):
    def count_bytes(self, data: bytes) -> int: ...


def name_fact(value: object) -> dict[str, Any]:
    """A name as the evidence may hold it: verbatim if it has the allowed form, else its length
    and SHA-256 only; ``absent`` when there is none."""
    if value is None:
        return {"absent": True}
    if isinstance(value, str) and NAME_FORM.fullmatch(value):
        return {"name": value}
    data = (value if isinstance(value, str) else repr(value)).encode("utf-8", "surrogatepass")
    return {"nonconforming": True, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _source_split(tag: str) -> tuple[str, str] | None:
    """``(base, source)`` when ``tag`` carries a source suffix, else ``None``."""
    name, colon, suffix = tag.rpartition(":")
    if not colon:
        return None  # no colon: never a source suffix (a bare x-cloud is a plain name)
    lower = suffix.lower()
    if lower in _SOURCES:
        return name, lower
    if lower.endswith(_LEGACY) and len(suffix) > len(_LEGACY):
        return f"{name}:{suffix[: -len(_LEGACY)]}", "cloud"
    return None


def base_tag(tag: str) -> str | None:
    """The name the daemon asks for (see the module docstring); ``None`` when ``tag`` carries
    no source suffix, the base is empty, or the base carries a suffix again (nested)."""
    split = _source_split(tag)
    if split is None:
        return None
    base = split[0]
    if not base or base.startswith(":") or _source_split(base) is not None:
        return None
    return base


@dataclass
class _Read:
    listed: bool
    remote_model: str | None
    remote_host: str | None
    digest: str | None = None


def _fields(read: _Read) -> tuple[object, ...]:
    return (read.listed, read.remote_model, read.remote_host, read.digest)


def entry_for(entries: Sequence[Any], tag: str) -> Any:
    """The entry listed under ``tag`` (its ``name`` or ``model``, as the product's
    ``find_entry``); ``None`` when absent or ambiguous."""
    found = [e for e in entries if tag in _names(e)]
    return found[0] if len(found) == 1 else None


def _names(entry: Any) -> tuple[Any, ...]:
    names = getattr(entry, "names", None)
    if callable(names):
        return tuple(names())
    return (getattr(entry, "name", None),)


@dataclass
class ReplyNameObserver:
    """What the hooks saw in one leg. Raw strings stay in this process; ``payload`` holds facts."""

    run_id: str
    daemon_version: str | None = None
    roles: dict[str, str] = field(default_factory=dict)
    """Remote role -> configured tag, as the product's registry names them."""
    replies: list[dict[str, Any]] = field(default_factory=list)
    refused: list[dict[str, Any]] = field(default_factory=list)
    """Requests the product refused with ``PassContentRefused``: call, role and code (F2)."""
    reads: list[dict[str, _Read]] = field(default_factory=list)
    errors: int = 0
    _call: str | None = None
    _requests: int = 0

    def begin_call(self, label: str) -> None:
        """The leg is about to make chat ``label``; replies until the next call belong to it."""
        self._call, self._requests = label, 0

    def note_roles(self, registry: Any) -> None:
        try:
            for binding in registry.configured("remote"):
                if isinstance(binding.tag, str):
                    self.roles[str(binding.role)] = binding.tag
        except Exception:  # noqa: BLE001 - an observer never raises into the product
            self.errors += 1

    def on_tags(self, client: Any, entries: Sequence[Any]) -> None:
        try:
            self.note_roles(client.registry)
            read: dict[str, _Read] = {}
            for role, tag in self.roles.items():
                entry = entry_for(entries, tag)
                read[role] = _Read(
                    entry is not None,
                    None if entry is None else entry.remote_model,
                    None if entry is None else entry.remote_fields.get("remote_host"),
                    None if entry is None else getattr(entry, "digest", None),
                )
            self.reads.append(read)
        except Exception:  # noqa: BLE001
            self.errors += 1

    def on_reply(self, binding: Any, response: Any) -> None:
        try:
            role, tag = str(binding.role), binding.tag
            if binding.spec.locality != "remote" or not isinstance(tag, str):
                return
            self.roles.setdefault(role, tag)
            name = getattr(response, "model_name", None)
            latest = next((r[role] for r in reversed(self.reads) if role in r), None)
            remote = None if latest is None else latest.remote_model
            base = base_tag(tag)
            self._requests += 1
            self.replies.append(
                {
                    "call": self._call,
                    "request": self._requests,
                    "role": role,
                    "run_id": self.run_id,
                    "daemon_version": self.daemon_version,
                    "_name": name,
                    "reply_name": name_fact(name),
                    "equals_tag": name == tag,
                    "equals_base_tag": base is not None and name == base,
                    "equals_remote_model": None if remote is None else name == remote,
                }
            )
        except Exception:  # noqa: BLE001
            self.errors += 1

    def on_refused(self, binding: Any, refusal: BaseException) -> None:
        """A request the product refused before sending it (F2): never a reply, always counted."""
        try:
            code = pass_content_code(refusal)
            if code is None:
                return
            self.refused.append(
                {
                    "call": self._call,
                    "role": str(getattr(binding, "role", "")) or None,
                    "run_id": self.run_id,
                    CODE_FIELD: code,
                }
            )
        except Exception:  # noqa: BLE001
            self.errors += 1

    def payload(self) -> dict[str, Any]:
        """The record-safe facts (see the module docstring)."""
        per_role: dict[str, Any] = {}
        for role, tag in sorted(self.roles.items()):
            mine = [r for r in self.replies if r["role"] == role]
            reads = [r[role] for r in self.reads if role in r]
            per_role[role] = {
                "tag": name_fact(tag),
                "measured": bool(mine),
                "replies": len(mine),
                "distinct_reply_names": len({repr(r["_name"]) for r in mine}),
                "equals_tag": sum(1 for r in mine if r["equals_tag"]),
                "equals_base_tag": sum(1 for r in mine if r["equals_base_tag"]),
                "equals_remote_model": sum(1 for r in mine if r["equals_remote_model"] is True),
                "reads": len(reads),
                "listed": [r.listed for r in reads],
                "remote_model": [name_fact(r.remote_model) for r in reads],
                "remote_host": [name_fact(r.remote_host) for r in reads],
                "digest": [name_fact(r.digest) for r in reads],
                "remote_fields_changed_between_reads": (
                    None if len(reads) < 2 else len({_fields(r) for r in reads}) > 1
                ),
            }
        return {
            "schema": SCHEMA,
            "run_id": self.run_id,
            "daemon_version": name_fact(self.daemon_version),
            "base_rule": BASE_RULE,
            "replies": [{k: v for k, v in r.items() if k != "_name"} for r in self.replies],
            "pass_content_refused": [dict(r) for r in self.refused],
            "per_role": per_role,
            "tags_reads": len(self.reads),
            "observer_errors": self.errors,
        }


@contextmanager
def observing(observer: ReplyNameObserver) -> Iterator[ReplyNameObserver]:
    """Hook the product's reply and model-list read for this leg process only (restored after).

    Each hook calls the product's own method first and returns its result unchanged; the observer
    only reads. Never used outside a leg (the host never imports the product's model classes)."""
    from martes.llm.client import DaemonClient
    from martes.llm.errors import PassContentRefused
    from martes.llm.model import LedgeredModel

    request = LedgeredModel.request
    read_tags = DaemonClient.read_tags

    @functools.wraps(request)
    async def observed_request(self: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            response = await request(self, *args, **kwargs)
        except PassContentRefused as refusal:
            observer.on_refused(getattr(self, "_binding", None), refusal)
            raise
        observer.on_reply(getattr(self, "_binding", None), response)
        return response

    @functools.wraps(read_tags)
    async def observed_read_tags(self: Any) -> Any:
        entries = await read_tags(self)
        observer.on_tags(self, entries)
        return entries

    LedgeredModel.request = observed_request  # type: ignore[method-assign]
    DaemonClient.read_tags = observed_read_tags  # type: ignore[method-assign]
    try:
        yield observer
    finally:
        LedgeredModel.request = request  # type: ignore[method-assign]
        DaemonClient.read_tags = read_tags  # type: ignore[method-assign]


def _bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def gate(payload: Mapping[str, Any], canaries: Canaries) -> dict[str, Any]:
    """The payload with ``canary_hits: 0``, or only ``withheld`` and the hit count."""
    hits = canaries.count_bytes(_bytes(payload))
    if hits:
        return {"schema": SCHEMA, "withheld": True, "canary_hits": hits}
    return {**payload, "canary_hits": 0}


def _summary(payload: Mapping[str, Any]) -> dict[str, Any]:
    roles = payload.get("per_role")
    return {
        "replies": len(payload.get("replies") or []),
        "pass_content_refused": len(payload.get("pass_content_refused") or []),
        "observer_errors": payload.get("observer_errors"),
        "tags_reads": payload.get("tags_reads"),
        "per_role": {
            str(role): {
                k: facts.get(k)
                for k in (
                    "measured",
                    "replies",
                    "distinct_reply_names",
                    "equals_tag",
                    "equals_base_tag",
                    "equals_remote_model",
                    "reads",
                    "remote_fields_changed_between_reads",
                )
            }
            for role, facts in (roles.items() if isinstance(roles, Mapping) else ())
            if isinstance(facts, Mapping)
        },
    }


def stage(
    report: Mapping[str, Any],
    *,
    canaries: Canaries,
    evidence: Path | None,
    run_id: str,
    label: str,
) -> dict[str, Any]:
    """``report`` without its payload and with ``reply_names_artifact`` (counts and flags only).

    The payload is written to ``<evidence>/reply_names/<run_id>-<label>.json`` (new file, 0600)
    only when the leg's gate let it out and the host's canary scan of it is also 0."""
    rest = {k: v for k, v in report.items() if k != PAYLOAD_KEY}
    payload = report.get(PAYLOAD_KEY)
    out: dict[str, Any] = {"staged": False}
    if not isinstance(payload, Mapping) or payload.get("schema") != SCHEMA:
        out["reason"] = "reply_names_missing"
    elif payload.get("withheld") or payload.get("canary_hits") != 0:
        out.update(reason="withheld_in_leg_canary_hits", canary_hits=payload.get("canary_hits"))
    else:
        data = _bytes(payload) + b"\n"  # exactly the file's bytes: its sha256 is checkable
        hits = canaries.count_bytes(data)
        out.update(_summary(payload), canary_hits=hits, sha256=hashlib.sha256(data).hexdigest())
        if hits:
            out["reason"] = "withheld_on_host_canary_hits"
        elif evidence is None:
            out["reason"] = "no_evidence_directory"
        else:
            directory = evidence / ARTIFACT_DIRECTORY
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            name = f"{run_id}-{label}.json"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            try:
                fd = os.open(directory / name, flags, 0o600)
            except FileExistsError:
                out["reason"] = "reply_names_artifact_exists"
            else:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                out.update(staged=True, artifact=f"{ARTIFACT_DIRECTORY}/{name}")
    return {**rest, "reply_names_artifact": out}

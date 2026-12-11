"""The session-end model-list read, extended per S-19 security re-ruling 1 (b).

The review's session-end read is one read-only ``GET /api/tags`` from the host, the recorded
decision's "model-list read". Before this change it recorded only the entry count and
``sha256(sorted "name digest" lines)``, from a shell command outside the repo. This module is that
same single read, made repeatable. It adds **no request**. It keeps the existing hash
(``model_list``), so session before/after records stay comparable.

**What it adds.** For each remote role tag that a reply-name artifact
(``<evidence>/reply_names/*.json``, ``proving.cases.replynames``) recorded at start-up, it checks
the start-up values of ``listed``, ``remote_model``, ``remote_host`` and ``digest`` against this
read.

- The result is equality flags.
- A mismatch is recorded as a code (``remote_model_changed``, ``remote_host_changed``,
  ``digest_changed``, ``listing_changed``), never as the strings.
- Values are compared in their evidence form (``replynames.name_fact``: verbatim when
  conforming, else length and SHA-256), so equal facts mean equal strings.

**Codes when a side is missing.**

- When the read fails, every role is ``after_not_observed``. The ruling's fallback is the digest
  equality of the existing tag diff. No second read is made.
- When an artifact has no start-up read for a role, that role is ``startup_not_observed``.

Run it from ``martes/tests``:

``python -m proving.cases.sessiontags --evidence <dir> --out <file> [--port 11434]``

The output file is new, mode 0600, and written once.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from proving.cases.replynames import ARTIFACT_DIRECTORY, SCHEMA, entry_for, name_fact

__all__ = [
    "FIELDS",
    "SESSION_SCHEMA",
    "compare_role",
    "end_state",
    "model_list",
    "read_tags_body",
    "session_end",
]

SESSION_SCHEMA: Final = "martes.proving.session_tags/1"
FIELDS: Final = ("listed", "remote_model", "remote_host", "digest")
_CODES: Final = {
    "listed": "listing_changed",
    "remote_model": "remote_model_changed",
    "remote_host": "remote_host_changed",
    "digest": "digest_changed",
}


def read_tags_body(
    port: int = 11434, *, connect: Callable[[str, int], http.client.HTTPConnection] | None = None
) -> bytes | None:
    """The one read-only ``GET /api/tags`` from the host (no credential); ``None`` on failure."""
    factory = connect or (lambda h, p: http.client.HTTPConnection(h, p, timeout=10.0))
    connection = factory("127.0.0.1", port)
    try:
        connection.request("GET", "/api/tags")
        response = connection.getresponse()
        body = response.read(8 * 1024 * 1024)
        return body if response.status == 200 else None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def model_list(entries: Sequence[Any]) -> dict[str, Any]:
    """The existing session record: entry count and sha256 of the sorted "name digest" lines."""
    lines = sorted(f"{e.name} {e.digest or ''}" for e in entries)
    data = "\n".join(lines).encode("utf-8")
    return {"entries": len(entries), "sha256_name_digest_lines": hashlib.sha256(data).hexdigest()}


def end_state(entries: Sequence[Any], tag: str) -> dict[str, Any]:
    """One tag's four fields at session end, in evidence form."""
    entry = entry_for(entries, tag)
    return {
        "listed": entry is not None,
        "remote_model": name_fact(None if entry is None else entry.remote_model),
        "remote_host": name_fact(None if entry is None else entry.remote_fields.get("remote_host")),
        "digest": name_fact(None if entry is None else entry.digest),
    }


def _startup(per_role: Mapping[str, Any]) -> dict[str, Any] | None:
    """The start-up read's four fields (the first model-list read the observer saw)."""
    try:
        if int(per_role.get("reads", 0)) < 1:
            return None
        return {
            "listed": bool(per_role["listed"][0]),
            "remote_model": per_role["remote_model"][0],
            "remote_host": per_role["remote_host"][0],
            "digest": per_role["digest"][0],
        }
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def compare_role(
    startup: Mapping[str, Any] | None, end: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Equality flags and mismatch codes for one role (never the values)."""
    if end is None or startup is None:
        code = "after_not_observed" if end is None else "startup_not_observed"
        return {**{f"{f}_equal": None for f in FIELDS}, "codes": [code]}
    flags = {f"{f}_equal": startup.get(f) == end.get(f) for f in FIELDS}
    codes = [_CODES[f] for f in FIELDS if not flags[f"{f}_equal"]]
    return {**flags, "codes": codes}


def _artifacts(evidence: Path) -> list[tuple[str, Mapping[str, Any]]]:
    directory = evidence / ARTIFACT_DIRECTORY
    out: list[tuple[str, Mapping[str, Any]]] = []
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else ():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out.append((path.name, {}))
            continue
        out.append((path.name, data if isinstance(data, Mapping) else {}))
    return out


def session_end(
    evidence: Path, *, body: bytes | None, parse: Callable[[bytes], Sequence[Any]] | None = None
) -> dict[str, Any]:
    """The session-end record over ``body`` (the one read; ``None``: it failed)."""
    if parse is None:
        from martes.llm.identity import parse_tags  # noqa: PLC0415 - the product's own parser

        parse = parse_tags
    entries: Sequence[Any] | None = None
    unreadable: str | None = None
    if body is not None:
        try:
            entries = parse(body)
        except Exception as problem:  # noqa: BLE001 - recorded by code only
            unreadable = str(getattr(problem, "reason_code", type(problem).__name__))
    record: dict[str, Any] = {
        "schema": SESSION_SCHEMA,
        "requests": 1,
        "read": "ok" if entries is not None else (unreadable or "not_observed"),
        "model_list": None if entries is None else model_list(entries),
        "artifacts": [],
    }
    for name, artifact in _artifacts(evidence):
        roles: dict[str, Any] = {}
        per_role = artifact.get("per_role") if artifact.get("schema") == SCHEMA else None
        for role, facts in (per_role or {}).items():
            if not isinstance(facts, Mapping):
                continue
            tag_fact = facts.get("tag")
            tag = tag_fact.get("name") if isinstance(tag_fact, Mapping) else None
            if not isinstance(tag, str):
                roles[str(role)] = {
                    **{f"{f}_equal": None for f in FIELDS},
                    "codes": ["tag_not_recorded"],
                }
                continue
            end = None if entries is None else end_state(entries, tag)
            roles[str(role)] = compare_role(_startup(facts), end)
        record["artifacts"].append(
            {"artifact": name, "usable": per_role is not None, "roles": roles}
        )
    return record


def _write_new(path: Path, record: Mapping[str, Any]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True, indent=2) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m proving.cases.sessiontags")
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--port", type=int, default=11434)
    args = parser.parse_args(argv)
    record = session_end(args.evidence, body=read_tags_body(args.port))
    _write_new(args.out, record)
    changed = any(r["codes"] for a in record["artifacts"] for r in a["roles"].values())
    print(json.dumps({"read": record["read"], "any_code": changed}, sort_keys=True))
    return 0 if record["read"] == "ok" and not changed else 1


if __name__ == "__main__":
    sys.exit(main())

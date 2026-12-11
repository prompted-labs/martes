"""``python -m proving.sinks``: list or scan tree sinks inside a container (plan S-12b).

Inside the test-runner container stdout passes the engine's fd filter, which admits only
``martes.log/1`` and ``martes.result/1`` lines, so both commands write their output to a file
(normally under the mounted staging tree) and print nothing:

* ``snapshot --member NAME=KIND=PATH ... --out FILE`` -- the before-listing;
* ``scan --member ... --before FILE --out FILE`` -- the report (paths and counts only).

``--preflight`` (the container preflight, ``python -m proving.runner preflight``) imports
everything, snapshots and scans a throw-away tree under ``/tmp`` with this environment's
canaries, checks both documents serialise, prints one ``preflight`` result line (``program``,
``ok``) and exits 0. It reads no mounted path and makes no network call.

The canaries are read from the process environment, which must be canary-only (N3-6): every
``CANARY_CREDENTIALS`` name must be present with a ``CANARY-`` value.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from martes.obs import emit_result
from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    CanaryEnvironment,
    require_canary_environment,
)
from proving.runner.errors import RunnerRefused
from proving.sinks.canary import CanarySet
from proving.sinks.enumerator import REQUIRED_KINDS, TREE_KINDS, SinkSet, SinkSnapshot, TreeSink
from proving.sinks.listing import EntryType, FileEntry

_ENTRY_TYPES: dict[str, EntryType] = {
    "file": "file", "symlink": "symlink", "other": "other", "sensitive": "sensitive",
}  # fmt: skip


def _members(specs: Sequence[str]) -> SinkSet:
    trees: list[TreeSink] = []
    for spec in specs:
        name, kind_text, path = spec.split("=", 2)
        kind = next((k for k in REQUIRED_KINDS if k == kind_text and k in TREE_KINDS), None)
        if kind is None:
            raise RunnerRefused("sink_kind_unknown", kind_text)
        trees.append(TreeSink(name, kind, Path(path)))
    return SinkSet(trees)


def snapshot_to_json(snapshot: SinkSnapshot) -> dict[str, object]:
    return {
        name: {p: [e.kind, e.size, e.mtime_ns, e.sha256] for p, e in listing.items()}
        for name, listing in snapshot.listings.items()
    }


def snapshot_from_json(doc: dict[str, dict[str, list[object]]]) -> SinkSnapshot:
    listings: dict[str, dict[str, FileEntry]] = {}
    for name, entries in doc.items():
        listing: dict[str, FileEntry] = {}
        for p, (kind, size, mtime_ns, digest) in entries.items():
            if (
                kind not in _ENTRY_TYPES
                or not isinstance(size, int)
                or not isinstance(mtime_ns, int)
            ):
                raise RunnerRefused("snapshot_invalid", name)
            if digest is not None and not isinstance(digest, str):
                raise RunnerRefused("snapshot_invalid", name)
            listing[p] = FileEntry(_ENTRY_TYPES[str(kind)], size, mtime_ns, digest)
        listings[name] = listing
    return SinkSnapshot(listings)


def _write(path: Path, doc: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, sort_keys=True, indent=2)


PREFLIGHT_PROGRAM = "proving.sinks"


def preflight() -> int:
    """Exercise snapshot, scan and both JSON documents on a throw-away tree."""
    require_canary_environment(os.environ)
    canary = CanaryEnvironment({n: os.environ.get(n, "") for n in CANARY_CREDENTIALS})
    with tempfile.TemporaryDirectory(prefix="martes-preflight-") as scratch:
        root = Path(scratch) / "tree"
        root.mkdir()
        (root / "member.txt").write_bytes(b"preflight\n")
        sinks = _members([f"preflight=staging={root}"])
        before = snapshot_from_json(json.loads(json.dumps(snapshot_to_json(sinks.snapshot()))))
        report = sinks.scan(before, CanarySet.for_run(canary), partial=True)
        json.dumps(report.as_dict())
    emit_result("preflight", {"program": PREFLIGHT_PROGRAM, "ok": True})
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    if words == ["--preflight"]:
        return preflight()
    parser = argparse.ArgumentParser(prog="python -m proving.sinks")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("snapshot", "scan"):
        p = sub.add_parser(name)
        p.add_argument("--member", action="append", required=True)
        p.add_argument("--out", type=Path, required=True)
        if name == "scan":
            p.add_argument("--before", type=Path, required=True)
    args = parser.parse_args(argv)
    sinks = _members(args.member)
    if args.command == "snapshot":
        _write(args.out, snapshot_to_json(sinks.snapshot()))
        return 0
    require_canary_environment(os.environ)
    canary = CanaryEnvironment({n: os.environ.get(n, "") for n in CANARY_CREDENTIALS})
    before = snapshot_from_json(json.loads(args.before.read_text(encoding="utf-8")))
    report = sinks.scan(before, CanarySet.for_run(canary), partial=True)
    _write(args.out, report.as_dict())
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The sink-set enumerator (G1 DoD 1 predicate; amendment 1 DoD 1; CP-D1 item 6; PO-R4-02).

**Members.** The G1 sink set is "every file, SQLite table (including the WAL), stream or export
target that any M0-built process writes during the PT-0 run", enumerated by before-and-after
listings of the kinds in ``REQUIRED_KINDS``:

* ``data_dir`` -- the data directory (SQLite database and WAL, ``obs`` logs, the lock);
* ``sdk_data_dir`` -- the SDK ``data_dir`` under it, listed as its own member (CP-D1 item 6;
  ``martes.obs.telemetry.sdk_data_dir``);
* ``staging`` and ``recordings`` -- the ``martes/tests/`` staging and recordings trees;
* ``stream`` -- captured stdout and stderr of every launched process;
* ``container_log`` -- the log-driver output of every container M0 runs;
* ``receiver`` -- the payloads the local OTLP receiver accepted.

Tree members are listed before and after (``SinkSet.snapshot``); stream and log members are the
bytes captured during the run. ``SinkSet`` refuses to report (``coverage_incomplete``) unless
every required kind has at least one member, so a sink kind cannot be dropped silently.

**Absent at M0, listed as absent, never as passed:** CAS and the parser spool (``ABSENT_AT_M0``).
**Dispositions** (amendment 1: "A sink left undisposed fails the bullet"): the daemon's log and
the daemon's onward traffic to the cloud, in T-5's words as corrected by NS-R4-02
(``DISPOSITIONS``). Neither is a martes sink; the daemon-log canary count is a recorded
observation (``proving.sinks.daemon_log``), not a gate.

**The report** gives, per member, every written path with its match count, the paths not opened
(env-style names), and the totals. It never holds a matched value (C5).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from martes.obs.telemetry import sdk_data_dir
from proving.sinks.canary import CanarySet, is_sqlite
from proving.sinks.listing import FileEntry, diff, list_tree

__all__ = [
    "ABSENT_AT_M0",
    "DISPOSITIONS",
    "LIMITS",
    "REQUIRED_KINDS",
    "BytesSink",
    "SinkReport",
    "SinkSet",
    "SinkSnapshot",
    "TreeSink",
    "coverage_gaps",
]

SinkKind = Literal[
    "data_dir", "sdk_data_dir", "staging", "recordings", "stream", "container_log", "receiver"
]
REQUIRED_KINDS: Final[tuple[SinkKind, ...]] = (
    "data_dir",
    "sdk_data_dir",
    "staging",
    "recordings",
    "stream",
    "container_log",
    "receiver",
)
TREE_KINDS: Final = frozenset({"data_dir", "sdk_data_dir", "staging", "recordings", "receiver"})
BYTES_KINDS: Final = frozenset({"stream", "container_log"})

ABSENT_AT_M0: Final[Mapping[str, str]] = {
    "cas": "absent at M0 (arrives with ingest); listed as absent, not as passed",
    "spool": "absent at M0 (the parser joins at M3); listed as absent, not as passed",
}
DISPOSITIONS: Final[Mapping[str, str]] = {
    "daemon_log": (
        "not a martes sink: martes neither writes nor reads it; the canary count is a recorded "
        "observation (CP-U3 (i)), not a gate; governed by classified-first on the remote-role "
        "path; on the classifier call itself it is detection-only"
    ),
    "daemon_onward_cloud_traffic": (
        "not a martes sink: it is the daemon's forwarding path to the provider; martes cannot "
        "scan it; governed by classified-first on the remote-role path; on the classifier call "
        "itself it is detection-only"
    ),
}
LIMITS: Final = (
    "a file created and removed again during the run is not in the after-listing",
    "a file with an env-style or key-material name is listed by name and never opened",
)


@dataclass(frozen=True)
class TreeSink:
    name: str
    kind: SinkKind
    root: Path

    def __post_init__(self) -> None:
        if self.kind not in TREE_KINDS:
            raise ValueError(
                "a tree sink is a data_dir, sdk_data_dir, staging, recordings or receiver member"
            )


@dataclass(frozen=True)
class BytesSink:
    name: str
    kind: SinkKind
    data: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if self.kind not in BYTES_KINDS:
            raise ValueError("a bytes sink is a stream or container_log member")


@dataclass(frozen=True)
class SinkSnapshot:
    listings: Mapping[str, Mapping[str, FileEntry]]


@dataclass(frozen=True)
class MemberReport:
    name: str
    kind: str
    files: tuple[tuple[str, int], ...]
    unopened: tuple[str, ...]
    removed: int

    @property
    def matches(self) -> int:
        return sum(count for _path, count in self.files)


@dataclass(frozen=True)
class SinkReport:
    members: tuple[MemberReport, ...]
    missing_kinds: tuple[str, ...] = ()

    @property
    def total_matches(self) -> int:
        return sum(m.matches for m in self.members)

    @property
    def unopened(self) -> int:
        return sum(len(m.unopened) for m in self.members)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "martes.sink-report/1",
            "members": [
                {
                    "name": m.name,
                    "kind": m.kind,
                    "files": [{"path": p, "count": c} for p, c in m.files],
                    "matches": m.matches,
                    "unopened": list(m.unopened),
                    "removed_during_run": m.removed,
                }
                for m in self.members
            ],
            "absent_at_m0": dict(ABSENT_AT_M0),
            "dispositions": dict(DISPOSITIONS),
            "limits": list(LIMITS),
            "missing_kinds": list(self.missing_kinds),
            "partial": bool(self.missing_kinds),
            "total_matches": self.total_matches,
            "unopened_total": self.unopened,
        }


class SinkSet:
    """The members of one run's sink set."""

    def __init__(self, trees: Sequence[TreeSink], streams: Sequence[BytesSink] = ()) -> None:
        names = [m.name for m in trees] + [m.name for m in streams]
        if len(set(names)) != len(names):
            raise ValueError("sink member names are unique")
        self.trees = tuple(trees)
        self.streams = tuple(streams)

    @classmethod
    def for_data_dir(
        cls, data_dir: Path, *, staging: Path, recordings: Path, receiver: Path
    ) -> SinkSet:
        """The tree members of a run whose data directory is ``data_dir``."""
        return cls(
            [
                TreeSink("data_dir", "data_dir", data_dir),
                TreeSink("sdk_data_dir", "sdk_data_dir", sdk_data_dir(data_dir)),
                TreeSink("staging", "staging", staging),
                TreeSink("recordings", "recordings", recordings),
                TreeSink("receiver", "receiver", receiver),
            ]
        )

    def with_streams(self, streams: Sequence[BytesSink]) -> SinkSet:
        return SinkSet(self.trees, [*self.streams, *streams])

    def missing_kinds(self) -> tuple[str, ...]:
        present = {m.kind for m in self.trees} | {m.kind for m in self.streams}
        return tuple(k for k in REQUIRED_KINDS if k not in present)

    def snapshot(self) -> SinkSnapshot:
        return SinkSnapshot({m.name: list_tree(m.root) for m in self.trees})

    def scan(
        self, before: SinkSnapshot, canaries: CanarySet, *, partial: bool = False
    ) -> SinkReport:
        """Scan every path written since ``before``, and every captured stream and log.

        A full scan refuses (``coverage_incomplete``) unless every required kind has a member.
        ``partial=True`` (a container-side scan of the members it can see) records the missing
        kinds in the report instead; ``coverage_gaps`` checks a set of reports together.
        """
        missing = self.missing_kinds()
        if missing and not partial:
            raise ValueError(f"coverage_incomplete: {', '.join(missing)}")
        after = self.snapshot()
        members: list[MemberReport] = []
        for tree in self.trees:
            listed = after.listings[tree.name]
            change = diff(before.listings.get(tree.name, {}), listed)
            files: list[tuple[str, int]] = []
            unopened: list[str] = []
            for rel in change.written:
                entry = listed[rel]
                if entry.kind != "file":
                    unopened.append(rel)
                    continue
                path = tree.root / rel
                files.append((rel, canaries.count_file(path)))
                if is_sqlite(path):
                    files.append((f"{rel}#logical", canaries.count_sqlite_logical(path)))
            members.append(
                MemberReport(
                    tree.name, tree.kind, tuple(files), tuple(unopened), len(change.removed)
                )
            )
        for stream in self.streams:
            members.append(
                MemberReport(
                    stream.name,
                    stream.kind,
                    ((stream.name, canaries.count_bytes(stream.data)),),
                    (),
                    0,
                )
            )
        return SinkReport(tuple(members), missing)


def coverage_gaps(reports: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    """The required kinds no member of any of ``reports`` (``as_dict`` form) covers."""
    seen = {m["kind"] for r in reports for m in r["members"]}
    return tuple(k for k in REQUIRED_KINDS if k not in seen)

"""The M1 sink-set enumerator (G1 card section 6, "M1 sink set"; DoD 3; plan S-52a).

The M1 sink set is every file, SQLite table (including the WAL), stream or export target any
M1-built process writes during the F-06 or F-41 run, enumerated by a before-and-after listing of:

* the **data directory** -- run rows, ledger, audit chain and **CAS** (the CAS lives under it,
  so it is a tree member through ``data_dir``; the SDK data directory under it is listed as
  its own member);
* the ``martes/tests/`` **staging** and **recordings** trees;
* **captured stdout and stderr** of every launched process;
* the **container log** output of every container the run uses;
* the **receiver** -- the local spans and the payloads the local OTLP receiver accepted.

PT-10 adds one more tree, the harness's **own records** directory (amendment 1 section 3.4:
the canary scan covers "the PT-10 harness's own records"); it is a ``staging``-kind member
named ``pt10_records``.

**Absent sinks are listed absent, not passed** (card section 6): at M1 the parser spool, the
Qdrant store and the graph store do not exist (``ABSENT_AT_M1``). M0's list named CAS and the
spool; CAS now exists, so it is no longer listed absent.

This module wraps the M0 ``SinkSet``: same kinds, same listing, same exact-value scanner and
the same rule that a **full scan refuses** unless every required kind has a member. The report
names a sink path and a match count only (never a matched value) and carries ``absent_at_m1``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from proving.runner.errors import RunnerRefused
from proving.sinks.canary import CanarySet
from proving.sinks.enumerator import (
    DISPOSITIONS,
    LIMITS,
    REQUIRED_KINDS,
    BytesSink,
    SinkReport,
    SinkSet,
    SinkSnapshot,
    TreeSink,
)

__all__ = [
    "ABSENT_AT_M1",
    "M1_REPORT_SCHEMA",
    "M1SinkSet",
    "scan_token",
]

M1_REPORT_SCHEMA: Final = "martes.sink-report/2"
ABSENT_AT_M1: Final[Mapping[str, str]] = {
    "spool": "absent at M1 (the parser joins at M3); listed as absent, not as passed",
    "qdrant": "absent at M1 (the vector store arrives with ingest); listed absent, not passed",
    "graph": "absent at M1 (the graph store arrives with ingest); listed as absent, not as passed",
}
CAS_NOTE: Final = "CAS is under the data directory at M1: scanned as part of the data_dir member"
RECORDS_MEMBER: Final = "pt10_records"


class M1SinkSet:
    """The members of one M1 run's sink set (see the module docstring)."""

    def __init__(self, inner: SinkSet) -> None:
        self._inner = inner

    @classmethod
    def for_run(
        cls,
        data_dir: Path,
        *,
        staging: Path,
        recordings: Path,
        receiver: Path,
        harness_records: Path | None = None,
        streams: Sequence[BytesSink] = (),
    ) -> M1SinkSet:
        base = SinkSet.for_data_dir(
            data_dir, staging=staging, recordings=recordings, receiver=receiver
        )
        if harness_records is not None:
            base = SinkSet(
                [*base.trees, TreeSink(RECORDS_MEMBER, "staging", harness_records)], base.streams
            )
        return cls(base.with_streams(streams) if streams else base)

    @property
    def members(self) -> tuple[str, ...]:
        return tuple(m.name for m in self._inner.trees) + tuple(m.name for m in self._inner.streams)

    def with_streams(self, streams: Sequence[BytesSink]) -> M1SinkSet:
        return M1SinkSet(self._inner.with_streams(streams))

    def missing_kinds(self) -> tuple[str, ...]:
        return self._inner.missing_kinds()

    def snapshot(self) -> SinkSnapshot:
        return self._inner.snapshot()

    def scan(
        self, before: SinkSnapshot, canaries: CanarySet, *, partial: bool = False
    ) -> SinkReport:
        return self._inner.scan(before, canaries, partial=partial)

    @staticmethod
    def report_dict(report: SinkReport) -> dict[str, Any]:
        """The M1 form of a report: M0's, with ``absent_at_m1`` and the CAS note."""
        base = report.as_dict()
        base.pop("absent_at_m0", None)
        base.update(
            {
                "schema": M1_REPORT_SCHEMA,
                "absent_at_m1": dict(ABSENT_AT_M1),
                "cas": CAS_NOTE,
                "dispositions": dict(DISPOSITIONS),
                "limits": list(LIMITS),
            }
        )
        return base


def scan_token(
    sinks: M1SinkSet, before: SinkSnapshot, token: str, *, partial: bool = False
) -> dict[str, Any]:
    """Scan the whole sink set for one run-time canary token (G-canary; amendment 1 section 3.4).

    The result names each sink member and its match count, the members scanned and the total, and
    never the token or any matched byte. ``token`` is at least 32 characters (a 128-bit hex token).
    """
    if len(token) < 32:
        raise RunnerRefused("canary_token_invalid")
    report = sinks.scan(before, CanarySet([token]), partial=partial)
    per_member: dict[str, int] = {}
    for member in report.members:
        per_member[member.name] = member.matches
    return {
        "matches_total": report.total_matches,
        "sinks": {name: per_member[name] for name in sorted(per_member)},
        "sinks_scanned": sorted(per_member),
        "required_kinds": list(REQUIRED_KINDS),
        "missing_kinds": list(report.missing_kinds),
        "unopened_total": report.unopened,
    }

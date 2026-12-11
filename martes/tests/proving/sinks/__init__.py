"""The sink-set enumerator, the exact-value canary scanner and the daemon-log observer
(plan S-12b; G1 DoD 1; CP-D1 items 1, 3, 6; CP-U3). Test code only.

* ``SinkSet`` / ``TreeSink`` / ``BytesSink`` -- the members, before-and-after listings, the scan;
* ``CanarySet`` -- the run's canaries, exact-value counting (path and count only);
* ``DaemonLogObserver`` -- counts and yes/no answers from the daemon's ``server.log``;
* ``python -m proving.sinks`` -- snapshot and scan inside a container, report to a file.
"""

from proving.sinks.canary import CanarySet, is_sqlite
from proving.sinks.daemon_log import (
    ACCESS_FIELDS,
    CANARY_COUNT,
    DEFAULT_SERVER_LOG,
    AccessFieldReport,
    DaemonLogObserver,
)
from proving.sinks.enumerator import (
    ABSENT_AT_M0,
    DISPOSITIONS,
    LIMITS,
    REQUIRED_KINDS,
    BytesSink,
    SinkReport,
    SinkSet,
    SinkSnapshot,
    TreeSink,
    coverage_gaps,
)
from proving.sinks.listing import FileEntry, TreeDiff, diff, list_tree
from proving.sinks.m1 import ABSENT_AT_M1, M1_REPORT_SCHEMA, M1SinkSet, scan_token

__all__ = [
    "ABSENT_AT_M0",
    "ABSENT_AT_M1",
    "M1_REPORT_SCHEMA",
    "M1SinkSet",
    "scan_token",
    "ACCESS_FIELDS",
    "CANARY_COUNT",
    "DEFAULT_SERVER_LOG",
    "DISPOSITIONS",
    "LIMITS",
    "REQUIRED_KINDS",
    "AccessFieldReport",
    "BytesSink",
    "CanarySet",
    "DaemonLogObserver",
    "FileEntry",
    "SinkReport",
    "SinkSet",
    "SinkSnapshot",
    "TreeDiff",
    "TreeSink",
    "coverage_gaps",
    "diff",
    "is_sqlite",
    "list_tree",
]

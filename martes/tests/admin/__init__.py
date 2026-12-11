"""Test-only Ollama admin client and the SEC-R4-02 delete guard (plan S-12a; design T-4; A13).

**Test code only.** This package lives under ``martes/tests/``, which the engine image never
contains (S-10 image scan), and no product module imports it (S-11 scan). It is imported as
``admin`` because pytest puts ``martes/tests/`` on ``sys.path`` for the rootless
``tests/conftest.py``.

The hard constraint it enforces: nothing is ever deleted on the user's daemon except a tag whose
name fullmatches ``^martes-test-<run_id>-[0-9a-f]+$`` and whose current digest equals the digest
recorded for it in its chain-verified C-22 history (the ``test_tag_created`` row, or the latest
``test_tag_repointed`` row after it), the run id being the creation row's. It is enforced at
two independent points: ``admin.guard.check_delete`` and the body check in
``admin.transport.AdminTransport``. Every other case is refused and reported.

* ``AdminClient`` -- copy one of two fixed sources to a temporary name, guarded delete (chained as
  a ``test_tag_deleted`` row), cleanup, ``repoint`` (guarded delete + copy back to the same name,
  recorded as a re-point) and the S-70 drill pair ``create_drill_copy`` (``qwen3:4b``) and
  ``overwrite_repoint`` (``gpt-oss-safeguard:20b`` onto the existing test name, in place);
* ``AdminTransport`` -- the four-route allowlist and the body checks;
* ``check_delete`` / ``GuardDecision`` -- the guard;
* ``read_creation_records`` / ``creation_writer`` -- the creation row, written and read back;
* ``TagManifest`` / ``scan_manifests`` -- the per-session manifest (a hint).
"""

from admin.client import AdminClient, CleanupReport, CreatedTag, RepointedTag
from admin.daemon_errors import COPY_ERROR_CLASSES, classify_copy_failure
from admin.errors import AdminRefused
from admin.guard import GUARD_PASSED, GuardDecision, check_delete
from admin.listing import TagDiff, TagEntry, diff_snapshots, find_entry, parse_tags
from admin.log import ADMIN_LOGGER_NAME, AdminEventLog, admin_log
from admin.manifest import TagManifest, scan_manifests
from admin.names import (
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    COPY_SOURCES,
    DRILL_CREATE_SOURCE,
    DRILL_OVERWRITE_SOURCE,
    DRILL_SOURCES,
    READ_ONLY_REPOINT_SOURCES,
    REPOINT_SOURCE_READ_ONLY,
    REPOINT_SOURCES,
    TAG_PREFIX,
    new_tag_name,
    tag_name_pattern,
)
from admin.record import (
    TEST_TAG_CREATED,
    TEST_TAG_CREATED_KIND,
    TEST_TAG_DELETED,
    TEST_TAG_DELETED_KIND,
    TEST_TAG_REPOINTED,
    TEST_TAG_REPOINTED_KIND,
    CreationIndex,
    CreationRecord,
    creation_writer,
    read_creation_records,
    record_creation,
    record_deletion,
    record_repoint,
)
from admin.session import PROVING_STEP, PROVING_STEP_ENV, require_daemon_mutating_session
from admin.transport import ROUTES, AdminTransport

__all__ = [
    "ADMIN_LOGGER_NAME",
    "COPY_ERROR_CLASSES",
    "COPY_SOURCES",
    "COPY_SOURCE_CLOUD",
    "COPY_SOURCE_EMBEDDING",
    "DRILL_CREATE_SOURCE",
    "DRILL_OVERWRITE_SOURCE",
    "DRILL_SOURCES",
    "GUARD_PASSED",
    "PROVING_STEP",
    "READ_ONLY_REPOINT_SOURCES",
    "REPOINT_SOURCES",
    "REPOINT_SOURCE_READ_ONLY",
    "PROVING_STEP_ENV",
    "ROUTES",
    "TAG_PREFIX",
    "TEST_TAG_CREATED",
    "TEST_TAG_CREATED_KIND",
    "TEST_TAG_DELETED",
    "TEST_TAG_DELETED_KIND",
    "TEST_TAG_REPOINTED",
    "TEST_TAG_REPOINTED_KIND",
    "AdminClient",
    "AdminEventLog",
    "AdminRefused",
    "AdminTransport",
    "CleanupReport",
    "CreatedTag",
    "RepointedTag",
    "CreationIndex",
    "CreationRecord",
    "GuardDecision",
    "TagDiff",
    "TagEntry",
    "TagManifest",
    "admin_log",
    "check_delete",
    "classify_copy_failure",
    "creation_writer",
    "diff_snapshots",
    "find_entry",
    "new_tag_name",
    "parse_tags",
    "read_creation_records",
    "record_creation",
    "record_deletion",
    "record_repoint",
    "require_daemon_mutating_session",
    "scan_manifests",
    "tag_name_pattern",
]

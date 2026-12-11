"""Temporary-tag names and the two copy sources (design T-4 "Temporary test tags"; plan A13; C2).

A temporary tag is named ``martes-test-<run_id>-<hex>``. ``run_id`` is a C-23 run id
(``[0-9a-z]{1,64}``, no hyphen), so the name splits unambiguously at its last hyphen. Every
check uses ``re.fullmatch`` with ``re.ASCII``: ``$`` would accept a trailing newline.

**Daemon name forms.** The daemon lists a name created without a ``:tag`` part as
``<name>:latest`` (Ollama v0.40.0 ``server/model_list.go``,
``DisplayShortest``). A listing entry therefore matches a temporary name if it equals the name
or the name plus ``:latest``. The comparison is also made case-insensitively, and a match that
is equal only when case-folded is treated as a **conflict**, never as the same tag: the daemon's
name resolution may fold case, so a differently-cased user tag must block a copy or a delete.

**Copy sources** are the two exact names the proving cases copy, fixed here as constants
(CP-D0 C2): the ``:cloud`` tag PT-1 (f) copies and the pinned embedding tag F-34 copies.
``repoint`` may also copy from one **read-only** source, the user-confirmed F-34 re-point
source (the change record; a recorded decision), and from nothing else. Changing any of them
is a reviewed code change, never a parameter.
"""

from __future__ import annotations

import re
import secrets
from typing import Final

from admin.errors import AdminRefused
from martes.obs.context import RUN_ID_PATTERN

__all__ = [
    "DRILL_CREATE_SOURCE",
    "DRILL_OVERWRITE_SOURCE",
    "DRILL_SOURCES",
    "COPY_SOURCES",
    "COPY_SOURCE_CLOUD",
    "COPY_SOURCE_EMBEDDING",
    "LATEST_SUFFIX",
    "READ_ONLY_REPOINT_SOURCES",
    "REPOINT_SOURCES",
    "REPOINT_SOURCE_READ_ONLY",
    "TAG_PREFIX",
    "check_run_id",
    "listing_forms",
    "new_tag_name",
    "run_id_of",
    "tag_name_pattern",
]

TAG_PREFIX: Final = "martes-test-"
LATEST_SUFFIX: Final = ":latest"
SUFFIX_BYTES: Final = 8  # 16 lowercase hex characters

COPY_SOURCE_CLOUD: Final = "glm-5.3-flash:cloud"
"""The ``:cloud`` tag PT-1 (f) copies (present on the host; the pinned ingestion tag)."""
COPY_SOURCE_EMBEDDING: Final = "embeddinggemma-2:270m"
"""The embedding tag F-34 copies (the observed embedding-role candidate; PT-5 confirms it)."""
COPY_SOURCES: Final = frozenset({COPY_SOURCE_CLOUD, COPY_SOURCE_EMBEDDING})
"""Sources ``create_copy`` may copy from (and ``repoint`` too)."""

REPOINT_SOURCE_READ_ONLY: Final = "nomic-embed-text:latest"
"""The F-34 read-only re-point source (the change record; a recorded decision).

Allowed **only** as the source of ``AdminClient.repoint``: never a ``create_copy`` source, a
delete target or a re-point target, and used only after the pre-use checks (plain name, empty
remote fields, a digest that is neither the embedding tag's nor the temporary tag's)."""
READ_ONLY_REPOINT_SOURCES: Final = frozenset({REPOINT_SOURCE_READ_ONLY})
REPOINT_SOURCES: Final = COPY_SOURCES | READ_ONLY_REPOINT_SOURCES

DRILL_CREATE_SOURCE: Final = "autotrust-jev:35b"
"""The S-70 drill's creation source (a recorded decision; the pinned classifier designation):
copied to a test name."""
DRILL_OVERWRITE_SOURCE: Final = "gpt-oss-safeguard:20b"
"""The S-70 drill's re-point source (a recorded decision): copied onto the test name mid-request.

It is allowed only for ``AdminClient.overwrite_repoint``: never a creation source, never a delete
target. ``/api/copy`` onto an existing name overwrites it (C-1 (d)), so the drill
re-points in place and the only delete is the final guarded one."""
DRILL_SOURCES: Final = frozenset({DRILL_CREATE_SOURCE, DRILL_OVERWRITE_SOURCE})
"""Exactly the drill's two copy sources (the change record, C-1 (c)). Separate from
``COPY_SOURCES``, which the M0 cases use; changing either set is a reviewed code change."""

_ANY_TEST_TAG: Final = re.compile(r"martes-test-([0-9a-z]{1,64})-[0-9a-f]+", re.ASCII)


def check_run_id(run_id: object) -> str:
    """Return ``run_id`` if it is a C-23 run id; refuse anything else."""
    if not isinstance(run_id, str) or RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise AdminRefused("run_id_invalid")
    return run_id


def tag_name_pattern(run_id: str) -> re.Pattern[str]:
    """``^martes-test-<run_id>-[0-9a-f]+$`` for one run (use with ``fullmatch`` only)."""
    return re.compile(rf"martes-test-{re.escape(check_run_id(run_id))}-[0-9a-f]+", re.ASCII)


def run_id_of(name: object) -> str | None:
    """The run id embedded in a temporary-tag name, or ``None`` if ``name`` is not one."""
    if not isinstance(name, str):
        return None
    match = _ANY_TEST_TAG.fullmatch(name)
    return match.group(1) if match is not None else None


def new_tag_name(run_id: str) -> str:
    """A fresh temporary-tag name for ``run_id`` with a random 16-hex suffix."""
    return f"{TAG_PREFIX}{check_run_id(run_id)}-{secrets.token_hex(SUFFIX_BYTES)}"


def listing_forms(name: str) -> frozenset[str]:
    """The listing names that denote ``name``: itself, and itself plus ``:latest`` if untagged."""
    if ":" in name:
        return frozenset({name})
    return frozenset({name, name + LATEST_SUFFIX})

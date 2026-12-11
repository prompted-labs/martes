"""The research run's own result digest (S6; D3).

A research run writes a digest of its ``martes.result/2`` master result at
``<data_dir>/reports/<run_id>/result.json`` — a fixed field subset, **never** the document
itself, **never** request text, provider text or exception text. The digest is enough for every
nomination's terminal disposition to be read from that one artifact, which is the D3 purpose:
the 2026-12-05 D2 run failed with no master result at all, and a forward run must not repeat it.

Because the digest reuses the ``martes.result/2`` label and the ``result.json`` filename that the
triage command writes a real master document to, a ``reports/<run_id>/result.json`` may hold a
digest that is **not** a ``/2`` document. The label alone does not identify the shape: the
canonical reader ``parse_master_result`` refuses a digest with ``RenderInvalid``, so read a digest
through ``validate_result_digest``, never off its ``contract_id`` value.

The frozen field set (G2; no extension): ``run_id``, ``contract_id``, ``mode``, the master
result's sha256 and byte length, ``coverage.status``, the five per-terminal-state counts,
``gaps`` kind+count, the four spend dollars, ``versions`` (package, registry sha256, prompt
ids+sha256, model role/tag), and per-DOI ``doi``+``state``. A DOI is a public identifier, not
paper text, so the per-DOI field is admitted under the G1 text-free rule (plan A3).

**The allowlist.** ``DIGEST_SHAPE`` names every admitted field at every depth;
``validate_result_digest`` refuses a document that carries any other key, a value of the wrong
type, a status outside the two-member set, a terminal state outside the closed five-member set,
or a gap kind outside the closed two-member set. ``write_result_digest`` validates before it
writes, so a document that grew an unlisted field never reaches disk. A key is *permitted*, not
*required*: the failure-path document carries only the fields a failed run can honestly supply.

**The write.** The ``reports`` folder and the run folder are 0700 and owned by the caller; the
file is 0600, created with ``O_EXCL`` (never overwritten) and ``O_NOFOLLOW``, exactly the
triage and ingest commands' convention. ``run_id`` must be one path component and a plain
``str``: an empty value, ``.``/``..``, a separator, a NUL, an absolute path or a ``str`` subclass
is refused, so no run can write outside ``<data_dir>/reports``. The caller passes the data
directory in: reading configuration is C-01's job, not this package's.
"""

from __future__ import annotations

import json
import math
import os
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, cast, get_args

from martes.contracts.result_v2 import CONTRACT_ID, GAP_KINDS, TerminalState

__all__ = [
    "DIGEST_SHAPE",
    "REPORTS_DIRECTORY",
    "RESULT_FILE_NAME",
    "ResultDigestInvalid",
    "TERMINAL_STATES",
    "validate_result_digest",
    "write_result_digest",
]

REPORTS_DIRECTORY: Final = "reports"
RESULT_FILE_NAME: Final = "result.json"
# The closed five-member terminal set, taken from the contract so the digest and the contract
# cannot drift (a state added to the contract is validated here without a second edit).
TERMINAL_STATES: Final[tuple[str, ...]] = cast(tuple[str, ...], get_args(TerminalState))

# The explicit allowlists, one frozenset per shape level.
_TOP_LEVEL: Final[frozenset[str]] = frozenset(
    {
        "run_id",
        "contract_id",
        "mode",
        "master_result_sha256",
        "master_result_byte_length",
        "coverage",
        "spend_used",
        "versions",
        "dispositions",
    }
)
_COVERAGE: Final[frozenset[str]] = frozenset({"status", "terminal_states", "gaps"})
_SPEND: Final[frozenset[str]] = frozenset(
    {"cloud_helpers_usd", "search_requests_usd", "openalex_usd", "total_usd"}
)
_VERSIONS: Final[frozenset[str]] = frozenset({"package", "registry_sha256", "prompts", "models"})
_PROMPT: Final[frozenset[str]] = frozenset({"id", "sha256"})
_MODEL: Final[frozenset[str]] = frozenset({"role", "tag"})
_GAP: Final[frozenset[str]] = frozenset({"kind", "count"})
_DISPOSITION: Final[frozenset[str]] = frozenset({"doi", "state"})

# The published name of the allowlist: the frozen field set, nested. It exists so the check has
# a named target (C5) and so a reader can see the whole shape without reading the validator.
DIGEST_SHAPE: Final[Mapping[str, object]] = {
    "run_id": str,
    "contract_id": str,
    "mode": str,
    "master_result_sha256": str,
    "master_result_byte_length": int,
    "coverage": {
        "status": (str, frozenset({"complete", "incomplete"})),
        "terminal_states": {state: int for state in TERMINAL_STATES},
        "gaps": [{"kind": (str, frozenset(GAP_KINDS)), "count": int}],
    },
    "spend_used": {key: float for key in _SPEND},
    "versions": {
        "package": str,
        "registry_sha256": str,
        "prompts": [{"id": str, "sha256": str}],
        "models": [{"role": str, "tag": str}],
    },
    "dispositions": [{"doi": str, "state": (str, frozenset(TERMINAL_STATES))}],
}


class ResultDigestInvalid(Exception):
    """A document outside ``DIGEST_SHAPE``. Closed: it names the offending path, never a value."""


def _keys(mapping: Mapping[str, object], allowed: frozenset[str], path: str) -> None:
    for key in mapping:
        if key not in allowed:
            raise ResultDigestInvalid(f"result_digest_invalid: {path}.{key}")


def _mapping(value: object, path: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ResultDigestInvalid(f"result_digest_invalid: {path}")
    return value


def _sequence(value: object, path: str) -> Sequence[object]:
    if not isinstance(value, (list, tuple)):
        raise ResultDigestInvalid(f"result_digest_invalid: {path}")
    return value


def _text(value: object, path: str) -> str:
    if not isinstance(value, str):
        raise ResultDigestInvalid(f"result_digest_invalid: {path}")
    return value


def _count(value: object, path: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ResultDigestInvalid(f"result_digest_invalid: {path}")


def _money(value: object, path: str) -> None:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ResultDigestInvalid(f"result_digest_invalid: {path}")


def _closed(value: object, allowed: tuple[str, ...], path: str) -> None:
    if _text(value, path) not in allowed:
        raise ResultDigestInvalid(f"result_digest_invalid: {path}")


def _validate_coverage(coverage: Mapping[str, object]) -> None:
    _keys(coverage, _COVERAGE, "digest.coverage")
    if "status" in coverage:
        if _text(coverage["status"], "digest.coverage.status") not in {"complete", "incomplete"}:
            raise ResultDigestInvalid("result_digest_invalid: digest.coverage.status")
    if "terminal_states" in coverage:
        states = _mapping(coverage["terminal_states"], "digest.coverage.terminal_states")
        _keys(states, frozenset(TERMINAL_STATES), "digest.coverage.terminal_states")
        for state, count in states.items():
            _count(count, f"digest.coverage.terminal_states.{state}")
    if "gaps" in coverage:
        for index, gap in enumerate(_sequence(coverage["gaps"], "digest.coverage.gaps")):
            entry = _mapping(gap, f"digest.coverage.gaps[{index}]")
            _keys(entry, _GAP, f"digest.coverage.gaps[{index}]")
            if "kind" in entry:
                _closed(entry["kind"], GAP_KINDS, f"digest.coverage.gaps[{index}].kind")
            if "count" in entry:
                _count(entry["count"], f"digest.coverage.gaps[{index}].count")


def _validate_spend(spend: Mapping[str, object]) -> None:
    _keys(spend, _SPEND, "digest.spend_used")
    for key, value in spend.items():
        _money(value, f"digest.spend_used.{key}")


def _validate_versions(versions: Mapping[str, object]) -> None:
    _keys(versions, _VERSIONS, "digest.versions")
    for key in ("package", "registry_sha256"):
        if key in versions:
            _text(versions[key], f"digest.versions.{key}")
    if "prompts" in versions:
        for index, prompt in enumerate(_sequence(versions["prompts"], "digest.versions.prompts")):
            entry = _mapping(prompt, f"digest.versions.prompts[{index}]")
            _keys(entry, _PROMPT, f"digest.versions.prompts[{index}]")
            for key in ("id", "sha256"):
                if key in entry:
                    _text(entry[key], f"digest.versions.prompts[{index}].{key}")
    if "models" in versions:
        for index, model in enumerate(_sequence(versions["models"], "digest.versions.models")):
            entry = _mapping(model, f"digest.versions.models[{index}]")
            _keys(entry, _MODEL, f"digest.versions.models[{index}]")
            for key in ("role", "tag"):
                if key in entry:
                    _text(entry[key], f"digest.versions.models[{index}].{key}")


def _validate_dispositions(dispositions: Sequence[object]) -> None:
    for index, disposition in enumerate(dispositions):
        entry = _mapping(disposition, f"digest.dispositions[{index}]")
        _keys(entry, _DISPOSITION, f"digest.dispositions[{index}]")
        if "doi" in entry:
            _text(entry["doi"], f"digest.dispositions[{index}].doi")
        if "state" in entry:
            _closed(entry["state"], TERMINAL_STATES, f"digest.dispositions[{index}].state")


def validate_result_digest(document: Mapping[str, object]) -> None:
    """Refuse a digest carrying any field outside ``DIGEST_SHAPE`` (or a wrong-typed value).

    The check is the explicit allowlist C5 names: every top-level key, every nested key, the
    coverage status, every terminal state and every gap kind is drawn from a closed set. Keys are
    permitted, not required, so the failure-path document (which can honestly supply only some
    fields) validates by the same check as the success-path document.
    """
    _keys(document, _TOP_LEVEL, "digest")
    for key in ("run_id", "contract_id", "mode", "master_result_sha256"):
        if key in document:
            _text(document[key], f"digest.{key}")
    if "contract_id" in document and document["contract_id"] != CONTRACT_ID:
        raise ResultDigestInvalid("result_digest_invalid: digest.contract_id")
    if "mode" in document and document["mode"] != "triage":
        raise ResultDigestInvalid("result_digest_invalid: digest.mode")
    if "master_result_byte_length" in document:
        _count(document["master_result_byte_length"], "digest.master_result_byte_length")
    if "coverage" in document:
        _validate_coverage(_mapping(document["coverage"], "digest.coverage"))
    if "spend_used" in document:
        _validate_spend(_mapping(document["spend_used"], "digest.spend_used"))
    if "versions" in document:
        _validate_versions(_mapping(document["versions"], "digest.versions"))
    if "dispositions" in document:
        _validate_dispositions(_sequence(document["dispositions"], "digest.dispositions"))


def _run_id_component(run_id: object) -> str:
    """``run_id`` must be one path component, so the write cannot leave ``<data_dir>/reports``.

    A joined ``..`` or a separator in ``run_id`` would escape the reports folder *and* point the
    0700 mode/ownership guard at the escaped directory. The check is single-component, never a
    format rule: short ids such as ``abc`` are legitimate. The type gate is exact: a ``str``
    subclass can override ``__contains__`` so a separator check silently passes while the real
    content is joined, so anything but a plain ``str`` is refused before any operator runs.
    """
    if (
        type(run_id) is not str
        or not run_id
        or run_id in {".", ".."}
        or "\x00" in run_id
        or os.path.isabs(run_id)
        or "/" in run_id
        or "\\" in run_id
    ):
        raise ResultDigestInvalid("result_digest_invalid: run_id")
    return run_id


def _private_directory(parent: Path, name: str) -> Path:
    path = parent / name
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise OSError("the reports directory is not a private directory")
    return path


def _write_private(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def write_result_digest(data_dir: Path, run_id: str, document: Mapping[str, object]) -> Path:
    """Validate ``document`` and write it once at ``<data_dir>/reports/<run_id>/result.json``.

    Returns the written path. The document is validated against ``DIGEST_SHAPE`` before any byte
    is written; the file is created with ``O_EXCL`` so a second write for the same run raises
    ``FileExistsError`` rather than overwriting the first. A ``run_id`` that is not a single path
    component is refused with ``ResultDigestInvalid`` before any directory is created.
    """
    run_id = _run_id_component(run_id)
    validate_result_digest(document)
    folder = _private_directory(_private_directory(data_dir, REPORTS_DIRECTORY), run_id)
    path = folder / RESULT_FILE_NAME
    text = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    _write_private(path, text)
    return path

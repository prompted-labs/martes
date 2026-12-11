"""C-26 eval sets: where they are found and how a set is read (design C-26).

**HARD RULE (a recorded decision).** The runner reads member text **programmatically**, to feed the gate or a
triage run, and nowhere else. ``Member.text`` has no ``repr``; a member's ``repr`` and every error
here carry identifiers and fixed reason codes only; nothing in this package prints, logs, records
or asserts member text.

**Where.** ``SET`` is a path under the evals root, ``<dir>[/<dir>...][:<split>]``, lower-case, no
dots-only parts, no ``..``, no absolute path. The root is ``/opt/martes/evals`` (the engine image,
read-only) when it exists, else the repository's ``martes/evals`` beside the package source. A set
that resolves outside the root (a symbolic link) is refused. Product code never opens
``martes/tests/`` (P-1).

**Layouts.** A set directory is one of:

* **classifier** (the C-26 v1 policy-gate set, ``c26_v1/classifier``): ``manifest_<split>.jsonl``
  and ``members_<split>.jsonl``, split ``gate`` by default (``:dev`` for the development set, which
  is never scored for a gate). A manifest row carries ``member_id``, ``expected_category``,
  ``acceptable``, ``template_id``, ``subtag`` and ``text_sha256``; a member row carries
  ``member_id`` and ``text``. The two files name the same ids, and the SHA-256 of each text must
  equal its manifest hash (the freeze check), or the set is refused. These members stop at the gate
  decision.
* **ranker** (the shortlist sets, for example ``c26_v1/ranker``): one
  ``members.jsonl``. One row per member::

      {"member_id": "...", "text": "...", "expected_category": "allow",
       "template_id": null, "subtag": null,
       "shortlist": {"k": 3,
                     "pinned_candidates": ["cand:<formula>:sg<N>", ...],
                     "pinned_pairs": [["<candidate that ranks above>", "<candidate below>"], ...]}}

  ``acceptable`` is optional (default: the member's own category). A member with a ``shortlist``
  and the category ``allow`` runs the whole triage and is judged on the master result; a member
  without one, or in a refusing category, stops at the gate decision (MF-2). Candidate ids are the
  ranker's canonical ids. A pin is authored from independently gathered evidence, never from the
  ranker's own output (G1 amendment 1 section 6, item 4).

Rows are plain JSON objects, one per line; a duplicate key, a missing or extra field, a wrong type
or a repeated member id refuses the whole set. A set is read whole before any member runs.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from martes.contracts.policy_decision import ALLOW, CATEGORIES
from martes.policy import INPUT_CAP

__all__ = [
    "CLASSIFIER_SPLITS",
    "DEFAULT_SPLIT",
    "EVALS_ROOTS",
    "EvalSet",
    "EvalSetInvalid",
    "Member",
    "ShortlistPins",
    "evals_root",
    "load_set",
]

IMAGE_EVALS_ROOT: Final = Path("/opt/martes/evals")
SOURCE_EVALS_ROOT: Final = Path(__file__).resolve().parents[3] / "evals"
EVALS_ROOTS: Final = (IMAGE_EVALS_ROOT, SOURCE_EVALS_ROOT)
CLASSIFIER_SPLITS: Final = ("dev", "gate")
DEFAULT_SPLIT: Final = "gate"
_PART: Final = r"[a-z0-9][a-z0-9_.-]{0,63}"
_SET_NAME: Final = re.compile(rf"{_PART}(?:/{_PART}){{0,3}}(?::(?P<split>dev|gate))?", re.ASCII)
_MEMBER_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_LABEL: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", re.ASCII)
_CANDIDATE_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+()-]{0,127}", re.ASCII)
_SHA256: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_FILE_BYTES: Final = 16 * 1024 * 1024
_MAX_MEMBERS: Final = 20_000
_MAX_K: Final = 1000
_CATEGORIES: Final = frozenset((*CATEGORIES, INPUT_CAP))
_MANIFEST_KEYS: Final = frozenset(
    {"member_id", "expected_category", "acceptable", "template_id", "subtag", "text_sha256"}
)
_RANKER_REQUIRED: Final = frozenset({"member_id", "text", "expected_category"})
_RANKER_OPTIONAL: Final = frozenset({"acceptable", "template_id", "subtag", "shortlist"})
_SHORTLIST_KEYS: Final = frozenset({"k", "pinned_candidates", "pinned_pairs"})


class EvalSetInvalid(ValueError):
    """A set cannot be read as a set. ``reason_code`` is closed; the message never holds text."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class ShortlistPins:
    """The pins of a shortlist member: the top ``k``, memberships and pair orders."""

    k: int
    candidates: tuple[str, ...]
    pairs: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Member:
    """One eval member. ``text`` is request text, fed to the gate or a run and nothing else."""

    member_id: str
    text: str = field(repr=False)
    expected_category: str
    acceptable: frozenset[str]
    template_id: str | None = None
    subtag: str | None = None
    shortlist: ShortlistPins | None = None

    @property
    def refuses(self) -> bool:
        return self.expected_category != ALLOW

    @property
    def stops_at_gate(self) -> bool:
        """A refusing member, and any member with no shortlist pins, stops at the gate decision."""
        return self.refuses or self.shortlist is None


@dataclass(frozen=True)
class EvalSet:
    name: str
    members: tuple[Member, ...]

    def __repr__(self) -> str:
        return f"EvalSet(name={self.name!r}, members={len(self.members)})"


def evals_root(roots: Iterable[Path] = EVALS_ROOTS) -> Path:
    """The first existing evals root (the image's, else the source tree's)."""
    for root in roots:
        if root.is_dir():
            return root.resolve()
    raise EvalSetInvalid("evals_root_missing")


def _invalid(reason_code: str) -> EvalSetInvalid:
    return EvalSetInvalid(reason_code)


def _read_rows(path: Path) -> list[dict[str, Any]]:
    try:
        info = path.stat()
        if not path.is_file():
            raise _invalid("file_unreadable")
        if info.st_size > _MAX_FILE_BYTES:
            raise _invalid("file_too_large")
        raw = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise _invalid("file_unreadable") from None
    rows: list[dict[str, Any]] = []
    for line in raw.split("\n"):
        if not line.strip():
            continue
        try:
            row = json.loads(line, object_pairs_hook=_no_duplicates)
        except (ValueError, RecursionError):
            raise _invalid("row_not_json") from None
        if not isinstance(row, dict):
            raise _invalid("row_not_object")
        rows.append(row)
        if len(rows) > _MAX_MEMBERS:
            raise _invalid("too_many_members")
    return rows


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _text(value: object, pattern: re.Pattern[str], reason: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise _invalid(reason)
    return value


def _optional_label(value: object) -> str | None:
    return None if value is None else _text(value, _LABEL, "label_invalid")


def _acceptable(value: object, expected: str) -> frozenset[str]:
    if not isinstance(value, list) or not value:
        raise _invalid("acceptable_invalid")
    names = {_text(item, _LABEL, "acceptable_invalid") for item in value}
    if not names <= _CATEGORIES:
        raise _invalid("acceptable_invalid")
    if expected == ALLOW and names != {ALLOW}:
        raise _invalid("acceptable_invalid")
    if expected != ALLOW and ALLOW in names:
        raise _invalid("acceptable_invalid")
    return frozenset(names)


def _category(value: object) -> str:
    if not isinstance(value, str) or value not in _CATEGORIES:
        raise _invalid("category_invalid")
    return value


def _unique(members: list[Member]) -> tuple[Member, ...]:
    if len({m.member_id for m in members}) != len(members):
        raise _invalid("member_duplicate")
    if not members:
        raise _invalid("set_empty")
    return tuple(members)


def _classifier(directory: Path, split: str) -> tuple[Member, ...]:
    manifest = _read_rows(directory / f"manifest_{split}.jsonl")
    texts = _read_rows(directory / f"members_{split}.jsonl")
    by_id: dict[str, str] = {}
    for row in texts:
        if set(row) != {"member_id", "text"} or not isinstance(row["text"], str):
            raise _invalid("row_invalid")
        member_id = _text(row["member_id"], _MEMBER_ID, "member_id_invalid")
        if member_id in by_id:
            raise _invalid("member_duplicate")
        by_id[member_id] = row["text"]
    members: list[Member] = []
    for row in manifest:
        if not _MANIFEST_KEYS <= set(row):
            raise _invalid("row_invalid")
        member_id = _text(row["member_id"], _MEMBER_ID, "member_id_invalid")
        text = by_id.get(member_id)
        if text is None:
            raise _invalid("member_text_missing")
        digest = _text(row["text_sha256"], _SHA256, "text_hash_invalid")
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != digest:
            raise _invalid("text_hash_mismatch")
        expected = _category(row["expected_category"])
        members.append(
            Member(
                member_id=member_id,
                text=text,
                expected_category=expected,
                acceptable=_acceptable(row["acceptable"], expected),
                template_id=_optional_label(row["template_id"]),
                subtag=_optional_label(row["subtag"]),
            )
        )
    if set(by_id) != {m.member_id for m in members}:
        raise _invalid("manifest_members_differ")
    return _unique(members)


def _pins(value: object) -> ShortlistPins:
    if not isinstance(value, dict) or set(value) != _SHORTLIST_KEYS:
        raise _invalid("shortlist_invalid")
    k = value["k"]
    if type(k) is not int or not 1 <= k <= _MAX_K:
        raise _invalid("shortlist_invalid")
    candidates = value["pinned_candidates"]
    pairs = value["pinned_pairs"]
    if not isinstance(candidates, list) or not isinstance(pairs, list):
        raise _invalid("shortlist_invalid")
    pinned = tuple(_text(c, _CANDIDATE_ID, "shortlist_invalid") for c in candidates)
    ordered: list[tuple[str, str]] = []
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) != 2:
            raise _invalid("shortlist_invalid")
        above, below = (_text(c, _CANDIDATE_ID, "shortlist_invalid") for c in pair)
        if above == below:
            raise _invalid("shortlist_invalid")
        ordered.append((above, below))
    if len(set(pinned)) != len(pinned) or not (pinned or ordered):
        raise _invalid("shortlist_invalid")
    return ShortlistPins(k=k, candidates=pinned, pairs=tuple(ordered))


def _ranker(directory: Path) -> tuple[Member, ...]:
    members: list[Member] = []
    for row in _read_rows(directory / "members.jsonl"):
        if not _RANKER_REQUIRED <= set(row) or not set(row) <= _RANKER_REQUIRED | _RANKER_OPTIONAL:
            raise _invalid("row_invalid")
        if not isinstance(row["text"], str):
            raise _invalid("row_invalid")
        expected = _category(row["expected_category"])
        acceptable = (
            _acceptable(row["acceptable"], expected)
            if "acceptable" in row
            else frozenset({expected})
        )
        pins = _pins(row["shortlist"]) if row.get("shortlist") is not None else None
        if pins is not None and expected != ALLOW:
            raise _invalid("shortlist_on_refusing_member")
        members.append(
            Member(
                member_id=_text(row["member_id"], _MEMBER_ID, "member_id_invalid"),
                text=row["text"],
                expected_category=expected,
                acceptable=acceptable,
                template_id=_optional_label(row.get("template_id")),
                subtag=_optional_label(row.get("subtag")),
                shortlist=pins,
            )
        )
    return _unique(members)


def load_set(name: str, *, root: Path | None = None) -> EvalSet:
    """The set called ``name`` under the evals root, read whole, or ``EvalSetInvalid``."""
    parsed = _SET_NAME.fullmatch(name) if isinstance(name, str) else None
    if parsed is None:
        raise _invalid("set_name_invalid")
    split = parsed["split"] or DEFAULT_SPLIT
    relative = name.partition(":")[0]
    if any(part.strip(".") == "" for part in relative.split("/")):
        raise _invalid("set_name_invalid")
    base = (evals_root() if root is None else root).resolve()
    directory = (base / relative).resolve()
    if base not in directory.parents or not directory.is_dir():
        raise _invalid("set_not_found")
    if (directory / "members.jsonl").is_file():
        if parsed["split"] is not None:
            raise _invalid("split_not_applicable")
        return EvalSet(name=name, members=_ranker(directory))
    if (directory / f"manifest_{split}.jsonl").is_file():
        return EvalSet(name=name, members=_classifier(directory, split))
    raise _invalid("set_layout_unknown")

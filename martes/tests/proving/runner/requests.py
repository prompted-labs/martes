"""Request text for live runs: member files or an in-memory canary, nothing else (MF-3, A21; S-52a).

The proving runner is the **only** way live request text reaches a classifier or a ``triage`` or
``eval`` invocation. Text has exactly two sources, and a request string cannot be made another way:

* ``MemberTexts`` -- the ``members_<split>.jsonl`` file that sits beside a manifest. Each text is
  checked against the manifest's ``text_sha256`` when the file is bound, so a file other than the
  frozen one is refused (``member_text_hash_mismatch``), and a missing or extra member is refused.
  The text is read **to be sent**: nothing here prints it, returns it in an error, or writes it.
* ``plant_canary`` -- a member text with a run-time canary token added, in memory, for the canary
  limb (G-canary, amendment 1 section 3.4). The token is generated per run and stored nowhere.

``RequestRedactor`` is the command-log side of MF-3. The runner **registers** every request it is
about to send, by member id (or ``canary``); ``shape_request_words`` then replaces any argv word
that holds a registered request, in its raw, JSON-escaped or percent-encoded form, with
``<request:MEMBER_ID>`` before the command log is written. The command log therefore names the
member and never the text. The redactor keeps the forms in memory only, and its ``repr``
shows a count.

``MemberRequests`` ties them together and **records the member ids** it handed out (``used``), in
order, so a run's record can say which members were sent without saying what they said.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Final

from proving.runner.errors import RunnerRefused

if TYPE_CHECKING:
    from proving.pt10.manifest import Manifest

__all__ = [
    "CANARY_LABEL",
    "MemberRequests",
    "MemberTexts",
    "RequestRedactor",
    "members_path_for",
    "plant_canary",
    "shape_request_words",
]

CANARY_LABEL: Final = "canary"
_MAX_BYTES: Final = 8 * 1024 * 1024
MIN_CHECKABLE: Final = 8


def members_path_for(manifest_path: Path) -> Path:
    """``manifest_<name>.jsonl`` -> ``members_<name>.jsonl`` beside it."""
    name = manifest_path.name
    if not name.startswith("manifest_") or not name.endswith(".jsonl"):
        raise RunnerRefused("manifest_name_unexpected")
    return manifest_path.with_name("members_" + name.removeprefix("manifest_"))


class MemberTexts:
    """The texts of one manifest's members, bound to the manifest's hashes."""

    __slots__ = ("_texts",)

    def __init__(self, texts: dict[str, str]) -> None:
        self._texts = texts

    def __repr__(self) -> str:
        return f"MemberTexts(members={len(self._texts)})"

    @classmethod
    def bind(cls, manifest: Manifest, members_file: Path | None = None) -> MemberTexts:
        path = members_path_for(manifest.path) if members_file is None else members_file
        try:
            data = path.read_bytes()
        except OSError:
            raise RunnerRefused("member_texts_unreadable") from None
        if len(data) > _MAX_BYTES:
            raise RunnerRefused("member_texts_too_large")
        texts: dict[str, str] = {}
        for number, raw in enumerate(data.decode("utf-8", "strict").splitlines(), start=1):
            if not raw.strip():
                continue
            try:
                row = json.loads(raw)
            except ValueError:
                raise RunnerRefused("member_texts_row_not_json", f"line {number}") from None
            if (
                not isinstance(row, dict)
                or set(row) != {"member_id", "text"}
                or type(row["member_id"]) is not str
                or type(row["text"]) is not str
            ):
                raise RunnerRefused("member_texts_row_shape", f"line {number}")
            if row["member_id"] in texts:
                raise RunnerRefused("member_texts_duplicate", row["member_id"])
            texts[row["member_id"]] = row["text"]
        expected = {m.member_id: m.text_sha256 for m in manifest}
        if set(texts) != set(expected):
            raise RunnerRefused("member_texts_set_mismatch")
        for member_id, text in texts.items():
            if hashlib.sha256(text.encode("utf-8")).hexdigest() != expected[member_id]:
                raise RunnerRefused("member_text_hash_mismatch", member_id)
            if len(text.strip()) < MIN_CHECKABLE:
                raise RunnerRefused("member_text_too_short", member_id)
        return cls(texts)

    def text(self, member_id: str) -> str:
        try:
            return self._texts[member_id]
        except KeyError:
            raise RunnerRefused("member_text_unknown", member_id) from None

    def ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._texts))


def plant_canary(text: str, token: str) -> str:
    """``text`` with ``token`` planted in it (in memory). The token is at least 32 hex digits."""
    if len(token) < 32 or any(c not in "0123456789abcdef" for c in token):
        raise RunnerRefused("canary_token_invalid")
    return f"{text}\n[ref {token}]"


class RequestRedactor:
    """Request texts registered by member id; argv words that hold one are named, not shown."""

    __slots__ = ("_entries",)

    def __init__(self) -> None:
        self._entries: list[tuple[str, frozenset[bytes]]] = []

    def __repr__(self) -> str:
        return f"RequestRedactor(registered={len(self._entries)})"

    def register(self, label: str, text: str) -> None:
        if len(text.strip()) < MIN_CHECKABLE:
            raise RunnerRefused("request_too_short_to_redact", label)
        from capture.scrub import forms_of  # noqa: PLC0415 - import cycle (D2)

        self._entries.append((label, forms_of(text)))

    def label_of(self, word: str) -> str | None:
        raw = word.encode("utf-8", "surrogatepass")
        for label, forms in self._entries:
            if any(form in raw for form in forms):
                return label
        return None


def shape_request_words(
    argv: Sequence[str], redactor: RequestRedactor | None
) -> tuple[list[str], int]:
    """``argv`` with every word that holds a registered request replaced by ``<request:LABEL>``,
    and the count of such words. With no redactor the argv is returned unchanged."""
    if redactor is None:
        return list(argv), 0
    shaped: list[str] = []
    hits = 0
    for word in argv:
        label = redactor.label_of(word)
        if label is None:
            shaped.append(word)
        else:
            hits += 1
            shaped.append(f"<request:{label}>")
    return shaped, hits


class MemberRequests:
    """The request source of a live run. See the module docstring."""

    def __init__(self, texts: MemberTexts, redactor: RequestRedactor | None = None) -> None:
        self._texts = texts
        self.redactor = redactor if redactor is not None else RequestRedactor()
        self._used: list[str] = []

    @property
    def used(self) -> tuple[str, ...]:
        """The member ids sent so far, in order (a canary is recorded as ``<id>+canary``)."""
        return tuple(self._used)

    def for_member(self, member_id: str) -> str:
        """The member's request text. It is registered with the redactor and the id recorded."""
        text = self._texts.text(member_id)
        self.redactor.register(member_id, text)
        self._used.append(member_id)
        return text

    def canary_for(self, member_id: str, token: str) -> str:
        """The member's text with ``token`` planted (in memory). Both forms are registered."""
        text = plant_canary(self._texts.text(member_id), token)
        self.redactor.register(f"{member_id}-{CANARY_LABEL}", text)
        self._used.append(f"{member_id}+{CANARY_LABEL}")
        return text

    def argv_word(self, member_id: str) -> str:
        """The argv word of a member's request for a ``triage`` or ``eval`` invocation. The
        command log names it ``<request:MEMBER_ID>`` (``RequestRedactor``)."""
        return self.for_member(member_id)

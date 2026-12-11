"""Page text from a ``web``-zone fetch (plan S-94; design C-08 tool schema).

A fetched page's text is the helper's evidence: it is what ``Brief.summary_text`` may be
synthesised from (and a snippet or a title never is). The extraction is stdlib-only (no new
dependency is added — the robots parser ruling, A7's conclusion, holds for the whole package):
a bounded, tags-only pass over the response body that keeps visible text and drops script and
style content. The bound is a hard cut: text longer than the bound is truncated, never a page
that silently swells the helper's context.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Final

__all__ = ["MAX_PAGE_TEXT_CHARS", "PageTextInvalid", "page_text"]

MAX_PAGE_TEXT_CHARS: Final = 20_000

_SKIPPED: Final = frozenset({"script", "style", "noscript", "template"})


class PageTextInvalid(Exception):  # noqa: N818 -- a refusal signal, like ToolRefused
    """The response body is not a text page martes can hand to a helper."""


class _Extractor(HTMLParser):
    """Tags-only text extraction: visible text only, script and style families dropped."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skipped = 0

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIPPED:
            self._skipped += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIPPED and self._skipped > 0:
            self._skipped -= 1

    def handle_data(self, data: str) -> None:
        if not self._skipped and data.strip():
            self._parts.append(data.strip())


def page_text(content: bytes, *, max_chars: int = MAX_PAGE_TEXT_CHARS) -> str:
    """The visible text of a fetched page body, whitespace-joined, within ``max_chars``.

    An unparseable-tag soup never refuses: an HTML parser reads what it can. A body that is
    not text at all (binary) is refused — the helpers summarise pages, not payloads.
    """
    if not isinstance(content, bytes) or not content:
        raise PageTextInvalid("page_body_empty")
    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError:
        raise PageTextInvalid("page_body_not_text") from None
    if "\x00" in decoded[:4096]:
        raise PageTextInvalid("page_body_not_text")
    # An HTMLParser pass over malformed markup raises nothing in practice (its error mode is
    # lenient); if a future parser raises on junk, the fetch must still serve the readable
    # prefix, so this is a keep-what-parsed pass, never a page refusal.
    extractor = _Extractor()
    extractor.feed(decoded)
    extractor.close()
    text = re.sub(r"\s+", " ", " ".join(extractor._parts)).strip()  # noqa: SLF001
    if not text:
        raise PageTextInvalid("page_body_empty")
    return text[:max_chars]

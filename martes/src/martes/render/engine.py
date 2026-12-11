"""Rendering a master result in a style and a format (design C-18).

Two styles (``pi``: the scientist's shortlist; ``audit``: the provenance view) in three formats
(``html``, ``md``, ``terminal``), six templates over one ``View`` of one master result. Every
render prints the master result's hash, so six renders of one result show one hash.

Output safety is a property of the environment, not of each template:

* **HTML** -- Jinja autoescape is on for every template; the only ``href`` is a link the view
  built from an ``http`` or ``https`` URL (``safe_href``); the page carries a content security
  policy that allows no script, image, frame or connection;
* **Markdown** -- every printed value is escaped by ``finalize`` unless it is a ``Raw`` fragment
  the engine built itself (``md_link``, which takes only a ``safe_href`` URL);
* **terminal** -- every printed value has its control characters removed by ``finalize``.

Verbosity and terminology come from configuration (``RenderSettings.from_snapshot``) and change
words and sections only: order and membership come from the master result.

Errors are ``RenderInvalid`` with a fixed code, or ``ConfigInvalid`` for a terminology map that
does not resolve; neither quotes a value.
"""

from __future__ import annotations

import re
import textwrap
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from jinja2 import FileSystemLoader, StrictUndefined, TemplateError
from jinja2.sandbox import SandboxedEnvironment

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.result import MasterResult
from martes.contracts.result_v3 import MasterResultV3
from martes.obs import span
from martes.render.assemble import master_result_hash
from martes.render.errors import RenderInvalid
from martes.render.terminology import KEY as TERMINOLOGY_KEY
from martes.render.terminology import Terminology, load_terminology
from martes.render.view import build_view, safe_href

if TYPE_CHECKING:
    from martes.config.loader import Snapshot

__all__ = [
    "FORMATS",
    "STYLES",
    "VERBOSITIES",
    "Raw",
    "RenderSettings",
    "finalize_terminal_text",
    "render",
    "render_all",
]

STYLES: Final = ("pi", "audit")
FORMATS: Final = ("html", "md", "terminal")
VERBOSITIES: Final = ("brief", "standard", "full")
_EXTENSION: Final = {"html": "html", "md": "md", "terminal": "txt"}
_LEVEL: Final = {"brief": 1, "standard": 2, "full": 3}
_TEMPLATES: Final = Path(__file__).resolve().parent / "templates"
_MD_SPECIAL: Final = re.compile(r"([\\`*_\[\]<>|#~&])")
_TERMINAL_WIDTH: Final = 96
_STRIP: Final = {"Cc", "Cf", "Cs", "Co"}


class Raw(str):
    """A fragment the engine built itself and a ``finalize`` must pass through unchanged."""

    __slots__ = ()


@dataclass(frozen=True)
class RenderSettings:
    """What the renderer takes from configuration: style, format, verbosity and terminology."""

    style: str = "pi"
    format: str = "terminal"
    verbosity: str = "standard"
    terminology: Terminology = field(default_factory=Terminology)

    @classmethod
    def from_snapshot(cls, snapshot: Snapshot) -> RenderSettings:
        """The ``output.*`` keys of the effective configuration (all three layers already
        merged; the per-query layer overrides the scientist and site layers)."""
        entry = snapshot.entries[TERMINOLOGY_KEY]
        value = entry.value
        return cls(
            style=snapshot.text("output.style"),
            format=snapshot.text("output.format"),
            verbosity=snapshot.text("output.verbosity"),
            terminology=load_terminology(
                value if isinstance(value, str) else None, layer=entry.layer
            ),
        )


def _md_escape(text: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", text)


def _finalize_md(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, Raw):
        return str(value)
    return _md_escape(str(value))


_ESCAPE_SEQUENCE: Final = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC ... BEL or ST (unterminated: to the end)
    r"|\x1b\[[0-?]*[ -/]*[@-~]"  # CSI ... the one final byte
    r"|\x1b[@-_]"  # a two-byte escape (for example ESC M)
    r"|\x1b"  # a lone ESC
)


def finalize_terminal_text(text: str) -> str:
    """``text`` safe for a terminal: every escape sequence and control character removed.

    The escape sequences go first so a sequence is removed whole rather than leaving its
    parameter bytes behind: ``ESC[2J`` would otherwise print ``[2J`` and an OSC-8 hyperlink
    would print its URL. An OSC string (``ESC ] ... BEL`` or ``ESC ] ... ESC \\``), a CSI
    sequence (``ESC [ ...``), a two-byte escape and a lone ``ESC`` are all matched. What remains
    loses every character in a control, format, surrogate or private-use category (``_STRIP``)
    except the newline. This is the one finalizer every paper-derived string the terminal prints
    passes (``ask``, ``review show``).
    """
    escapes_removed = _ESCAPE_SEQUENCE.sub("", text)
    return "".join(c for c in escapes_removed if c == "\n" or unicodedata.category(c) not in _STRIP)


def _finalize_terminal(value: Any) -> str:
    return "" if value is None else finalize_terminal_text(str(value))


def _md_link(text: str, url: str | None) -> Raw:
    """A Markdown link when ``url`` is ``http`` or ``https``; otherwise the escaped text."""
    href = safe_href(url)
    if href is None:
        return Raw(_md_escape(text))
    target = href.replace("(", "%28").replace(")", "%29")
    return Raw(f"[{_md_escape(text)}]({target})")


def _wrap(text: str, indent: int = 0) -> str:
    pad = " " * indent
    return textwrap.fill(
        finalize_terminal_text(text),
        width=_TERMINAL_WIDTH,
        initial_indent=pad,
        subsequent_indent=pad,
    )


@lru_cache(maxsize=3)
def _environment(fmt: str) -> SandboxedEnvironment:
    common: dict[str, Any] = {
        "loader": FileSystemLoader(str(_TEMPLATES)),
        "undefined": StrictUndefined,
        "trim_blocks": True,
        "lstrip_blocks": True,
        "keep_trailing_newline": True,
        "auto_reload": False,
    }
    if fmt == "html":
        return SandboxedEnvironment(autoescape=True, **common)
    env = SandboxedEnvironment(
        autoescape=False,
        finalize=_finalize_md if fmt == "md" else _finalize_terminal,
        **common,
    )
    if fmt == "md":
        env.globals["md_link"] = _md_link
    else:
        env.filters["wrap"] = _wrap
    return env


def render(
    result: MasterResult | MasterResultV3,
    settings: RenderSettings,
    *,
    evidence: Mapping[str, EvidenceRecord | PaperEvidence] | None = None,
    retracted: frozenset[str],
) -> str:
    """``result`` in ``settings.style`` and ``settings.format``.

    ``evidence`` (the run's evidence set, ``id -> record``) supplies source links and retrieval
    facts for the ids the result cites; without it those ids are listed with no link.

    ``retracted`` is the current retracted publication set (``retracted_publication_ids``). It
    has **no default**, so every surface that renders a result must read that set from the
    retraction table: a call without it is a ``TypeError`` the type checker reports (I-14). The
    views flag each cited retracted publication from it (BLR).
    """
    if not isinstance(result, (MasterResult, MasterResultV3)):
        raise RenderInvalid("result_invalid")
    if settings.style not in STYLES:
        raise RenderInvalid("style_unknown")
    if settings.format not in FORMATS:
        raise RenderInvalid("format_unknown")
    if settings.verbosity not in VERBOSITIES:
        raise RenderInvalid("verbosity_unknown")
    with span("render_result", stage="render"):
        view = build_view(
            result,
            master_hash=master_result_hash(result),
            terminology=settings.terminology,
            evidence=evidence,
            retracted=retracted,
        )
        name = f"{settings.style}.{_EXTENSION[settings.format]}.j2"
        try:
            template = _environment(settings.format).get_template(name)
            return template.render(v=view, lvl=_LEVEL[settings.verbosity], style=settings.style)
        except TemplateError:
            raise RenderInvalid("template_failed") from None


def render_all(
    result: MasterResult | MasterResultV3,
    settings: RenderSettings,
    *,
    evidence: Mapping[str, EvidenceRecord | PaperEvidence] | None = None,
    retracted: frozenset[str],
) -> dict[tuple[str, str], str]:
    """All six style-by-format renders of one result, at ``settings``' verbosity and terminology.

    ``retracted`` is required for the same reason it is on :func:`render` (I-14).
    """
    return {
        (style, fmt): render(
            result,
            RenderSettings(
                style=style,
                format=fmt,
                verbosity=settings.verbosity,
                terminology=settings.terminology,
            ),
            evidence=evidence,
            retracted=retracted,
        )
        for style in STYLES
        for fmt in FORMATS
    }

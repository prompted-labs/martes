"""C-18 ``render``: the master result and its renders (design C-18).

* ``build_master_result`` -- the ``martes.result/1`` for one triage run: candidates in the
  ``RankResult``'s order and membership only, validated write-up sentences placed by rank slot,
  coverage gaps from what the ranker reports it could not see (``martes.render.assemble``);
* ``master_result_hash`` / ``master_result_json`` / ``parse_master_result`` -- the one hash every
  render prints, and the master-result file (``martes.render.assemble``);
* ``render`` / ``render_all`` / ``RenderSettings`` -- the PI summary and the audit view, each in
  ``html``, ``md`` and ``terminal``, at a verbosity (``martes.render.engine``). HTML is
  autoescaped and its only ``href`` is an ``http`` or ``https`` URL; Markdown and terminal output
  escape every printed value;
* ``finalize_terminal_text`` -- the terminal finalizer: every escape sequence and control
  character removed from a paper-derived string (``martes.render.engine``);
* ``Terminology`` / ``load_terminology`` -- the named or path-given terminology map
  (``martes.render.terminology``);
* ``RenderInvalid`` -- the renderer's one named error, fixed code and fixed message.

Terminology and verbosity come from configuration; order and membership come from the result.
"""

from martes.render.assemble import (
    build_master_result,
    master_document,
    master_result_hash,
    master_result_json,
    parse_master_result,
)
from martes.render.engine import (
    FORMATS,
    STYLES,
    VERBOSITIES,
    RenderSettings,
    finalize_terminal_text,
    render,
    render_all,
)
from martes.render.errors import REASON_CODES, RenderInvalid
from martes.render.terminology import (
    Terminology,
    load_terminology,
    packaged_names,
)
from martes.render.view import safe_href

__all__ = [
    "FORMATS",
    "REASON_CODES",
    "STYLES",
    "VERBOSITIES",
    "RenderInvalid",
    "RenderSettings",
    "Terminology",
    "build_master_result",
    "finalize_terminal_text",
    "load_terminology",
    "master_document",
    "master_result_hash",
    "master_result_json",
    "packaged_names",
    "parse_master_result",
    "render",
    "render_all",
    "safe_href",
]

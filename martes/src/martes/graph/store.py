"""The embedded Oxigraph store: template-only SPARQL over one publication graph (D5, §B.6.1).

``pyoxigraph`` is imported here and in the expander's quad construction; this module is the only
place that **opens** a store, so there is exactly one writer (design §B.6.1). The public surface
is exactly the five methods the design record fixes:

    query_template / apply_template / publish_quads / drop_graph / has_graph

Three fences hold, each mechanically:

* **the IRI is built, never accepted.** ``query_template`` takes a ``publication_id`` and builds
  the graph IRI (round-4 O-SEC3-3). ``publish_quads``/``drop_graph`` take a graph IRI because the
  surface fixes that name, and validate it against a pattern with **no suffix** before it can
  reach ``DROP GRAPH`` — the round-3 ``(/.*)?`` tail is the injection O-SEC3-3 closed.
* **templates are shipped and sha-pinned.** Every query text comes from a ``.rq`` file the
  manifest pins by digest; a template that does not match its pin refuses to load, so a caller
  cannot supply query text and a same-site edit cannot pass silently.
* **bindings are typed substitutions.** ``{Variable: Term}`` goes to pyoxigraph's
  ``substitutions``, which cannot splice text; a bound value is never part of the query string.

The graph directory lives under the data directory and is created mode 0700. A store that cannot
be opened raises the named ``StoreUnavailable`` and increments ``graph_unavailable_count``
(M3-F-8); nothing here retries or degrades.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Final, NoReturn

from pyoxigraph import (
    BlankNode,
    Literal,
    NamedNode,
    Quad,
    QueryBoolean,
    QuerySolution,
    QuerySolutions,
    QueryTriples,
    Store,
    Triple,
    Variable,
)

from martes.graph.errors import (
    GraphIriNotApplicable,
    GraphIriRequired,
    TemplateRefused,
)
from martes.graph.iri import publication_graph_iri, validate_graph_iri
from martes.obs import counter
from martes.state.datadir import DATA_DIR_MODE, DataDirectory
from martes.state.errors import StoreUnavailable

__all__ = ["GRAPH_DIR_NAME", "GraphStore", "Template", "load_template"]

# pyoxigraph exports no ``Term`` name; this is the union its ``substitutions`` accepts.
RdfTerm = NamedNode | BlankNode | Literal | Triple

GRAPH_DIR_NAME: Final = "graph"
_TEMPLATES_PACKAGE: Final = "martes.graph"
_TEMPLATES_DIRNAME: Final = "templates"
_MANIFEST: Final = "manifest.json"
_SHA256: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_GRAPH_VARIABLE: Final = re.compile(r"\bGRAPH\s+\?", re.IGNORECASE)
_GRAPH_FIXED: Final = re.compile(r"\bGRAPH\s+<", re.IGNORECASE)
_SELECT_CLAUSE: Final = re.compile(r"\bSELECT\b(.*?)(?:\bWHERE\b|\{)", re.IGNORECASE | re.DOTALL)


@dataclass(frozen=True)
class Template:
    """One shipped template: its pinned text, digest and the two facts the loader derives."""

    id: str
    text: str
    sha256: str
    kind: str
    single_graph: bool


def _template_bytes(name: str, directory: Path | None) -> bytes:
    if "/" in name or "\\" in name or name in {".", ".."}:
        raise TemplateRefused("template_unknown")
    if directory is not None:
        try:
            return (directory / name).read_bytes()
        except OSError:
            raise TemplateRefused("template_file_missing") from None
    try:
        return (files(_TEMPLATES_PACKAGE) / _TEMPLATES_DIRNAME / name).read_bytes()
    except OSError:
        raise TemplateRefused("template_file_missing") from None


def _manifest(directory: Path | None) -> Mapping[str, object]:
    raw = _template_bytes(_MANIFEST, directory)
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        raise TemplateRefused("template_sha_mismatch") from None
    if not isinstance(document, dict):
        raise TemplateRefused("template_sha_mismatch")
    templates = document.get("templates")
    if not isinstance(templates, dict):
        raise TemplateRefused("template_sha_mismatch")
    return templates


def _single_graph(template_id: str, text: str) -> bool:
    """Derive the template's class from its text, so the manifest cannot drift from it."""
    variable, fixed = _GRAPH_VARIABLE.search(text), _GRAPH_FIXED.search(text)
    if variable is not None and fixed is not None:
        raise TemplateRefused("template_graph_form")
    if fixed is not None:
        raise TemplateRefused("template_graph_form")
    if variable is None:
        return True
    # A cross-graph template projects its graph variable; pyoxigraph rejects a substitution for
    # an unprojected variable, but the graph variable itself is read, not substituted, so the
    # projection is checked here at load.
    clause = _SELECT_CLAUSE.search(text)
    if clause is None or "?g" not in clause.group(1):
        raise TemplateRefused("template_graph_unprojected")
    return False


def _rows(results: QuerySolutions | QueryBoolean | QueryTriples) -> list[QuerySolution]:
    """The store's query surface yields SELECT rows; any other result form is refused, not cast."""
    if not isinstance(results, QuerySolutions):
        raise TemplateRefused("template_not_select")
    return list(results)


def _refuse_substitution(error: RuntimeError) -> NoReturn:
    """pyoxigraph refuses a substitution for a variable the query does not project (D13/§B.5.2)."""
    if "SELECT projection" in str(error):
        raise TemplateRefused("template_variable_unprojected") from None
    raise error


def load_template(template_id: str, *, directory: Path | None = None) -> Template:
    """Load and verify one shipped template; a wrong digest or kind refuses to load.

    ``directory`` is the test seam: the shipped templates live in the package, and a fixture
    tree can supply its own manifest without widening any production path.
    """
    entry = _manifest(directory).get(template_id)
    if not isinstance(entry, dict):
        raise TemplateRefused("template_unknown")
    name, digest, kind = entry.get("file"), entry.get("sha256"), entry.get("kind")
    if not isinstance(name, str) or not isinstance(digest, str):
        raise TemplateRefused("template_sha_mismatch")
    if _SHA256.fullmatch(digest) is None:
        raise TemplateRefused("template_sha_mismatch")
    if kind not in {"query", "update"}:
        raise TemplateRefused("template_sha_mismatch")
    raw = _template_bytes(name, directory)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise TemplateRefused("template_sha_mismatch")
    text = raw.decode("utf-8")
    return Template(
        id=template_id,
        text=text,
        sha256=digest,
        kind=kind,
        single_graph=_single_graph(template_id, text),
    )


def _graph_directory(root: Path) -> Path:
    """Create the graph directory mode 0700, or refuse an unsafe existing one."""
    path = root / GRAPH_DIR_NAME
    try:
        os.mkdir(path, DATA_DIR_MODE)
    except FileExistsError:
        pass
    except OSError:
        raise StoreUnavailable("graph") from None
    try:
        st = os.lstat(path)
    except OSError:
        raise StoreUnavailable("graph") from None
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISDIR(st.st_mode)
        or st.st_uid != os.geteuid()
        or stat.S_IMODE(st.st_mode) & 0o077
    ):
        raise StoreUnavailable("graph")
    return path


class GraphStore:
    """The one writer of one data directory's named graphs."""

    def __init__(self, directory: DataDirectory, *, templates: Path | None = None) -> None:
        self._templates = templates
        path = _graph_directory(directory.root)
        try:
            self._store = Store(str(path))
        except (OSError, RuntimeError):
            counter("graph_unavailable_count").add()
            raise StoreUnavailable("graph") from None

    def query_template(
        self,
        template_id: str,
        bindings: Mapping[Variable, RdfTerm] | None = None,
        publication_id: str | None = None,
    ) -> list[QuerySolution]:
        """Run one shipped query template; a single-graph template needs its publication id."""
        template = load_template(template_id, directory=self._templates)
        if template.kind != "query":
            raise TemplateRefused("template_not_query")
        substitutions = dict(bindings or {})
        if template.single_graph:
            if publication_id is None:
                raise GraphIriRequired()
            graph = NamedNode(publication_graph_iri(publication_id))
            try:
                return _rows(
                    self._store.query(
                        template.text, substitutions=substitutions, default_graph=graph
                    )
                )
            except RuntimeError as exc:
                _refuse_substitution(exc)
        if publication_id is not None:
            raise GraphIriNotApplicable()
        try:
            return _rows(self._store.query(template.text, substitutions=substitutions))
        except RuntimeError as exc:
            _refuse_substitution(exc)

    def apply_template(self, template_id: str) -> None:
        """Run one shipped update template.

        The manifest must declare it an update, and its text may not name a publication IRI: a
        static update cannot be publication-scoped without interpolating the graph, which is
        the text path this build keeps out of the store. ``drop_graph`` is the one
        publication-scoped update, and it builds its text from a validated IRI.
        """
        template = load_template(template_id, directory=self._templates)
        if template.kind != "update":
            raise TemplateRefused("template_not_update")
        if "martes.invalid/publication" in template.text:
            raise TemplateRefused("template_publication_scoped")
        self._store.update(template.text)

    def publish_quads(self, graph_iri: str, quads: Iterable[Quad]) -> None:
        """Append one stage's quads to its publication graph in a single transactional call."""
        graph = NamedNode(validate_graph_iri(graph_iri))
        batch = list(quads)
        for quad in batch:
            if quad.graph_name != graph:
                raise ValueError("a quad names a graph other than the publication graph")
        self._store.extend(batch)

    def drop_graph(self, graph_iri: str) -> bool:
        """Drop a publication graph if it exists; ``False`` when there is nothing to drop."""
        iri = validate_graph_iri(graph_iri)
        graph = NamedNode(iri)
        if not self._store.contains_named_graph(graph):
            return False
        self._store.update(f"DROP GRAPH <{iri}>")
        return True

    def has_graph(self, graph_iri: str) -> bool:
        """Whether the publication graph exists (``DROP GRAPH`` leaves it absent, not empty)."""
        return self._store.contains_named_graph(NamedNode(validate_graph_iri(graph_iri)))

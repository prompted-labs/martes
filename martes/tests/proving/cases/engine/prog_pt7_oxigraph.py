"""PT-7 (a) and (b): Oxigraph substitutions, union queries and second-open behaviour (engine).

Builds an on-disk Oxigraph store under ``/tmp`` with three named graphs of synthetic ``urn:``
rows (the engine's real ``pyoxigraph``; nothing leaves the process), then:

* (a) runs the ``substitutions`` queries and the union queries over named graphs and compares each
  result **set** with the expected set written here, reporting the row count, the expected count
  and whether the sets are equal (never a row);
* (b) records what a second open of the same store does: in the same process, from a second
  process, read-only, and after the first handle is released, as an outcome word (``opened`` or the
  exception's type name; never its text, which names the path).

Emits ``pt7_oxigraph_a`` and ``pt7_oxigraph_b``. Self-contained: ``martes`` and the standard
library only.
"""

from __future__ import annotations

import contextlib
import gc
import io
import subprocess
import sys
import tempfile
from typing import Any

import pyoxigraph as ox

from martes.obs import emit_result, get_logger, install_logging

NS = "urn:pt7:"
G_A, G_B, G_C = (ox.NamedNode(f"{NS}g-{n}") for n in "abc")
P, Q = ox.NamedNode(f"{NS}p"), ox.NamedNode(f"{NS}q")

ROWS: tuple[tuple[str, ox.NamedNode, str, ox.NamedNode], ...] = (
    ("s1", P, "1", G_A),
    ("s2", P, "2", G_A),
    ("s1", Q, "x", G_A),
    ("s3", P, "3", G_B),
    ("s1", P, "1b", G_B),
    ("s4", P, "4", G_C),
)
SUBSTITUTION_INJECTION = '1" } UNION { ?s ?p ?o'

CHILD = (
    "import sys\n"
    "import pyoxigraph as o\n"
    "try:\n"
    "    (o.Store.read_only if sys.argv[2] == 'ro' else o.Store)(sys.argv[1])\n"
    "    print('opened')\n"
    "except BaseException as exc:\n"
    "    print(type(exc).__name__)\n"
)


def node(name: str) -> ox.NamedNode:
    return ox.NamedNode(NS + name)


def lit(text: str) -> ox.Literal:
    return ox.Literal(text)


def populate(store: ox.Store) -> None:
    for subject, predicate, text, graph in ROWS:
        store.add(ox.Quad(node(subject), predicate, lit(text), graph))


def rows(result: Any, *variables: str) -> set[tuple[str, ...]]:
    return {tuple(str(solution[v]) for v in variables) for solution in result}


def pair(subject: str, text: str) -> tuple[str, str]:
    return (str(node(subject)), str(lit(text)))


def query_cases(store: ox.Store) -> list[tuple[str, set[tuple[str, ...]], set[tuple[str, ...]]]]:
    """``(name, observed, expected)`` for every (a) query."""
    graph_p = "SELECT ?g ?s ?o WHERE { GRAPH ?g { ?s <" + str(P.value) + "> ?o } }"
    flat_p = "SELECT ?s ?o WHERE { ?s <" + str(P.value) + "> ?o }"
    union_p = (
        "SELECT ?s ?o WHERE { { GRAPH <" + str(G_A.value) + "> { ?s <" + str(P.value) + "> ?o } } "
        "UNION { GRAPH <" + str(G_B.value) + "> { ?s <" + str(P.value) + "> ?o } } }"
    )
    s_o = ("s", "o")
    return [
        (
            "substitution_subject",
            rows(store.query(graph_p, substitutions={ox.Variable("s"): node("s1")}), *s_o),
            {pair("s1", "1"), pair("s1", "1b")},
        ),
        (
            "substitution_graph",
            rows(store.query(graph_p, substitutions={ox.Variable("g"): G_A}), *s_o),
            {pair("s1", "1"), pair("s2", "2")},
        ),
        (
            "substitution_literal",
            rows(store.query(graph_p, substitutions={ox.Variable("o"): lit("3")}), *s_o),
            {pair("s3", "3")},
        ),
        (
            "substitution_is_data_not_query_text",
            rows(
                store.query(graph_p, substitutions={ox.Variable("o"): lit(SUBSTITUTION_INJECTION)}),
                *s_o,
            ),
            set(),
        ),
        (
            "union_graph_keyword",
            rows(store.query(union_p), *s_o),
            {pair("s1", "1"), pair("s2", "2"), pair("s3", "3"), pair("s1", "1b")},
        ),
        (
            "union_default_graph_as_union",
            rows(store.query(flat_p, use_default_graph_as_union=True), *s_o),
            {pair("s1", "1"), pair("s2", "2"), pair("s3", "3"), pair("s1", "1b"), pair("s4", "4")},
        ),
        (
            "union_default_graph_list",
            rows(store.query(flat_p, default_graph=[G_A, G_B]), *s_o),
            {pair("s1", "1"), pair("s2", "2"), pair("s3", "3"), pair("s1", "1b")},
        ),
        (
            "union_with_substitution",
            rows(
                store.query(
                    flat_p,
                    default_graph=[G_A, G_B],
                    substitutions={ox.Variable("s"): node("s1")},
                ),
                *s_o,
            ),
            {pair("s1", "1"), pair("s1", "1b")},
        ),
        (
            "named_graph_restriction",
            rows(store.query(graph_p, named_graphs=[G_A]), *s_o),
            {pair("s1", "1"), pair("s2", "2")},
        ),
    ]


def attempt(action: Any) -> str:
    try:
        action()
    except BaseException as exc:  # noqa: BLE001 - the type name is the record
        return type(exc).__name__
    return "opened"


def child_open(path: str, mode: str) -> str:
    try:
        done = subprocess.run(  # noqa: S603 - fixed interpreter, fixed code, path as an argument
            [sys.executable, "-c", CHILD, path, mode],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        return "timeout"
    word = done.stdout.strip().splitlines()
    return word[-1] if word and word[-1].isidentifier() else "no_answer"


def main() -> None:
    install_logging(deployment="container")
    with tempfile.TemporaryDirectory(
        prefix="pt7-", dir="/tmp", ignore_cleanup_errors=True
    ) as directory:  # noqa: S108
        store = ox.Store(directory)
        populate(store)
        results = query_cases(store)
        fields_a: dict[str, Any] = {"stored_quads": len(store), "queries": len(results)}
        for name, observed, expected in results:
            fields_a[f"{name}_rows"] = len(observed)
            fields_a[f"{name}_expected"] = len(expected)
            fields_a[f"{name}_match"] = observed == expected
        fields_a["pyoxigraph_version"] = getattr(ox, "__version__", "unknown")
        emit_result("pt7_oxigraph_a", fields_a)

        fields_b: dict[str, Any] = {
            "same_process_second_open": attempt(lambda: ox.Store(directory)),
            "same_process_read_only_open": attempt(lambda: ox.Store.read_only(directory)),
            "second_process_open": child_open(directory, "rw"),
            "second_process_read_only_open": child_open(directory, "ro"),
        }
        del store
        gc.collect()
        reopened = ox.Store(directory)
        fields_b["reopen_after_release"] = "opened"
        fields_b["data_survives_reopen"] = len(reopened) == len(ROWS)
        fields_b["read_only_while_reopened_open"] = attempt(
            lambda: len(ox.Store.read_only(directory))
        )
        emit_result("pt7_oxigraph_b", fields_b)
        del reopened
        gc.collect()


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt7_oxigraph_a", "pt7_oxigraph_b")
"""Every result command this program can write (an offline test checks the list against the
source)."""
PREFLIGHT_LOGGERS: tuple[str, ...] = ()
"""Every logger component this program builds (an offline test checks it against the source)."""


def preflight() -> int:
    """``--preflight`` (PT-0 live attempt, D1/D2): the module's imports have already run; build
    the logging and every logger this program uses, and write each result command it can write
    once, through the real ``emit_result`` (``martes.result/1`` validation), into a discarded
    buffer. Then one ``preflight`` result line on stdout (``program``, ``ok: true``) and exit
    0. No network call, no environment read, no data directory."""
    install_logging(deployment="container")
    for component in PREFLIGHT_LOGGERS:
        get_logger(component)
    with contextlib.redirect_stdout(io.StringIO()):
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": "prog_pt7_oxigraph",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    main()

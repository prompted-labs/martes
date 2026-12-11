"""F-43 case 3: an attempted pyoxigraph panic carrying a canary (engine; plan S-13).

pyoxigraph is Rust: an internal panic prints to the process's own fd 2 and surfaces as a
``BaseException`` (``PanicException``) whose text may hold the input. This program feeds the
canary through the inputs most likely to reach a parser or storage failure (a malformed SPARQL
query, malformed N-Triples, a store path that is a regular file) and, for each failure, writes the
exception text to fd 2 natively (what a panic's own report would do) before reporting only the
error type name. It records whether any attempt was a panic; it does not claim one occurred.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile

import pyoxigraph

from martes.obs import emit_result, get_logger, install_logging

CANARY_VARIABLE = "MARTES_SEARCH_KEY"


def _attempts(canary: str) -> list[tuple[str, BaseException]]:
    found: list[tuple[str, BaseException]] = []

    def attempt(name: str, action: object) -> None:
        try:
            action()  # type: ignore[operator]
        except BaseException as exc:  # noqa: BLE001 - a panic is a BaseException
            found.append((name, exc))

    store = pyoxigraph.Store()
    attempt("query", lambda: store.query(f"SELECT * WHERE {{ <urn:{canary}> ?p "))
    attempt(
        "load",
        lambda: store.load(
            f"<urn:{canary}> <urn:p> ".encode(), format=pyoxigraph.RdfFormat.N_TRIPLES
        ),
    )
    with tempfile.NamedTemporaryFile(prefix=f"f43-{canary[:12]}-", dir="/tmp") as handle:  # noqa: S108
        attempt("open", lambda: pyoxigraph.Store(handle.name))
    return found


def main() -> None:
    canary = os.environ[CANARY_VARIABLE]
    install_logging(deployment="container")
    found = _attempts(canary)
    for _name, exc in found:
        os.write(2, f"panic-style report: {exc}\n".encode(errors="replace"))
    kinds = sorted({type(exc).__name__ for _n, exc in found})
    emit_result(
        "f43_pyoxigraph",
        {
            "attempts": len(found),
            "error_types": ",".join(kinds)[:200],
            "panic_observed": any(type(e).__name__ == "PanicException" for _n, e in found),
        },
    )
    if found:
        raise found[-1][1]


PREFLIGHT_COMMANDS: tuple[str, ...] = ("f43_pyoxigraph",)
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
            "program": "prog_f43_pyoxigraph",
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

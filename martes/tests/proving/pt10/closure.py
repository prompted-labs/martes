"""The static import closure script (amendment 3 section 3.2 item 5 (c); plan A18, S-52a).

Credit for PT-10 carries from the run-of-record pin ``P0`` to a later pin ``Pn`` only if nothing
the measurement ran has changed. Part (c) of the watched set is mechanical, not a hand list:
**every repo module in the static import closure of the PT-10 harness entry point and of the
C-02 classifier call path**. This script computes it, at a git sha or in the working tree, as a
sorted module list with a hash. It runs at P0 and again at Pn; two closures that differ as sets
fail carry, and equal ones must show an empty diff (``proving.pt10.carry``).

**Static.** Nothing is imported or run: the source of each module is parsed with ``ast`` and
every ``import`` and ``from ... import ...`` statement is followed, wherever it sits -- at module
level, in a function (a lazy import still affects behaviour), under ``if TYPE_CHECKING:``
(included on purpose: the closure is a superset, so carry is stricter, never looser). A relative
import is resolved against its module's package. ``from X import Y`` adds ``X``, and ``X.Y``
when that is a module. Importing ``a.b.c`` also pulls in the ``__init__`` of ``a`` and ``a.b``.

**Repo modules only.** A name resolves under ``martes/src`` (the ``martes`` package) or
``martes/tests`` (``proving``, ``capture``, ``scans`` and the rest); anything else is
third-party, covered by the build inputs (``uv.lock``, ``pyproject.toml``) in watched set (b).

**At a sha.** ``GitTree`` reads files with ``git`` (``ls-tree``, ``cat-file``): no checkout, so
P0 and Pn are compared without touching the working tree.

**The repo root.** Every tool resolves the root before it reads anything, and fails closed when
it does not resolve (S-62a F-02: a wrong root used to measure an empty tree and report success).
``FsTree`` accepts two layouts: the repository top -- a working tree, or a ``git archive`` export
of one -- where repo paths sit as they are, and the ``<sha>:martes`` subtree itself (an export
made of that tree), where ``martes/...`` repo paths sit one level down. Anything else is refused
(``closure_root_unresolved``). ``GitTree`` and the carry tool ``git rev-parse --show-toplevel``
from the given root and read the tree at that toplevel, so a subdirectory or a non-repository
root cannot silently resolve pathspecs to nothing; a root outside a repository is refused with
``closure_root_not_a_repository``, which is also what a ``--sha`` run inside a ``git archive``
export meets (an export carries no ``.git``; compare there with ``FsTree``). An entry point that
resolves to no repo module is ``closure_entry_unresolved``, never a silently dropped module, and
both ``main`` functions exit non-zero with the reason named instead of reporting success while
measuring nothing.

Output records the entry points, each module and its path, the count, and ``list_sha256``, the
sha256 of the newline-joined sorted paths. It names modules, not contents.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Final, Protocol

from proving.runner.errors import RunnerRefused

__all__ = [
    "CLASSIFIER_PATH_ENTRIES",
    "CLOSURE_SCHEMA",
    "HARNESS_ENTRIES",
    "SOURCE_ROOTS",
    "FsTree",
    "GitTree",
    "Tree",
    "closure_document",
    "compute_closure",
    "git_output",
    "git_toplevel",
    "main",
    "paths_of",
]

CLOSURE_SCHEMA: Final = "martes.pt10.closure/1"
HARNESS_ENTRIES: Final = ("proving.pt10.run", "proving.pt10.rerun")
CLASSIFIER_PATH_ENTRIES: Final = ("martes.policy.gate", "martes.llm.client")
SOURCE_ROOTS: Final = ("martes/src", "martes/tests")
_SHA: Final = re.compile(r"[0-9a-f]{7,40}", re.ASCII)


class Tree(Protocol):
    """Read-only access to a repo tree: the files under it and their bytes."""

    def has(self, path: str) -> bool: ...
    def read(self, path: str) -> bytes: ...


REPO_PACKAGE: Final = "martes"
_SUBTREE_STRIP: Final = len("martes/")


class FsTree:
    """The working tree (or a ``git archive`` export) under ``root``.

    ``root`` is the repository top -- repo paths resolve as they are -- or the ``<sha>:martes``
    subtree itself, where every ``martes/...`` repo path sits one level down. Anything else does
    not resolve and is refused (``closure_root_unresolved``): the closure never measures an
    empty, mis-rooted tree. Paths resolve **case-exactly** (S-61c F-01): every component must be
    a byte-exact entry of its directory listing, so a probe agrees with ``git``'s own casings on
    any filesystem, and a candidate that matches a real file only case-insensitively is refused,
    never silently admitted.
    """

    def __init__(self, root: Path) -> None:
        self._root = root
        if (root / REPO_PACKAGE / "src").is_dir():
            self._base, self._strip = root, 0
        elif (root / "src" / REPO_PACKAGE).is_dir():
            self._base, self._strip = root, _SUBTREE_STRIP
        else:
            raise RunnerRefused("closure_root_unresolved", str(root))

    def _exact(self, path: str) -> Path | None:
        """The file ``path`` names, descending only through byte-exact directory entries.

        Each component must appear verbatim in its directory's listing (``os.listdir``
        membership), so the resolution matches what ``git ls-tree`` names regardless of the
        measuring filesystem's case sensitivity: on a case-sensitive volume the check is the
        native ``is_file`` behaviour made explicit, and on a case-insensitive one it refuses
        the names no listing carries. ``None`` means no such entry -- the caller fails closed.
        """
        current = self._base
        for part in path[self._strip :].split("/"):
            try:
                entries = os.listdir(current)
            except OSError:
                return None
            if part not in entries:
                return None
            current = current / part
        return current

    def has(self, path: str) -> bool:
        resolved = self._exact(path)
        return resolved is not None and resolved.is_file()

    def read(self, path: str) -> bytes:
        resolved = self._exact(path)
        if resolved is None:
            raise RunnerRefused("closure_path_unresolved", path)
        return resolved.read_bytes()


def git_output(root: Path, *args: str) -> bytes:
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, read-only git subcommands
            ["git", "-C", str(root), *args],  # noqa: S607
            capture_output=True,
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        raise RunnerRefused("closure_git_unavailable") from None
    if done.returncode != 0:
        raise RunnerRefused("closure_git_failed")
    return done.stdout


def git_toplevel(root: Path) -> Path:
    """The repository top ``root`` lies in, or ``closure_root_not_a_repository`` (S-62a F-02).

    Git resolves paths and pathspecs relative to the directory named in ``-C``, so every
    tree-read runs at the toplevel the given root resolves to; a root outside any repository --
    including a ``git archive`` export, which carries no ``.git`` -- is refused rather than
    silently resolving pathspecs to nothing.
    """
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, read-only git subcommand
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],  # noqa: S607
            capture_output=True,
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        raise RunnerRefused("closure_root_not_a_repository") from None
    if done.returncode != 0:
        raise RunnerRefused("closure_root_not_a_repository") from None
    return Path(done.stdout.decode("utf-8").strip())


class GitTree:
    """The tree of one commit, read through ``git`` (no checkout)."""

    def __init__(self, root: Path, sha: str) -> None:
        if _SHA.fullmatch(sha) is None:
            raise RunnerRefused("closure_sha_invalid")
        self._root, self._sha = git_toplevel(root), sha
        listing = git_output(
            self._root, "ls-tree", "-r", "-z", "--name-only", sha, "--", *SOURCE_ROOTS
        )
        self._files = frozenset(p.decode("utf-8") for p in listing.split(b"\0") if p)

    def has(self, path: str) -> bool:
        return path in self._files

    def read(self, path: str) -> bytes:
        return git_output(self._root, "cat-file", "blob", f"{self._sha}:{path}")


def _module_file(tree: Tree, name: str) -> str | None:
    """The repo file for module ``name`` (a module file or a package ``__init__``), if any."""
    parts = name.split(".")
    for base in SOURCE_ROOTS:
        stem = "/".join([base, *parts])
        for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
            if tree.has(candidate):
                return candidate
    return None


def _package_of(module: str, path: str) -> str:
    """The package a relative import in ``module`` (at ``path``) is relative to."""
    return module if path.endswith("/__init__.py") else module.rpartition(".")[0]


def _imports(source: bytes, module: str, path: str) -> set[str]:
    """Every module name an ``import`` statement in ``source`` could load."""
    try:
        document = ast.parse(source, filename=path)
    except SyntaxError:
        raise RunnerRefused("closure_source_unparseable", path) from None
    names: set[str] = set()
    package = _package_of(module, path)
    for node in ast.walk(document):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".") if package else []
                keep = len(parts) - (node.level - 1)
                if keep < 0:
                    continue
                base = ".".join(parts[:keep])
                target = ".".join(p for p in (base, node.module) if p)
            else:
                target = node.module or ""
            if not target:
                continue
            names.add(target)
            names.update(f"{target}.{alias.name}" for alias in node.names if alias.name != "*")
    return names


def _with_parents(name: str) -> Iterable[str]:
    parts = name.split(".")
    for i in range(1, len(parts) + 1):
        yield ".".join(parts[:i])


def compute_closure(tree: Tree, entries: Sequence[str]) -> dict[str, str]:
    """``module name -> repo path`` for every repo module reachable from ``entries``."""
    found: dict[str, str] = {}
    pending = [e for entry in entries for e in _with_parents(entry)]
    while pending:
        name = pending.pop()
        if name in found:
            continue
        path = _module_file(tree, name)
        if path is None:
            continue  # third-party, a namespace package, or an attribute rather than a module
        found[name] = path
        for imported in sorted(_imports(tree.read(path), name, path)):
            pending.extend(m for m in _with_parents(imported) if m not in found)
    return dict(sorted(found.items()))


def closure_document(
    tree: Tree,
    *,
    harness_entries: Sequence[str] = HARNESS_ENTRIES,
    classifier_entries: Sequence[str] = CLASSIFIER_PATH_ENTRIES,
    sha: str | None = None,
) -> dict[str, Any]:
    """The recorded closure: the union over both entry sets, sorted, with its hash.

    Every declared entry point must resolve to a repo module (``closure_entry_unresolved``
    otherwise): a root or a pathspec that silently matches nothing is refusal data (S-62a F-02),
    not an empty closure reported as success. Transitive imports may be third-party and stay
    outside the closure, per the module docstring.
    """
    entries = (*harness_entries, *classifier_entries)
    modules = compute_closure(tree, entries)
    if not modules:
        raise RunnerRefused("closure_empty")
    unresolved = [e for e in entries if e not in modules]
    if unresolved:
        raise RunnerRefused("closure_entry_unresolved", unresolved[0])
    paths = sorted(modules.values())
    return {
        "schema": CLOSURE_SCHEMA,
        "sha": sha,
        "harness_entries": list(harness_entries),
        "classifier_path_entries": list(classifier_entries),
        "type_checking_imports": "included",
        "count": len(paths),
        "modules": [{"module": m, "path": p} for m, p in modules.items()],
        "list_sha256": hashlib.sha256("\n".join(paths).encode("utf-8")).hexdigest(),
    }


def paths_of(document: dict[str, Any]) -> frozenset[str]:
    """The module paths of a ``closure_document``."""
    return frozenset(str(m["path"]) for m in document["modules"])


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m proving.pt10.closure --repo ROOT [--sha SHA] [--out FILE]``.

    Non-zero with the reason named on stderr when anything refuses (S-62a F-02): an unresolved
    root, an unreadable source, an unresolvable entry point or a sha the tree does not carry is
    never reported as a well-formed empty closure.
    """
    parser = argparse.ArgumentParser(prog="proving.pt10.closure")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--sha", default=None, help="a git sha (default: the working tree)")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        tree: Tree = FsTree(args.repo) if args.sha is None else GitTree(args.repo, args.sha)
        text = json.dumps(closure_document(tree, sha=args.sha), indent=1, sort_keys=True) + "\n"
    except RunnerRefused as refused:
        detail = f": {refused.name}" if refused.name is not None else ""
        sys.stderr.write(f"closure refused: {refused.reason_code}{detail}\n")
        return 2
    if args.out is None:
        sys.stdout.write(text)
    else:
        args.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

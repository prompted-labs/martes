"""No C-06 product code reads the daemon's files (S-06 success criterion; K-03).

Every string constant in ``martes.llm`` and the fixture loader is checked against the daemon's
file locations, and no module there opens a path built from them. The model list, digests and
remote fields come from the daemon's HTTP API only.
"""

from __future__ import annotations

import ast
from importlib.resources import files
from pathlib import Path

import pytest

DAEMON_FILE_MARKERS = (
    ".ollama",
    "/usr/share/ollama",
    "ollama/models",
    "library/logs/ollama",
    "library/application support/ollama",
    "blobs/sha256-",
    "manifests/registry",
)


def _sources() -> list[Path]:
    llm = Path(str(files("martes.llm")))
    loader = Path(str(files("martes.fixtures"))) / "loader.py"
    return [*sorted(llm.glob("*.py")), loader]


@pytest.mark.parametrize("path", _sources(), ids=lambda p: p.name)
def test_llm_no_daemon_file_paths(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value.lower()
            assert not any(marker in text for marker in DAEMON_FILE_MARKERS), path.name


@pytest.mark.parametrize("path", _sources(), ids=lambda p: p.name)
def test_llm_no_home_directory_reads(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"home", "expanduser"}, path.name

import importlib
from pathlib import Path

import tests.conftest
from martes.tests import helpers


def a():
    return importlib.import_module("martes.tests.x")


def b():
    return Path("martes/tests/recordings/x.json")


def c(root):
    return root / "tests"

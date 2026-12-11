import os
import sys
from unittest import mock
from unittest.mock import MagicMock

import pytest


class FakeClient:
    pass


def stub_call():
    return 1


def build():
    return MagicMock()


def mode():
    if os.environ.get("MARTES_TESTING"):
        return 1
    if "pytest" in sys.modules:
        return 2
    return 3

"""Fixtures for the C-09 acquire tests (plan S-95)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Final

# The egress helpers' directory is not an importable package (tests/ has no ``__init__.py``
# files; this mirrors the repo's pytest rootdir-less layout) -- its audit writer and wire-seam
# helpers are reused by bare name, exactly as inside ``tests/unit/egress``.
_EGRESS_HELPERS: Final = str(Path(__file__).resolve().parent.parent / "egress")
if _EGRESS_HELPERS not in sys.path:
    sys.path.append(_EGRESS_HELPERS)

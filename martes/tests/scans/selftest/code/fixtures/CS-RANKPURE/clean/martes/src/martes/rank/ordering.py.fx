from __future__ import annotations

import hashlib
import json
import math
import re
from fractions import Fraction
from typing import TYPE_CHECKING

from martes.contracts.dossier import Dossier
from martes.registry import Registry

if TYPE_CHECKING:
    import os
    from martes.state import Store


def order(items: list[tuple[str, float]]) -> list[str]:
    return [name for name, _ in sorted(items, key=lambda item: (-item[1], item[0]))]


def digest(values: list[float]) -> str:
    return hashlib.sha256(json.dumps([math.floor(v) for v in values]).encode()).hexdigest()


def share(a: int, b: int) -> Fraction:
    return Fraction(a, b)


def clean(name: str) -> str:
    return re.sub(r"\s+", " ", name)

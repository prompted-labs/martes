import json
import os.path
import time
from datetime import datetime
from typing import TYPE_CHECKING

from martes.evidence import Snapshot
from martes.state import Store

if TYPE_CHECKING:
    import random

counter = 0


def a(spec):
    global counter
    counter += 1
    open("scores.json")
    print(spec)
    return getattr(spec, "weights")


def b():
    n = 0

    def inner():
        nonlocal n
        n += 1

    return inner


def c():
    import random

    return json.dumps([])

import logging
import os
import sys
from sys import stderr


def a():
    logging.basicConfig(level=1)
    print("x")
    sys.stdout.write("x")
    os.write(2, b"x")
    sys.excepthook = lambda *args: None
    handler = logging.StreamHandler()
    print("y", file=sys.stderr)
    return handler

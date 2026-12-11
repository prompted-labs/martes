import logging
import os
import sys


def install():
    logging.basicConfig(level=1)
    sys.excepthook = lambda *args: None
    os.write(2, b"filtered")
    print("redacted line", file=sys.stderr)

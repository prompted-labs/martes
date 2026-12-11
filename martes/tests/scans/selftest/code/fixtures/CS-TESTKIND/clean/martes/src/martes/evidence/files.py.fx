import atexit
import os


def ext(p):
    return os.path.splitext(p)[1]


def hooks(f):
    atexit.register(f)
    registry = {}
    return registry

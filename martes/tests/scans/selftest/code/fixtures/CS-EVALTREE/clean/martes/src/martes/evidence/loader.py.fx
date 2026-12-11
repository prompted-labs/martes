from pathlib import Path


def read_object(digest):
    return (Path("cas") / digest[:2] / digest).read_bytes()

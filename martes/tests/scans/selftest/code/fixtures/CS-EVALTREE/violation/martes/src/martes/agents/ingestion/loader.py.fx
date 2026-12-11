from pathlib import Path


def read(name):
    Path(f"evals/{name}").read_text()


def open_set():
    return open("evals/c26_v1/README.md")

from pathlib import Path

IMAGE_EVALS_ROOT = Path("/opt/martes/evals")


def root():
    return Path(__file__).resolve().parents[3] / "evals"

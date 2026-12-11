from pathlib import Path

from martes.config import load


def data(root: Path) -> Path:
    return root / "data"


NOTE = "latest results are kept elsewhere"

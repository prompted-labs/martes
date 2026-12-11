from pathlib import Path


def a():
    return Path.home() / ".ollama" / "models"


def b():
    return "/usr/share/ollama/models/LEAKMARK_7f3a"

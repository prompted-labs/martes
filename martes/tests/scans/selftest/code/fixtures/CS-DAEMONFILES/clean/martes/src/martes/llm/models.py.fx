"""Never reads the daemon's home (not under ~/.ollama)."""

REFUSED = ("OLLAMA_MODELS", "OLLAMA_HOST")


def names() -> tuple[str, ...]:
    """Refuse OLLAMA_* only by name; no path under .ollama is touched."""
    return REFUSED

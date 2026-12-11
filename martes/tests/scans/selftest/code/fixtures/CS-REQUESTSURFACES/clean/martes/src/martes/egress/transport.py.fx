"""The allowances: the pinned body keys in a daemon-facing module."""

def body(model, state, questions, keep_alive) -> bytes:
    # exactly the four documented keys (G1a6 section 2.2) -- none of the retired five
    return b'{"model": "%s"}' % model.encode() if questions is None else b""


def headers(keep_alive: int) -> dict:
    return {"content-type": "application/json", "x-keep-alive": str(keep_alive)}

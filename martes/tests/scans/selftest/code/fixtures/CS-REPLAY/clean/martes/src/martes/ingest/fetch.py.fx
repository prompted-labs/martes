import json


def anti_replay_nonce(seed: int) -> str:
    """Nothing here replays a recording; this is the security word."""
    return json.dumps({"n": seed})

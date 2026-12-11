import json

SNAPSHOT_FORMAT = 2


def snapshot(data) -> bytes:
    # the config snapshot's ``format`` key is a data-field name outside the daemon-facing
    # packages: the retired-key limb never looks here.
    return json.dumps({"format": SNAPSHOT_FORMAT, "data": data}).encode()

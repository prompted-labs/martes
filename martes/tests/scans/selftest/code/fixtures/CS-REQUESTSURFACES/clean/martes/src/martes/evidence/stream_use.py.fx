def read(stream):
    # outside the two daemon-facing packages ``stream`` is an ordinary word: the retired-key
    # limb is scoped to ``llm/`` and ``egress/`` only.
    return stream.read()

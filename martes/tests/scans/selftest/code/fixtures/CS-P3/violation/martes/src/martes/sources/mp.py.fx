import pickle


class SummaryResponse:
    ...


def load(cas, key):
    return SummaryResponse.model_validate_json(cas.get_bytes(key))

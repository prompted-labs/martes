class SummaryResponse:
    ...


def parse(resp):
    return SummaryResponse.model_validate_json(resp.content)

from martes.llm.gate import GatePassIssuer


def early(run_id):
    return GatePassIssuer(run_id=run_id)

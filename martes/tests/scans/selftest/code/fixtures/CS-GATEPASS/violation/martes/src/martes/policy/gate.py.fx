from martes.llm.gate import GatePass, GatePassIssuer


def issue(run_id):
    return GatePassIssuer(run_id=run_id)


def forge(run_id):
    return GatePass(run_id=run_id)

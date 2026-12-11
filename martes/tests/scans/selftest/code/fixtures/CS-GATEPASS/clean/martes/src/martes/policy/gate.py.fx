from martes.llm.gate import GatePass, GatePassIssuer


class PolicyGate:
    def __init__(self, run_id):
        self._issuer = GatePassIssuer(run_id=run_id)

    def admit(self) -> GatePass:
        return self._issuer.issue("r")

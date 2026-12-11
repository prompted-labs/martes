"""Clean: the gate call precedes the stage execution in the triage path."""


async def _execute(request, run, services, daemon, run_id):
    gate = PolicyGate(client=daemon, run_id=run_id)
    gate_pass = await gate.gate(request)
    return await _stages(request, run, services, daemon, gate_pass, run_id)

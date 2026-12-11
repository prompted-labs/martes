"""Violation: the stages call precedes the gate call in the triage path."""


async def _execute(request, run, services, daemon, run_id):
    first = await _stages(request, run, services, daemon, None, run_id)
    gate = PolicyGate(client=daemon, run_id=run_id)
    await gate.gate(request)
    return first

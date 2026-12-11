from martes.llm.gate import GatePass


def chat(granted: GatePass) -> bool:
    return isinstance(granted, GatePass) and type(granted) is GatePass


def carry(granted: GatePass, text: str) -> GatePass:
    return granted.carrying(text)

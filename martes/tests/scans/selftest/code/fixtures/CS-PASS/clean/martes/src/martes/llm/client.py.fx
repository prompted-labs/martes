from martes.contracts import StructuredInputPass


def needs(p: StructuredInputPass) -> bool:
    return isinstance(p, StructuredInputPass)

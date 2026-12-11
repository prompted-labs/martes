class StructuredInputPass:
    def __init__(self, kind: str) -> None:
        self.kind = kind

    @classmethod
    def fixture(cls) -> "StructuredInputPass":
        return StructuredInputPass("ShippedFixture")

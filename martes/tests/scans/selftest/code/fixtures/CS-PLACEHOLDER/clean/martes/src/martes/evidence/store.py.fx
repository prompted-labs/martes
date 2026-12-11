from abc import ABC, abstractmethod
from typing import Protocol, overload


class Base(ABC):
    @abstractmethod
    def run(self) -> int:
        raise NotImplementedError


class Port(Protocol):
    def send(self, data: bytes) -> None: ...


@overload
def conv(x: int) -> int: ...
@overload
def conv(x: str) -> str: ...
def conv(x):
    return x


class Err(Exception):
    pass


class Box:
    def __init__(self) -> None:
        pass

    def value(self) -> int:
        return 3

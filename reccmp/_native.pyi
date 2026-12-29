from enum import Enum
from typing import Final, Sequence

from reccmp.difflib import DiffOpcode

class SequenceMatcher:
    def __init__(self, a: Sequence[str], b: Sequence[str]) -> None: ...
    def get_opcodes(self) -> list[DiffOpcode]: ...
    def ratio(self) -> float: ...

class RefContext:
    """The way that a potential reference appears in the instruction."""

    POINTER: Final[int]
    INDIRECT_POINTER: Final[int]
    DISPLACEMENT: Final[int]
    IMMEDIATE: Final[int]
    COMPARE_IMMEDIATE: Final[int]
    CALL: Final[int]
    JMP: Final[int]
    FAR_CALL: Final[int]
    CODE_SEGMENT: Final[int]

class SectionType(Enum):
    """CLAUDE SAYS: What a section of the function holds."""

    CODE = ...
    ADDR_TAB = ...
    DATA_TAB = ...

class Disassembly:
    """CLAUDE SAYS: The decoded sections of one function."""

    @property
    def possible_refs(self) -> list[tuple[int, int, int]]: ...
    @property
    def sections(self) -> list[tuple[int, SectionType]]: ...
    def format(self, names: Sequence[str | None]) -> tuple[list[int], list[str]]: ...

def disassemble(
    data: bytes, start: int, is_32bit: bool = True
) -> Disassembly: ...

class XrefKind:
    """CLAUDE SAYS: How a function uses a value. Each kind is an int constant."""

    READ: Final[int]
    WRITE: Final[int]
    CALL: Final[int]

def xref_operands(data: bytes, start: int) -> list[tuple[int, int]]: ...

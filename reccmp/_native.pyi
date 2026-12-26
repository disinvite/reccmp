from enum import Enum
from typing import Final, Sequence

from reccmp.difflib import DiffOpcode

class SequenceMatcher:
    def __init__(self, a: Sequence[str], b: Sequence[str]) -> None: ...
    def get_opcodes(self) -> list[DiffOpcode]: ...
    def ratio(self) -> float: ...

class Role:
    """CLAUDE SAYS: How Python should decide on the replacement text for a symbolic operand.
    Each role is an int constant."""

    POINTER: Final[int]
    INDIRECT_POINTER: Final[int]
    DISPLACEMENT: Final[int]
    IMMEDIATE: Final[int]
    COMPARE_IMMEDIATE: Final[int]
    CALL: Final[int]
    JMP: Final[int]
    FAR_CALL: Final[int]

class SectionKind(Enum):
    """CLAUDE SAYS: What a section of the function holds."""

    CODE = ...
    ADDR_TAB = ...
    DATA_TAB = ...

class Disassembly:
    """CLAUDE SAYS: The decoded sections of one function."""

    @property
    def symbolic_operands(self) -> list[tuple[int, int]]: ...
    @property
    def sections(self) -> list[tuple[int, SectionKind]]: ...
    def format(
        self, names: Sequence[str | None]
    ) -> tuple[list[int], list[str]]: ...

def disassemble(data: bytes, start: int, is_32bit: bool) -> Disassembly: ...

class XrefKind:
    """CLAUDE SAYS: How a function uses a value. Each kind is an int constant."""

    READ: Final[int]
    WRITE: Final[int]
    CALL: Final[int]

def xref_operands(data: bytes, start: int) -> list[tuple[int, int]]: ...

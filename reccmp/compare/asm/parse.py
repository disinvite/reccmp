"""Converts x86 machine code into text (i.e. assembly). The end goal is to
compare the code in the original and recomp binaries, using longest common
subsequence (LCS), i.e. difflib.SequenceMatcher.
CLAUDE SAYS: The native module decodes the raw bytes with iced and lists the values
that might be addresses. We decide on a symbol name or a generic placeholder string
for each one, and the native module writes the text with those in place."""

from typing_extensions import Buffer
from reccmp._native import Role, disassemble
from .replacement import AddrTestProtocol, NameReplacementProtocol, OperandType

AsmExcerpt = tuple[list[int], list[str]]


class ParseAsm:
    def __init__(
        self,
        addr_test: AddrTestProtocol | None = None,
        name_lookup: NameReplacementProtocol | None = None,
        is_32bit: bool = True,
    ) -> None:
        self.addr_test = addr_test
        self.name_lookup = name_lookup
        self.is_32bit = is_32bit

        self.replacements: dict[int, str] = {}
        self.indirect_replacements: dict[int, str] = {}
        self.number_placeholders = True

    def reset(self):
        self.replacements = {}
        self.indirect_replacements = {}

    def is_addr(self, value: int, operand: OperandType) -> bool:
        """Wrapper for user-provided address test"""
        if callable(self.addr_test):
            return self.addr_test(value, operand)

        return False

    def lookup(
        self, addr: int, exact: bool = False, indirect: bool = False
    ) -> str | None:
        """Wrapper for user-provided name lookup"""
        if callable(self.name_lookup):
            return self.name_lookup(addr, exact=exact, indirect=indirect)

        return None

    def _next_placeholder(self) -> str:
        """The placeholder number corresponds to the number of addresses we have
        already replaced. This is so the number will be consistent across the diff
        if we can replace some symbols with actual names in recomp but not orig."""
        number = len(self.replacements) + len(self.indirect_replacements) + 1
        return f"<OFFSET{number}>" if self.number_placeholders else "<OFFSET>"

    def replace(self, addr: int, exact: bool = False) -> str:
        """Provide a replacement name for the given address."""
        if addr in self.replacements:
            return self.replacements[addr]

        if (name := self.lookup(addr, exact=exact)) is not None:
            self.replacements[addr] = name
            return name

        placeholder = self._next_placeholder()
        self.replacements[addr] = placeholder
        return placeholder

    def indirect_replace(self, addr: int) -> str:
        if addr in self.indirect_replacements:
            return self.indirect_replacements[addr]

        if (name := self.lookup(addr, exact=True, indirect=True)) is not None:
            self.indirect_replacements[addr] = name
            return name

        placeholder = self._next_placeholder()
        self.indirect_replacements[addr] = placeholder
        return placeholder

    def resolve(self, value: int, role: int) -> str | None:
        """CLAUDE SAYS: The text to show in place of a symbolic operand from the disassembly,
        or None to show the value itself."""
        # pylint: disable=too-many-return-statements
        if role == Role.POINTER:
            return self.replace(value)

        if role == Role.INDIRECT_POINTER:
            return self.indirect_replace(value)

        # We only want relocated addresses for pointer displacement.
        # i.e. ptr [register + something]
        # Otherwise we would use a placeholder for every stack variable,
        # vtable call, or this->member access.
        if role == Role.DISPLACEMENT:
            if self.is_addr(value, OperandType.DISPLACEMENT):
                return self.replace(value)
            return None

        if role == Role.IMMEDIATE:
            if self.is_addr(value, OperandType.IMMEDIATE):
                return self.replace(value)
            return None

        # In the event of pointer comparison, only replace the immediate value
        # if it is a known address.
        if role == Role.COMPARE_IMMEDIATE:
            return self.lookup(value)

        if role in (Role.CALL, Role.FAR_CALL):
            return self.replace(value, exact=True)

        # The unwind section contains JMPs to other functions.
        # If we have a name for this address, use it. If not,
        # do not create a new placeholder. We will instead
        # fall through to generic jump handling below.
        # CLAUDE SAYS: The generic jump handling is in the native formatter now.
        assert role == Role.JMP
        return self.lookup(value, exact=True)

    def parse_asm(self, data: Buffer, start_addr: int) -> AsmExcerpt:
        self.reset()
        dis = disassemble(bytes(data), start_addr, self.is_32bit)
        names = [self.resolve(value, role) for value, role in dis.symbolic_operands]
        return dis.format(names)

"""Converts x86 machine code into text (i.e. assembly). The end goal is to
compare the code in the original and recomp binaries, using longest common
subsequence (LCS), i.e. difflib.SequenceMatcher.
CLAUDE SAYS: The native module decodes the raw bytes with iced and lists the values
that might be addresses. We decide on a symbol name or a generic placeholder string
for each one, and the native module writes the text with those in place."""

from reccmp._native import Disassembly, RefContext
from .replacement import AddrTestProtocol, NameReplacementProtocol, OperandType

AsmExcerpt = tuple[list[int], list[str]]


class ParseAsm:
    def __init__(
        self,
        addr_test: AddrTestProtocol | None = None,
        name_lookup: NameReplacementProtocol | None = None,
    ) -> None:
        self.addr_test = addr_test
        self.name_lookup = name_lookup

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

    def resolve(self, inst_address: int, value: int, context: int) -> str | None:
        """Returns the name or placeholder string that replaces all or part of an operand.
        Returns None if no replacement occurs."""
        name = None

        match context:
            case RefContext.DISPLACEMENT:
                # Replaced if address is likely pointer.
                if self.is_addr(value, OperandType.DISPLACEMENT):
                    name = self.replace(value)

            case RefContext.IMMEDIATE:
                # Replaced if address is confirmed pointer.
                if self.is_addr(value, OperandType.IMMEDIATE):
                    name = self.replace(value)

            case RefContext.CALL | RefContext.FAR_CALL:
                # Always replaced. Named if address is an entity.
                name = self.replace(value, exact=True)

            case RefContext.POINTER:
                # Always replaced. Named if address overlaps an entity.
                name = self.replace(value)

            case RefContext.INDIRECT_POINTER:
                # Always replaced. Uses different pool of names than direct call.
                name = self.indirect_replace(value)

            case RefContext.COMPARE_IMMEDIATE:
                # Replaced only if the name is known.
                name = self.lookup(value)

            case RefContext.JMP:
                # Replaced only if the jmp destination is an exact entity address.
                name = self.lookup(value, exact=True)

            case RefContext.CODE_SEGMENT:
                # Always replaced.
                name = self.replace((inst_address & 0xFFFF0000) + value)

        return name

    def symbolicate(self, dis: Disassembly) -> AsmExcerpt:
        """Returns instruction text with addresses replaced by entity names."""
        self.reset()
        names = [
            self.resolve(inst_address, value, context)
            for inst_address, value, context in dis.possible_refs
        ]
        return dis.format(names)

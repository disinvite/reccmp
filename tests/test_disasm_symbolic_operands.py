"""CLAUDE SAYS: Tests for the symbolic operands from reccmp._native.disassemble."""

import pytest
from reccmp._native import Role, disassemble

SYMBOLIC_OPERANDS_32: tuple[tuple[bytes, list[tuple[int, int]]], ...] = (
    # mov eax, dword ptr [0x401000]
    (b"\xa1\x00\x10\x40\x00", [(0x401000, Role.POINTER)]),
    # call dword ptr [0x401000]
    (b"\xff\x15\x00\x10\x40\x00", [(0x401000, Role.INDIRECT_POINTER)]),
    # mov eax, dword ptr [ecx + 0x401000]
    (b"\x8b\x81\x00\x10\x40\x00", [(0x401000, Role.DISPLACEMENT)]),
    # mov dword ptr [ecx + 0x10], 0x401000
    (b"\xc7\x41\x10\x00\x10\x40\x00", [(0x401000, Role.IMMEDIATE)]),
    # mov eax, dword ptr [ebp - 0x100]
    (b"\x8b\x85\x00\xff\xff\xff", []),
    # mov eax, 0x401000
    (b"\xb8\x00\x10\x40\x00", [(0x401000, Role.IMMEDIATE)]),
    # push 0x401000
    (b"\x68\x00\x10\x40\x00", [(0x401000, Role.IMMEDIATE)]),
    # cmp eax, 0x401000
    (b"\x3d\x00\x10\x40\x00", [(0x401000, Role.COMPARE_IMMEDIATE)]),
    # add dword ptr [0x401000], 0x10
    (b"\x83\x05\x00\x10\x40\x00\x10", [(0x401000, Role.POINTER)]),
    # call 0x2000
    (b"\xe8\xfb\x0f\x00\x00", [(0x2000, Role.CALL)]),
    # jmp 0x2000
    (b"\xe9\xfb\x0f\x00\x00", [(0x2000, Role.JMP)]),
    # je 0x2000
    (b"\x0f\x84\xfa\x0f\x00\x00", []),
    # mov eax, dword ptr fs:[0]
    (b"\x64\xa1\x00\x00\x00\x00", []),
    # lcall 0x10, 0x2000
    (b"\x9a\x00\x20\x00\x00\x10\x00", [(0x102000, Role.FAR_CALL)]),
    # mov ax, 0x1234
    (b"\x66\xb8\x34\x12", []),
)


@pytest.mark.parametrize("code, expected", SYMBOLIC_OPERANDS_32)
def test_symbolic_operands_32bit(code: bytes, expected: list[tuple[int, int]]):
    """CLAUDE SAYS: Each instruction yields the values that might be addresses, with their role."""
    assert disassemble(code, 0x1000, True).symbolic_operands == expected


def test_far_call_16bit():
    """CLAUDE SAYS: A 16-bit far call target is the selector and offset combined."""
    # lcall 0x10, 0x2000
    dis = disassemble(b"\x9a\x00\x20\x10\x00", 0x1000, False)
    assert dis.symbolic_operands == [(0x102000, Role.FAR_CALL)]


def test_displacement_16bit_high_offset():
    """CLAUDE SAYS: A 16-bit displacement of 0x8000 or above is a symbolic operand."""
    # mov ax, word ptr [bx + 0x8123]
    dis = disassemble(b"\x8b\x87\x23\x81", 0x1000, False)
    assert dis.symbolic_operands == [(0x8123, Role.DISPLACEMENT)]

"""CLAUDE SAYS: Tests for the possible references from reccmp._native.disassemble."""

import pytest
from reccmp._native import RefContext, disassemble

POSSIBLE_REFS_32: tuple[tuple[bytes, list[tuple[int, int, int]]], ...] = (
    # mov eax, dword ptr [0x401000]
    (b"\xa1\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.POINTER)]),
    # call dword ptr [0x401000]
    (b"\xff\x15\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.INDIRECT_POINTER)]),
    # mov eax, dword ptr [ecx + 0x401000]
    (b"\x8b\x81\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.DISPLACEMENT)]),
    # mov dword ptr [ecx + 0x10], 0x401000
    (b"\xc7\x41\x10\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.IMMEDIATE)]),
    # mov eax, dword ptr [ebp - 0x100]
    (b"\x8b\x85\x00\xff\xff\xff", []),
    # mov eax, 0x401000
    (b"\xb8\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.IMMEDIATE)]),
    # push 0x401000
    (b"\x68\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.IMMEDIATE)]),
    # cmp eax, 0x401000
    (b"\x3d\x00\x10\x40\x00", [(0x1000, 0x401000, RefContext.COMPARE_IMMEDIATE)]),
    # add dword ptr [0x401000], 0x10
    (b"\x83\x05\x00\x10\x40\x00\x10", [(0x1000, 0x401000, RefContext.POINTER)]),
    # call 0x2000
    (b"\xe8\xfb\x0f\x00\x00", [(0x1000, 0x2000, RefContext.CALL)]),
    # jmp 0x2000
    (b"\xe9\xfb\x0f\x00\x00", [(0x1000, 0x2000, RefContext.JMP)]),
    # je 0x2000
    (b"\x0f\x84\xfa\x0f\x00\x00", []),
    # mov eax, dword ptr fs:[0]
    (b"\x64\xa1\x00\x00\x00\x00", []),
    # lcall 0x10, 0x2000
    (b"\x9a\x00\x20\x00\x00\x10\x00", [(0x1000, 0x102000, RefContext.FAR_CALL)]),
    # mov ax, 0x1234
    (b"\x66\xb8\x34\x12", []),
)


@pytest.mark.parametrize("code, expected", POSSIBLE_REFS_32)
def test_possible_refs_32bit(code: bytes, expected: list[tuple[int, int, int]]):
    """CLAUDE SAYS: Each instruction yields the values that might be addresses, with their context."""
    assert disassemble(code, 0x1000, True).possible_refs == expected


def test_far_call_16bit():
    """CLAUDE SAYS: A 16-bit far call target is the selector and offset combined."""
    # lcall 0x10, 0x2000
    dis = disassemble(b"\x9a\x00\x20\x10\x00", 0x1000, False)
    assert dis.possible_refs == [(0x1000, 0x102000, RefContext.FAR_CALL)]


def test_displacement_16bit_high_offset():
    """CLAUDE SAYS: A 16-bit displacement of 0x8000 or above is a possible reference."""
    # mov ax, word ptr [bx + 0x8123]
    dis = disassemble(b"\x8b\x87\x23\x81", 0x1000, False)
    assert dis.possible_refs == [(0x1000, 0x8123, RefContext.DISPLACEMENT)]


def test_code_segment_16bit():
    """CLAUDE SAYS: The value of a cs: operand is the offset without the segment."""
    # mov ax, word ptr cs:[bx + 0x1234]
    dis = disassemble(b"\x2e\x8b\x87\x34\x12", 0x10001000, False)
    assert dis.possible_refs == [(0x10001000, 0x1234, RefContext.CODE_SEGMENT)]


def test_stack_frame_16bit():
    """CLAUDE SAYS: A 16-bit stack frame displacement is not a possible reference."""
    # mov ax, word ptr [bp - 0x100]
    dis = disassemble(b"\x8b\x86\x00\xff", 0x1000, False)
    assert not dis.possible_refs

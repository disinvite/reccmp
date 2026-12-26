//! CLAUDE SAYS: Questions about a single decoded instruction and its operands.

use iced_x86::{CodeSize, FlowControl, Instruction, Mnemonic, OpKind, Register};

/// CLAUDE SAYS: The target of a near branch. In 16-bit code, iced gives only the offset
/// within the code segment, so take the segment from the instruction's address as capstone does.
pub(crate) fn branch_target(inst: &Instruction) -> u64 {
    if inst.op0_kind() == OpKind::NearBranch16 {
        (inst.ip() & !0xffff) | inst.near_branch16() as u64
    } else {
        inst.near_branch_target()
    }
}

/// CLAUDE SAYS: True if the instruction was decoded as 32-bit code.
pub(crate) fn is_32bit(inst: &Instruction) -> bool {
    inst.code_size() == CodeSize::Code32
}

/// CLAUDE SAYS: The memory operand's displacement as an unsigned offset of the address size.
pub(crate) fn displacement(inst: &Instruction) -> u64 {
    let displacement = inst.memory_displacement32();
    if is_32bit(inst) {
        displacement as u64
    } else {
        (displacement & 0xFFFF) as u64
    }
}

pub(crate) fn has_base_or_index(inst: &Instruction) -> bool {
    inst.memory_base() != Register::None || inst.memory_index() != Register::None
}

/// CLAUDE SAYS: True if the instruction's memory operand is `[reg + table]` in the code segment.
/// 16-bit code reads the code segment only through a `cs:` prefix.
fn reads_code_table(inst: &Instruction) -> bool {
    let reads_code = match inst.segment_prefix() {
        Register::CS => true,
        Register::None => is_32bit(inst),
        _ => false,
    };
    reads_code && has_base_or_index(inst)
}

/// CLAUDE SAYS: True for a jmp through a table in the code segment.
pub(crate) fn is_jump_table(inst: &Instruction) -> bool {
    inst.is_jmp_near_indirect() && inst.op0_kind() == OpKind::Memory && reads_code_table(inst)
}

/// CLAUDE SAYS: True for a mov or movzx whose source is a table in the code segment.
pub(crate) fn is_data_table(inst: &Instruction) -> bool {
    matches!(inst.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx)
        && inst.op1_kind() == OpKind::Memory
        && reads_code_table(inst)
}

/// CLAUDE SAYS: The start of the table, if `is_jump_table` or `is_data_table` is true.
pub(crate) fn table_address(inst: &Instruction) -> u64 {
    let segment = if is_32bit(inst) {
        0
    } else {
        inst.ip() & 0xFFFF_0000
    };
    segment + displacement(inst)
}

/// CLAUDE SAYS: True for a jmp, jcc, jcxz or loop to a near address in the instruction.
pub(crate) fn is_direct_jump(inst: &Instruction) -> bool {
    matches!(
        inst.flow_control(),
        FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
    ) && matches!(inst.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32)
}

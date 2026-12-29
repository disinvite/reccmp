use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use pyo3::prelude::*;

use super::function::Section;
use super::operand::{branch_target, displacement, has_base_or_index, is_32bit};

/// The way that a potential reference appears in the instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefContext {
    /// CLAUDE SAYS: Absolute memory operand, e.g. `[0x1234]`.
    Pointer,
    /// CLAUDE SAYS: Absolute memory operand of a near indirect call, e.g. `call dword ptr [0x1234]`.
    IndirectPointer,
    /// CLAUDE SAYS: Displacement of a memory operand with a base or index register.
    Displacement,
    /// CLAUDE SAYS: Immediate operand, other than the first operand of anything but push.
    Immediate,
    /// CLAUDE SAYS: Immediate operand of a cmp instruction.
    CompareImmediate,
    /// CLAUDE SAYS: Target of a direct near call.
    Call,
    /// CLAUDE SAYS: Target of a direct near jmp.
    Jmp,
    /// CLAUDE SAYS: Target of a direct far call, as `(selector << 16) + offset`.
    FarCall,
    /// CLAUDE SAYS: Offset in a 16-bit memory operand with a `cs:` prefix.
    CodeSegment,
}

/// CLAUDE SAYS: Python's `RefContext`: an int constant for each context, as iced has for `Code`.
/// An int costs nothing to return, where an enum member is a new object for each operand.
#[pyclass(name = "RefContext", frozen, module = "reccmp._native")]
pub struct RefContextConstants;

#[pymethods]
impl RefContextConstants {
    #[classattr]
    const POINTER: u8 = RefContext::Pointer as u8;
    #[classattr]
    const INDIRECT_POINTER: u8 = RefContext::IndirectPointer as u8;
    #[classattr]
    const DISPLACEMENT: u8 = RefContext::Displacement as u8;
    #[classattr]
    const IMMEDIATE: u8 = RefContext::Immediate as u8;
    #[classattr]
    const COMPARE_IMMEDIATE: u8 = RefContext::CompareImmediate as u8;
    #[classattr]
    const CALL: u8 = RefContext::Call as u8;
    #[classattr]
    const JMP: u8 = RefContext::Jmp as u8;
    #[classattr]
    const FAR_CALL: u8 = RefContext::FarCall as u8;
    #[classattr]
    const CODE_SEGMENT: u8 = RefContext::CodeSegment as u8;
}

pub(crate) struct Reference {
    pub(crate) ip: u64,
    pub(crate) operand: u32,
    pub(crate) value: u64,
    pub(crate) context: RefContext,
}

/// CLAUDE SAYS: The value in one operand that Python might replace.
pub(crate) fn possible_ref(inst: &Instruction, operand: u32) -> Option<Reference> {
    let kind = inst.op_kind(operand);
    if !wide_enough(inst, kind) {
        return None;
    }

    let (value, context) = match kind {
        OpKind::NearBranch16 | OpKind::NearBranch32 => near_branch_value(inst)?,
        kind @ (OpKind::FarBranch16 | OpKind::FarBranch32) => far_branch_value(inst, kind)?,
        OpKind::Memory => memory_value(inst)?,
        OpKind::Immediate16 | OpKind::Immediate32 => immediate_value(inst, operand)?,
        _ => return None,
    };
    Some(Reference {
        ip: inst.ip(),
        operand,
        value,
        context,
    })
}

/// CLAUDE SAYS: The target of a direct near call or jmp, and its context.
fn near_branch_value(inst: &Instruction) -> Option<(u64, RefContext)> {
    match inst.mnemonic() {
        Mnemonic::Call => Some((branch_target(inst), RefContext::Call)),
        Mnemonic::Jmp => Some((branch_target(inst), RefContext::Jmp)),
        _ => None,
    }
}

/// CLAUDE SAYS: The `selector:offset` target of a direct far call as one number, with the
/// selector shifted left 16 bits.
fn far_branch_value(inst: &Instruction, kind: OpKind) -> Option<(u64, RefContext)> {
    if inst.mnemonic() != Mnemonic::Call {
        return None;
    }
    let offset = if kind == OpKind::FarBranch16 {
        inst.far_branch16() as u64
    } else {
        inst.far_branch32() as u64
    };
    Some((
        ((inst.far_branch_selector() as u64) << 16) + offset,
        RefContext::FarCall,
    ))
}

/// CLAUDE SAYS: The immediate value of the operand, if it could be an address, and its context.
fn immediate_value(inst: &Instruction, operand: u32) -> Option<(u64, RefContext)> {
    let mnemonic = inst.mnemonic();
    // CLAUDE SAYS: The first operand of anything but push is not a possible reference.
    if operand == 0 && mnemonic != Mnemonic::Push {
        return None;
    }
    let context = if mnemonic == Mnemonic::Cmp {
        RefContext::CompareImmediate
    } else {
        RefContext::Immediate
    };
    Some((inst.immediate(operand), context))
}

/// CLAUDE SAYS: The address in the instruction's memory operand, if it could be one, and its context.
fn memory_value(inst: &Instruction) -> Option<(u64, RefContext)> {
    if !is_32bit(inst) {
        match inst.segment_prefix() {
            Register::CS => return Some((displacement(inst), RefContext::CodeSegment)),
            // Drop stack frame references. We assume `bp` is the frame pointer.
            Register::None if inst.memory_base() == Register::BP => return None,
            _ => {}
        }
    }

    if has_base_or_index(inst) {
        // CLAUDE SAYS: In 32-bit code, a negative displacement is never an address. A 16-bit
        // displacement is an offset in the segment, where any value can be an address.
        if is_32bit(inst) && inst.memory_displacement32() as i32 <= 0 {
            return None;
        }
        return Some((displacement(inst), RefContext::Displacement));
    }

    if matches!(inst.segment_prefix(), Register::FS | Register::GS) {
        // CLAUDE SAYS: An FS or GS offset (e.g. `fs:[0]`) is not a linear address.
        return None;
    }

    // Special handling for absolute indirect CALL.
    let near_indirect_call = inst.mnemonic() == Mnemonic::Call && !inst.is_call_far_indirect();
    let context = if near_indirect_call {
        RefContext::IndirectPointer
    } else {
        RefContext::Pointer
    };
    Some((displacement(inst), context))
}

/// CLAUDE SAYS: True if the operand's value is as wide as an address in the instruction's code.
fn wide_enough(inst: &Instruction, kind: OpKind) -> bool {
    // If there is no pointer or immediate value in the op_str,
    // there is nothing to sanitize.
    // This leaves us with cases where a small immediate value or
    // small displacement (this.member or vtable calls) appears.
    // If we assume that instructions we want to sanitize need to be 5
    // bytes -- 1 for the opcode and 4 for the address -- exclude cases
    // where the hex value could not be an address.
    // The exception is jumps which are as small as 2 bytes
    // but are still useful to sanitize.
    // CLAUDE SAYS: Instead of the instruction size, check the size of each value: only a
    // value as wide as an address can be one. Branch targets are always possible references.
    let address_size = if is_32bit(inst) { 4 } else { 2 };
    match kind {
        OpKind::Memory => inst.memory_displ_size() >= address_size,
        OpKind::Immediate16 => 2 >= address_size,
        OpKind::Immediate32 => 4 >= address_size,
        _ => true,
    }
}

/// CLAUDE SAYS: The values in the code that Python might replace, in instruction and operand order.
pub(crate) fn possible_refs(sections: &[Section]) -> Vec<Reference> {
    let mut refs = Vec::new();
    for section in sections {
        for inst in &section.instructions {
            for operand in 0..inst.op_count() {
                if let Some(reference) = possible_ref(inst, operand) {
                    refs.push(reference);
                }
            }
        }
    }
    refs
}

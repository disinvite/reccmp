//! CLAUDE SAYS: The values that a function reads, writes or calls, for `analysis.xref`.

use iced_x86::{Instruction, Mnemonic};
use pyo3::prelude::*;

use super::function::{Function, SectionKind};
use super::operand::is_direct_jump;
use super::sweep::sweep;
use super::symbolic::symbolic_operand;

/// CLAUDE SAYS: How the function uses a value. Python maps each to a `RefType`.
#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
    Call,
}

/// CLAUDE SAYS: Python's `XrefKind`: an int constant for each `Access`.
#[pyclass(name = "XrefKind", frozen, module = "reccmp._native")]
pub struct XrefKindConstants;

#[pymethods]
impl XrefKindConstants {
    #[classattr]
    const READ: u8 = Access::Read as u8;
    #[classattr]
    const WRITE: u8 = Access::Write as u8;
    #[classattr]
    const CALL: u8 = Access::Call as u8;
}

/// CLAUDE SAYS: Every operand of a call is a call. Only the first operand of mov or fstp is a write.
fn access(inst: &Instruction, operand: u32) -> Access {
    match inst.mnemonic() {
        Mnemonic::Call => Access::Call,
        Mnemonic::Mov | Mnemonic::Fstp if operand == 0 => Access::Write,
        _ => Access::Read,
    }
}

/// CLAUDE SAYS: `(value, kind)` for each symbolic operand in the function's code, with the kind
/// as an `XrefKind` constant. Skips jumps, and each code section ends at its first ret.
#[pyfunction]
pub fn xref_operands(data: &[u8], start: u64) -> Vec<(u64, u8)> {
    let func = Function {
        bytes: data,
        start,
        is_32bit: true,
    };
    let mut operands = Vec::new();
    for section in sweep(func) {
        if section.kind != SectionKind::Code {
            continue;
        }
        for inst in &section.instructions {
            if inst.mnemonic() == Mnemonic::Ret {
                break;
            }
            if is_direct_jump(inst) || inst.is_jmp_near_indirect() {
                continue;
            }
            for operand in 0..inst.op_count() {
                if let Some(symbolic) = symbolic_operand(inst, operand) {
                    operands.push((symbolic.value, access(inst, operand) as u8));
                }
            }
        }
    }
    operands
}

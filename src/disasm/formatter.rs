//! CLAUDE SAYS: Writes instructions and table entries in the same text as capstone,
//! with the names from Python in place of the values they replace.

use std::fmt::Write;

use iced_x86::{
    Code, Formatter, FormatterOperandOptions, FormatterOptionsProvider, Instruction,
    IntelFormatter, MemorySizeOptions, Mnemonic, NumberFormattingOptions, OpKind, SymbolResolver,
    SymbolResult,
};

use super::operand::{branch_target, is_direct_jump};

/// CLAUDE SAYS: Writes the same text as Python's `hex()`.
fn write_python_hex(text: &mut String, value: i64) {
    if value < 0 {
        write!(text, "-{:#x}", value.unsigned_abs()).unwrap();
    } else {
        write!(text, "{value:#x}").unwrap();
    }
}

/// CLAUDE SAYS: `(ip, operand, name)` for a name that the formatter puts in place of an operand.
pub(crate) type OperandName = (u64, u32, String);

/// CLAUDE SAYS: Puts the names from Python in place of the numbers they replace.
/// A near jump without a name shows its offset from the next instruction, and a jump table
/// entry shows its target's offset from the function start.
struct Names {
    /// CLAUDE SAYS: `(ip, operand, name)` in instruction order, which is also the order
    /// the formatter visits instructions in.
    names: Vec<OperandName>,
    /// CLAUDE SAYS: Index of the first name for the current or a later instruction.
    next: usize,
    relative: String,
    /// CLAUDE SAYS: The function start, for jump table entries.
    start: u64,
}

impl Names {
    /// CLAUDE SAYS: A jump table entry as its target's offset from the function start.
    fn jump_entry(&mut self, instruction: &Instruction, value: u64) -> Option<SymbolResult<'_>> {
        // CLAUDE SAYS: A 16-bit entry holds only the offset, so take the segment from the
        // entry's address as `branch_target` does.
        let target = match instruction.code() {
            Code::DeclareWord => (instruction.ip() & !0xffff) | value,
            Code::DeclareDword => value,
            _ => return None,
        };
        self.relative.clear();
        write_jump_entry(&mut self.relative, target, self.start);
        Some(SymbolResult::with_str(value, &self.relative))
    }
}

impl SymbolResolver for Names {
    fn symbol(
        &mut self,
        instruction: &Instruction,
        formatter_operand: u32,
        instruction_operand: Option<u32>,
        address: u64,
        _address_size: u32,
    ) -> Option<SymbolResult<'_>> {
        // CLAUDE SAYS: Declare-data values are not instruction operands.
        let Some(operand) = instruction_operand else {
            return self.jump_entry(instruction, address);
        };
        // CLAUDE SAYS: A far call is one instruction operand, but the formatter asks for the offset
        // and then the selector. It asks for the selector only if the offset has a name.
        if formatter_operand == 1 && instruction.is_call_far() {
            return Some(SymbolResult::with_str(address, "seg"));
        }
        let ip = instruction.ip();
        while self.next < self.names.len() && self.names[self.next].0 < ip {
            self.next += 1;
        }
        let found = self.names[self.next..]
            .iter()
            .take_while(|&&(name_ip, _, _)| name_ip == ip)
            .position(|&(_, name_operand, _)| name_operand == operand);
        if let Some(i) = found {
            return Some(SymbolResult::with_str(
                address,
                &self.names[self.next + i].2,
            ));
        }
        if operand == 0 && is_direct_jump(instruction) {
            // Show the jump offset rather than the absolute address
            self.relative.clear();
            write_python_hex(
                &mut self.relative,
                branch_target(instruction).wrapping_sub(instruction.next_ip()) as i64,
            );
            return Some(SymbolResult::with_str(address, &self.relative));
        }
        None
    }
}

/// CLAUDE SAYS: Capstone shows a sign-extended imm8 as a signed number, except for the
/// logical instructions. A data table byte is always hex, as Python's `hex()` writes it.
struct CapstoneSigns;

impl FormatterOptionsProvider for CapstoneSigns {
    fn operand_options(
        &mut self,
        instruction: &Instruction,
        _operand: u32,
        instruction_operand: Option<u32>,
        _options: &mut FormatterOperandOptions,
        number_options: &mut NumberFormattingOptions<'_>,
    ) {
        if instruction.code() == Code::DeclareByte {
            number_options.small_hex_numbers_in_decimal = false;
            return;
        }
        if let Some(operand) = instruction_operand
            && matches!(
                instruction.op_kind(operand),
                OpKind::Immediate8to16 | OpKind::Immediate8to32
            )
            && !matches!(
                instruction.mnemonic(),
                Mnemonic::And | Mnemonic::Or | Mnemonic::Xor
            )
        {
            number_options.signed_number = true;
        }
    }
}

/// CLAUDE SAYS: A formatter that puts `names`, in instruction order, in place of the operands.
pub(crate) fn new_formatter(names: Vec<OperandName>, start: u64) -> IntelFormatter {
    let names = Names {
        names,
        next: 0,
        relative: String::new(),
        start,
    };
    let mut formatter =
        IntelFormatter::with_options(Some(Box::new(names)), Some(Box::new(CapstoneSigns)));
    let options = formatter.options_mut();
    options.set_hex_prefix("0x");
    options.set_hex_suffix("");
    options.set_uppercase_hex(false);
    options.set_branch_leading_zeros(false);
    options.set_show_branch_size(false);
    options.set_memory_size_options(MemorySizeOptions::Always);
    options.set_space_after_operand_separator(true);
    options.set_space_between_memory_add_operators(true);
    formatter
}

/// CLAUDE SAYS: Writes a jump table entry as its target's offset from the function start.
fn write_jump_entry(text: &mut String, target: u64, start: u64) {
    // Jumps in jump tables are absolute, which can lead to false positives
    // when the function does not have the same address in orig and recomp.
    // Therefore, we compute where the jump will go relative to the start of the function.
    // CLAUDE SAYS: The sweep keeps only entries that point inside the function.
    write!(text, "start + {:#x}", target - start).unwrap();
}

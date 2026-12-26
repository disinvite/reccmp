use std::collections::BTreeMap;

use iced_x86::{Instruction, Mnemonic};

use super::function::{Function, Section, SectionType};
use super::operand::{branch_target, is_data_table, is_direct_jump, is_jump_table, table_address};

/// CLAUDE SAYS: Port of `instgen.InstructGen`. Reads the function in address order and starts
/// a new section at each address that the sections before it point at.
struct Sweep<'a> {
    func: Function<'a>,
    confirmed_addrs: BTreeMap<u64, SectionType>,
}

impl Sweep<'_> {
    /// CLAUDE SAYS: Records that a section of the given type starts at `addr`.
    /// Records nothing if `addr` is outside the function.
    fn confirm(&mut self, addr: u64, kind: SectionType) {
        if self.func.contains(addr) {
            self.confirmed_addrs.insert(addr, kind);
        }
    }

    fn section_at(&self, addr: u64) -> Option<SectionType> {
        self.confirmed_addrs.get(&addr).copied()
    }

    /// CLAUDE SAYS: The first confirmed address after `addr` that starts a new section.
    /// Inside CODE, further CODE addresses are not section boundaries.
    fn section_end(&self, addr: u64, kind: SectionType) -> u64 {
        let both_code = |next| kind == SectionType::Code && next == SectionType::Code;
        self.confirmed_addrs
            .range(addr + 1..)
            .find(|&(_, &next)| !both_code(next))
            .map_or(self.func.end(), |(&next_addr, _)| next_addr)
    }

    /// CLAUDE SAYS: Decodes from `from` to `end`, which moves closer if the code points at a
    /// table before it. Like capstone's disasm_lite, stops at the first invalid instruction.
    fn code(&mut self, from: u64, mut end: u64) -> Vec<Instruction> {
        let mut instructions = Vec::new();
        for inst in self.func.decoder(from, self.func.end()) {
            if inst.ip() >= end || inst.is_invalid() || inst.mnemonic() == Mnemonic::Int3 {
                break;
            }
            if is_direct_jump(&inst) {
                self.confirm(branch_target(&inst), SectionType::Code);
            } else if is_jump_table(&inst) {
                let addr = table_address(&inst);
                self.confirm(addr, SectionType::AddrTab);
                if addr > inst.ip() {
                    end = end.min(addr);
                }
            } else if is_data_table(&inst) {
                let addr = table_address(&inst);
                self.confirm(addr, SectionType::DataTab);
                if addr > inst.ip() {
                    end = end.min(addr);
                }
            }
            instructions.push(inst);
        }
        instructions
    }

    /// CLAUDE SAYS: Reads pointers from `from` to `end`, which moves closer if an entry points
    /// before it. Every case of a switch is in the function, so the table also ends at the
    /// first entry that points outside it. Returns the entries and where the table ends.
    fn jump_table(&mut self, from: u64, mut end: u64) -> (Vec<Instruction>, u64) {
        let pointer_size = self.func.pointer_size();
        let mut entries = Vec::new();
        let mut pos = from;
        while pos + pointer_size <= end {
            let target = self.func.read_pointer(pos);
            if !self.func.contains(target) {
                return (entries, pos);
            }
            self.confirm(target, SectionType::Code);
            if target > from {
                end = end.min(target);
            }
            entries.push(self.func.jump_entry(pos));
            pos += pointer_size;
        }
        (entries, end)
    }
}

pub(crate) fn sweep(func: Function) -> Vec<Section> {
    let confirmed_addrs = BTreeMap::from([(func.start, SectionType::Code)]);
    let mut sweep = Sweep {
        func,
        confirmed_addrs,
    };
    let mut sections = Vec::new();
    let mut addr = func.start;

    while let Some(kind) = sweep.section_at(addr) {
        let end = sweep.section_end(addr, kind);
        match kind {
            SectionType::Code => {
                let instructions = sweep.code(addr, end);
                let Some(last) = instructions.last() else {
                    break;
                };
                addr = last.next_ip();
                sections.push(Section {
                    kind: SectionType::Code,
                    instructions,
                });
            }
            SectionType::AddrTab => {
                let (instructions, table_end) = sweep.jump_table(addr, end);
                // CLAUDE SAYS: No entry points inside the function, so this is not a jump table.
                if instructions.is_empty() {
                    break;
                }
                sections.push(Section {
                    kind: SectionType::AddrTab,
                    instructions,
                });
                addr = table_end;
            }
            SectionType::DataTab => {
                sections.push(func.data_table(addr, end));
                addr = end;
            }
        }
    }
    sections
}

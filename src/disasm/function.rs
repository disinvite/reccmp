//! CLAUDE SAYS: The bytes of one function and the sections they are split into.

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};
use pyo3::prelude::*;

/// CLAUDE SAYS: What a section of the function holds.
#[pyclass(eq, eq_int, hash, frozen, module = "reccmp._native")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionKind {
    #[pyo3(name = "CODE")]
    Code,
    /// CLAUDE SAYS: A jump table, one `dw` or `dd` per entry.
    #[pyo3(name = "ADDR_TAB")]
    AddrTab,
    /// CLAUDE SAYS: A table of byte indices, one `db` per entry.
    #[pyo3(name = "DATA_TAB")]
    DataTab,
}

pub(crate) struct Section {
    pub kind: SectionKind,
    pub instructions: Vec<Instruction>,
}

/// CLAUDE SAYS: An empty `db`, `dw` or `dd` pseudo-instruction with one value, at `ip`.
/// iced's `with_declare_*` constructors need its encoder feature.
fn declare(code: Code, ip: u64) -> Instruction {
    let mut inst = Instruction::default();
    inst.set_code(code);
    inst.set_declare_data_len(1);
    inst.set_ip(ip);
    inst
}

/// CLAUDE SAYS: The bytes of one function and where they are loaded.
#[derive(Clone, Copy)]
pub(crate) struct Function<'a> {
    pub bytes: &'a [u8],
    pub start: u64,
    pub is_32bit: bool,
}

impl<'a> Function<'a> {
    pub fn end(&self) -> u64 {
        self.start + self.bytes.len() as u64
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.start <= addr && addr < self.end()
    }

    pub fn slice(&self, from: u64, to: u64) -> &'a [u8] {
        &self.bytes[(from - self.start) as usize..(to - self.start) as usize]
    }

    pub fn decoder(&self, from: u64, to: u64) -> Decoder<'a> {
        let bitness = if self.is_32bit { 32 } else { 16 };
        Decoder::with_ip(bitness, self.slice(from, to), from, DecoderOptions::NONE)
    }

    pub fn code_seg_mask(&self) -> u64 {
        if self.is_32bit {
            0
        } else {
            self.start & 0xFFFF_0000
        }
    }

    pub fn pointer_size(&self) -> u64 {
        if self.is_32bit { 4 } else { 2 }
    }

    /// CLAUDE SAYS: The pointer at `addr` as it is stored, without the code segment.
    fn read_offset(&self, addr: u64) -> u64 {
        let bytes = self.slice(addr, addr + self.pointer_size());
        if self.is_32bit {
            u32::from_le_bytes(bytes.try_into().unwrap()) as u64
        } else {
            u16::from_le_bytes(bytes.try_into().unwrap()) as u64
        }
    }

    pub fn read_pointer(&self, addr: u64) -> u64 {
        self.read_offset(addr) + self.code_seg_mask()
    }

    /// CLAUDE SAYS: The jump table entry at `addr` as a `dw` or `dd`.
    pub fn jump_entry(&self, addr: u64) -> Instruction {
        let offset = self.read_offset(addr);
        if self.is_32bit {
            let mut inst = declare(Code::DeclareDword, addr);
            inst.set_declare_dword_value(0, offset as u32);
            inst
        } else {
            let mut inst = declare(Code::DeclareWord, addr);
            inst.set_declare_word_value(0, offset as u16);
            inst
        }
    }

    /// CLAUDE SAYS: The bytes from `from` to `to` as a data table.
    pub fn data_table(&self, from: u64, to: u64) -> Section {
        let instructions = (from..)
            .zip(self.slice(from, to))
            .map(|(ip, &b)| {
                let mut inst = declare(Code::DeclareByte, ip);
                inst.set_declare_byte_value(0, b);
                inst
            })
            .collect();
        Section {
            kind: SectionKind::DataTab,
            instructions,
        }
    }
}

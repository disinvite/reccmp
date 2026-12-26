use iced_x86::Formatter;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;

mod formatter;
pub(crate) mod function;
mod operand;
mod sweep;
pub(crate) mod symbolic;
pub(crate) mod xref;

use formatter::new_formatter;
use function::{Function, Section, SectionType};
use symbolic::{SymbolicOperand, symbolic_operands};

/// CLAUDE SAYS: The decoded sections of one function. Python resolves the symbolic operands
/// and `format` writes the text.
#[pyclass(frozen, module = "reccmp._native")]
pub struct Disassembly {
    sections: Vec<Section>,
    symbolic_operands: Vec<SymbolicOperand>,
    start: u64,
}

#[pymethods]
impl Disassembly {
    /// CLAUDE SAYS: `(value, role)` for each value that might be replaced, in instruction order,
    /// with the role as a `Role` constant.
    #[getter]
    fn symbolic_operands(&self) -> Vec<(u64, u8)> {
        self.symbolic_operands
            .iter()
            .map(|c| (c.value, c.role as u8))
            .collect()
    }

    /// CLAUDE SAYS: `(index, kind)` for each section, where `index` is the position in the
    /// rows of `format` of the section's first row.
    #[getter]
    fn sections(&self) -> Vec<(usize, SectionType)> {
        let mut row = 0;
        self.sections
            .iter()
            .map(|section| {
                let first = row;
                row += section.instructions.len();
                (first, section.kind)
            })
            .collect()
    }

    /// CLAUDE SAYS: The address and the text of each instruction or table entry, as two lists,
    /// with `names[i]` in place of symbolic operand `i`. Two lists instead of a list of
    /// `(address, text)` tuples, because Python reads the texts as a list of their own.
    fn format<'py>(
        &self,
        py: Python<'py>,
        names: Vec<Option<String>>,
    ) -> PyResult<(Vec<u64>, Vec<Bound<'py, PyString>>)> {
        if names.len() != self.symbolic_operands.len() {
            return Err(PyValueError::new_err(format!(
                "expected {} names, got {}",
                self.symbolic_operands.len(),
                names.len()
            )));
        }

        let operand_names = self
            .symbolic_operands
            .iter()
            .zip(names)
            .filter_map(|(symbolic, name)| Some((symbolic.ip, symbolic.operand, name?)))
            .collect();
        let mut formatter = new_formatter(operand_names, self.start);

        let count = self.sections.iter().map(|s| s.instructions.len()).sum();
        let mut addrs = Vec::with_capacity(count);
        let mut texts = Vec::with_capacity(count);
        // CLAUDE SAYS: One buffer for every row's text. Python copies it into a new str.
        let mut text = String::with_capacity(64);
        for section in &self.sections {
            for inst in &section.instructions {
                text.clear();
                formatter.format(inst, &mut text);
                addrs.push(inst.ip());
                texts.push(PyString::new(py, &text));
            }
        }
        Ok((addrs, texts))
    }
}

fn disassembly(sections: Vec<Section>, func: Function) -> Disassembly {
    Disassembly {
        symbolic_operands: symbolic_operands(&sections),
        sections,
        start: func.start,
    }
}

#[pyfunction]
pub fn disassemble(data: &[u8], start: u64, is_32bit: bool) -> Disassembly {
    let func = Function {
        bytes: data,
        start,
        is_32bit,
    };
    disassembly(sweep::sweep(func), func)
}

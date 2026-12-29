use pyo3::prelude::*;

mod difflib;
mod disasm;
mod py_difflib;

#[pymodule]
mod _native {
    #[pymodule_export]
    use crate::disasm::function::SectionType;
    #[pymodule_export]
    use crate::disasm::reference::RefContextConstants;
    #[pymodule_export]
    use crate::disasm::xref::{XrefKindConstants, xref_operands};
    #[pymodule_export]
    use crate::disasm::{Disassembly, disassemble};
    #[pymodule_export]
    use crate::py_difflib::SequenceMatcher;
}

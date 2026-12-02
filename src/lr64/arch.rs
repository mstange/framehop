use core::fmt::Debug;

use gimli::Register;

use super::unwind_rule::UnwindRuleLr64;
use super::unwindregs::UnwindRegsLr64;
use crate::arch::ArchRules;

/// A 64-bit CPU architecture with a return address register and a frame pointer
/// which points at the CFA. The rest of the unwinding code is shared between these
/// architectures.
pub trait Lr64Arch: Copy + Debug + Eq + 'static {
    /// The DWARF register number of the return address register.
    const RA: Register;
    /// The DWARF register number of the stack pointer.
    const SP: Register;
    /// The DWARF register number of the frame pointer.
    const FP: Register;
    /// The name of the arch's unwind registers type, for `Debug` output.
    const UNWIND_REGS_NAME: &'static str;
}

impl<A: Lr64Arch> ArchRules for A {
    type UnwindRule = UnwindRuleLr64<A>;
    type UnwindRegs = UnwindRegsLr64<A>;
}

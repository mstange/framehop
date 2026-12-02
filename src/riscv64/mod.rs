use gimli::{Register, RiscV};

use crate::lr64::{CacheLr64, Lr64Arch, UnwindRegsLr64, UnwinderLr64};
use crate::MayAllocateDuringUnwind;

/// The riscv64 CPU architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchRiscv64;

impl Lr64Arch for ArchRiscv64 {
    const RA: Register = RiscV::RA;
    const SP: Register = RiscV::SP;
    const FP: Register = RiscV::S0;
    const UNWIND_REGS_NAME: &'static str = "UnwindRegsRiscv64";
}

/// The registers used for unwinding on riscv64: `ra` (x1), `sp` (x2) and `fp` (s0, x8).
pub type UnwindRegsRiscv64 = UnwindRegsLr64<ArchRiscv64>;

/// The unwinder cache type for [`UnwinderRiscv64`].
pub type CacheRiscv64<P = MayAllocateDuringUnwind> = CacheLr64<ArchRiscv64, P>;

/// The unwinder for the riscv64 CPU architecture. Use the [`Unwinder`](crate::Unwinder)
/// trait for unwinding.
///
/// Type arguments:
///
///  - `D`: The type for unwind section data in the modules. See [`Module`](crate::Module).
///  - `P`: The [`AllocationPolicy`](crate::AllocationPolicy).
pub type UnwinderRiscv64<D, P = MayAllocateDuringUnwind> = UnwinderLr64<ArchRiscv64, D, P>;

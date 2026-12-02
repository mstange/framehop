use gimli::{LoongArch, Register};

use crate::lr64::{CacheLr64, Lr64Arch, UnwindRegsLr64, UnwinderLr64};
use crate::MayAllocateDuringUnwind;

/// The loongarch64 CPU architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchLoongArch64;

impl Lr64Arch for ArchLoongArch64 {
    const RA: Register = LoongArch::RA;
    const SP: Register = LoongArch::SP;
    const FP: Register = LoongArch::FP;
    const UNWIND_REGS_NAME: &'static str = "UnwindRegsLoongArch64";
}

/// The registers used for unwinding on loongarch64: `ra` ($r1), `sp` ($r3) and `fp`
/// ($r22).
pub type UnwindRegsLoongArch64 = UnwindRegsLr64<ArchLoongArch64>;

/// The unwinder cache type for [`UnwinderLoongArch64`].
pub type CacheLoongArch64<P = MayAllocateDuringUnwind> = CacheLr64<ArchLoongArch64, P>;

/// The unwinder for the loongarch64 CPU architecture. Use the
/// [`Unwinder`](crate::Unwinder) trait for unwinding.
///
/// Type arguments:
///
///  - `D`: The type for unwind section data in the modules. See [`Module`](crate::Module).
///  - `P`: The [`AllocationPolicy`](crate::AllocationPolicy).
pub type UnwinderLoongArch64<D, P = MayAllocateDuringUnwind> = UnwinderLr64<ArchLoongArch64, D, P>;

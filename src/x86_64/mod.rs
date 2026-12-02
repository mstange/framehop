mod arch;
mod dwarf;
mod instruction_analysis;
#[cfg(feature = "macho")]
mod macho;
#[cfg(feature = "pe")]
mod pe;
mod register_ordering;
pub(crate) mod unwind_rule;
mod unwindregs;

pub use arch::*;
pub use unwindregs::*;

use crate::{Cache, MayAllocateDuringUnwind, Unwinder};

/// The unwinder for the X86_64 CPU architecture.
///
/// Type arguments:
///
///  - `D`: The type for unwind section data in the modules. See [`Module`](crate::Module).
///  - `P`: The [`AllocationPolicy`](crate::AllocationPolicy).
pub type UnwinderX86_64<D, P = MayAllocateDuringUnwind> = Unwinder<ArchX86_64, D, P>;

/// The unwinder cache for the X86_64 CPU architecture.
pub type CacheX86_64<P = MayAllocateDuringUnwind> = Cache<ArchX86_64, P>;

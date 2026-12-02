mod arch;
mod dwarf;
mod instruction_analysis;
#[cfg(feature = "macho")]
mod macho;
#[cfg(feature = "pe")]
mod pe;
mod rule_table;
pub(crate) mod unwind_rule;
mod unwindregs;

pub use arch::*;
pub use rule_table::*;
pub use unwindregs::*;

use crate::{Cache, MayAllocateDuringUnwind, Unwinder};

/// The unwinder for the Aarch64 CPU architecture.
///
/// Type arguments:
///
///  - `D`: The type for unwind section data in the modules. See [`Module`](crate::Module).
///  - `P`: The [`AllocationPolicy`](crate::AllocationPolicy).
pub type UnwinderAarch64<D, P = MayAllocateDuringUnwind> = Unwinder<ArchAarch64, D, P>;

/// The unwinder cache for the Aarch64 CPU architecture.
pub type CacheAarch64<P = MayAllocateDuringUnwind> = Cache<ArchAarch64, P>;

impl<P: crate::AllocationPolicy> Cache<ArchAarch64, P> {
    /// The table of val_expression rules which the cached rules refer to.
    pub fn rule_table(&self) -> &RuleTableAarch64 {
        &self.rule_table
    }
}

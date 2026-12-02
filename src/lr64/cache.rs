use super::arch::Lr64Arch;
use super::unwind_rule::UnwindRuleLr64;
use crate::cache::*;

/// The unwinder cache type for [`UnwinderLr64`](super::UnwinderLr64).
pub struct CacheLr64<A: Lr64Arch, P: AllocationPolicy = MayAllocateDuringUnwind>(
    pub Cache<UnwindRuleLr64<A>, P>,
);

impl<A: Lr64Arch> CacheLr64<A, MayAllocateDuringUnwind> {
    /// Create a new cache.
    pub fn new() -> Self {
        Self(Cache::new())
    }
}

impl<A: Lr64Arch, P: AllocationPolicy> CacheLr64<A, P> {
    /// Create a new cache.
    pub fn new_in() -> Self {
        Self(Cache::new())
    }

    /// Returns a snapshot of the cache usage statistics.
    pub fn stats(&self) -> CacheStats {
        self.0.rule_cache.stats()
    }
}

impl<A: Lr64Arch, P: AllocationPolicy> Default for CacheLr64<A, P> {
    fn default() -> Self {
        Self::new_in()
    }
}

use alloc::boxed::Box;

use crate::unwind_rule::UnwindRule;

const CACHE_ENTRY_COUNT: usize = 16381;

pub struct RuleCache<R: UnwindRule> {
    entries: Box<[Option<CacheEntry<R>>; CACHE_ENTRY_COUNT]>,
    stats: CacheStats,
}

impl<R: UnwindRule> RuleCache<R> {
    pub fn new() -> Self {
        Self {
            // Box::new would build the array on the stack first in debug builds.
            entries: alloc::vec![None; CACHE_ENTRY_COUNT]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!()),
            stats: CacheStats::new(),
        }
    }

    /// The rule for `address` if it was stored or found by an unwinder with this
    /// modules generation. Such an unwinder has the same modules, so the key of the
    /// rule is the one that `lookup` would be called with.
    pub fn lookup_in_generation(&mut self, address: u64, generation: u64) -> Option<R> {
        let slot = address % (CACHE_ENTRY_COUNT as u64);
        match &self.entries[slot as usize] {
            Some(entry) if entry.address == address && entry.generation == generation => {
                self.stats.hit_count += 1;
                Some(entry.unwind_rule)
            }
            _ => None,
        }
    }

    /// `key` is the module's cache key, or the unwinder's modules generation for
    /// addresses outside of all modules. `generation` is the unwinder's modules
    /// generation.
    pub fn lookup(&mut self, address: u64, key: u64, generation: u64) -> CacheResult<R> {
        let slot = (address % (CACHE_ENTRY_COUNT as u64)) as u16;
        match &mut self.entries[slot as usize] {
            None => {
                self.stats.miss_empty_slot_count += 1;
            }
            Some(entry) => {
                if entry.key == key {
                    if entry.address == address {
                        self.stats.hit_count += 1;
                        entry.generation = generation;
                        return CacheResult::Hit(entry.unwind_rule);
                    } else {
                        self.stats.miss_wrong_address_count += 1;
                    }
                } else {
                    self.stats.miss_wrong_modules_count += 1;
                }
            }
        }
        CacheResult::Miss(CacheHandle {
            slot,
            address,
            key,
            generation,
        })
    }

    pub fn insert(&mut self, handle: CacheHandle, unwind_rule: R) {
        let CacheHandle {
            slot,
            address,
            key,
            generation,
        } = handle;
        self.entries[slot as usize] = Some(CacheEntry {
            address,
            key,
            generation,
            unwind_rule,
        });
    }

    /// Returns a snapshot of the cache usage statistics.
    pub fn stats(&self) -> CacheStats {
        self.stats
    }
}

pub enum CacheResult<R: UnwindRule> {
    Miss(CacheHandle),
    Hit(R),
}

pub struct CacheHandle {
    slot: u16,
    address: u64,
    key: u64,
    generation: u64,
}

const _: () = assert!(
    CACHE_ENTRY_COUNT as u64 <= u16::MAX as u64,
    "u16 should be sufficient to store the cache slot index"
);

#[derive(Clone, Copy, Debug)]
struct CacheEntry<R: UnwindRule> {
    address: u64,
    key: u64,
    /// The modules generation of the last unwinder that stored or found this rule.
    generation: u64,
    unwind_rule: R,
}

/// Statistics about the effectiveness of the rule cache.
#[derive(Default, Debug, Clone, Copy)]
pub struct CacheStats {
    /// The number of successful cache hits.
    pub hit_count: u64,
    /// The number of cache misses that were due to an empty slot.
    pub miss_empty_slot_count: u64,
    /// The number of cache misses that were due to a filled slot whose rule was
    /// stored for a different module. (For addresses outside of all modules, rules
    /// are stored for the unwinder's current set of modules instead.) This means that
    /// either the slot holds a rule for the same address in a different module, for
    /// example from another unwinder which shares the cache, or the modules have
    /// changed since the rule was stored.
    pub miss_wrong_modules_count: u64,
    /// The number of cache misses that were due to cache slot collisions of
    /// different addresses.
    pub miss_wrong_address_count: u64,
}

impl CacheStats {
    /// Create a new instance.
    pub fn new() -> Self {
        Default::default()
    }

    /// The number of total lookups.
    pub fn total(&self) -> u64 {
        self.hits() + self.misses()
    }

    /// The number of total hits.
    pub fn hits(&self) -> u64 {
        self.hit_count
    }

    /// The number of total misses.
    pub fn misses(&self) -> u64 {
        self.miss_empty_slot_count + self.miss_wrong_modules_count + self.miss_wrong_address_count
    }
}

#[cfg(test)]
mod tests {
    use crate::{aarch64::UnwindRuleAarch64, x86_64::UnwindRuleX86_64};

    use super::*;

    // Ensure that the size of Option<CacheEntry<UnwindRuleX86_64>> doesn't change by accident.
    #[test]
    fn test_cache_entry_size() {
        assert_eq!(
            core::mem::size_of::<Option<CacheEntry<UnwindRuleX86_64>>>(),
            32
        );
        assert_eq!(
            core::mem::size_of::<Option<CacheEntry<UnwindRuleAarch64>>>(),
            40
        );
    }

    #[test]
    fn rules_are_found_by_generation_or_by_key() {
        let mut cache = RuleCache::<UnwindRuleX86_64>::new();
        match cache.lookup(0x1234, 7, 1) {
            CacheResult::Miss(handle) => cache.insert(handle, UnwindRuleX86_64::fallback_rule()),
            CacheResult::Hit(_) => panic!(),
        }
        assert!(cache.lookup_in_generation(0x1234, 1).is_some());
        assert!(cache.lookup_in_generation(0x1234, 2).is_none());
        let same_slot = 0x1234 + CACHE_ENTRY_COUNT as u64;
        assert!(cache.lookup_in_generation(same_slot, 1).is_none());
        // Finding the rule by its key remembers the generation.
        assert!(matches!(cache.lookup(0x1234, 7, 2), CacheResult::Hit(_)));
        assert!(cache.lookup_in_generation(0x1234, 2).is_some());
        assert!(cache.lookup_in_generation(0x1234, 1).is_none());
        assert_eq!((cache.stats().hits(), cache.stats().misses()), (3, 1));
    }
}

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{fence, AtomicU64, Ordering};

use crate::unwind_rule::UnwindRule;

const CACHE_ENTRY_COUNT: usize = 16381;

/// A direct-mapped cache of unwind rules which many threads can use at the same time.
///
/// The cache is lossy: a lookup which overlaps a write to the same slot is a miss, and
/// an insert which overlaps another insert into the same slot is dropped. Neither ever
/// waits, so the cache can be used from signal handlers, and from a thread which has
/// suspended another thread in the middle of an insert.
///
/// Each slot is a sequence lock: the version is odd while a writer fills the slot, and
/// even otherwise. A reader copies the entry between two reads of the version, and
/// uses the copy only if the version was even and did not change.
pub struct RuleCache<R: UnwindRule> {
    slots: Box<[Slot<R>]>,
}

struct Slot<R: UnwindRule> {
    /// 0 for a slot which was never written, odd while a writer fills the slot, and
    /// even and non-zero when the slot holds an entry.
    version: AtomicU64,
    /// Written only by the writer which made `version` odd, and read by any number of
    /// readers at the same time. Readers validate their copy against `version` before
    /// they use it.
    entry: UnsafeCell<MaybeUninit<CacheEntry<R>>>,
}

// SAFETY: concurrent access to `entry` is mediated by the sequence lock in `version`:
// there is at most one writer per slot, and a reader only uses a copy which was not
// overlapped by a write. `R` is `Copy` and holds no references.
unsafe impl<R: UnwindRule + Send> Sync for RuleCache<R> {}
unsafe impl<R: UnwindRule + Send> Send for RuleCache<R> {}

impl<R: UnwindRule> RuleCache<R> {
    pub fn new() -> Self {
        // Built in place on the heap: as an array it would be built on the stack first in
        // debug builds, and it is 512 KiB or more.
        let slots: Vec<Slot<R>> = (0..CACHE_ENTRY_COUNT)
            .map(|_| Slot {
                version: AtomicU64::new(0),
                entry: UnsafeCell::new(MaybeUninit::uninit()),
            })
            .collect();
        Self {
            slots: slots.into_boxed_slice(),
        }
    }

    /// `key` is the cache key of the module that contains the address, with the first
    /// frame bit set for the first frame. The outcome is counted in `stats`.
    pub fn lookup(&self, address: u64, key: u64, stats: &mut CacheStats) -> CacheResult<R> {
        let slot_index = (address % (CACHE_ENTRY_COUNT as u64)) as u16;
        let miss = CacheResult::Miss(CacheHandle {
            slot: slot_index,
            address,
            key,
        });
        let slot = &self.slots[slot_index as usize];

        let v1 = slot.version.load(Ordering::Acquire);
        if v1 == 0 {
            stats.miss_empty_slot_count += 1;
            return miss;
        }
        if v1 & 1 != 0 {
            stats.miss_contended_count += 1;
            return miss;
        }
        // SAFETY: the read may race with a writer, so it is volatile and goes into a
        // MaybeUninit, which has no validity requirements. The copy is used only once the
        // version check below shows that no write overlapped it.
        //
        // A racy non-atomic read is a data race under the C++/Rust memory model, as in
        // every sequence lock implemented in Rust today (for example crossbeam's
        // AtomicCell). The sound fix is an atomic per-byte copy (RFC 3301), or
        // inline-asm loads as in the atomic-maybe-uninit crate.
        let copy: MaybeUninit<CacheEntry<R>> = unsafe { ptr::read_volatile(slot.entry.get()) };
        // Order the copy before the second version read (Boehm, "Can seqlocks get along
        // with programming language memory models?", 2012).
        fence(Ordering::Acquire);
        let v2 = slot.version.load(Ordering::Relaxed);
        if v1 != v2 {
            stats.miss_contended_count += 1;
            return miss;
        }
        // SAFETY: the version was even and non-zero before and after the copy, so the
        // copy is a complete entry which a writer finished.
        let entry = unsafe { copy.assume_init() };

        if entry.key != key {
            stats.miss_wrong_modules_count += 1;
            return miss;
        }
        if entry.address != address {
            stats.miss_wrong_address_count += 1;
            return miss;
        }
        stats.hit_count += 1;
        CacheResult::Hit(entry.unwind_rule)
    }

    /// Store the rule in the slot of the handle, unless another thread is writing that
    /// slot: then the rule is dropped.
    pub fn insert(&self, handle: CacheHandle, unwind_rule: R) {
        let CacheHandle { slot, address, key } = handle;
        let slot = &self.slots[slot as usize];
        let v = slot.version.load(Ordering::Relaxed);
        if v & 1 != 0 {
            return;
        }
        if slot
            .version
            .compare_exchange(v, v + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        // Order the odd version before the entry writes, so a reader which sees any part
        // of the new entry also sees a changed version.
        fence(Ordering::Release);
        // SAFETY: this thread made the version odd, so it is the only writer of the slot.
        // Readers may copy the entry at the same time; see `lookup`.
        unsafe {
            ptr::write_volatile(
                slot.entry.get(),
                MaybeUninit::new(CacheEntry {
                    address,
                    key,
                    unwind_rule,
                }),
            );
        }
        slot.version.store(v + 2, Ordering::Release);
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
}

const _: () = assert!(
    CACHE_ENTRY_COUNT as u64 <= u16::MAX as u64,
    "u16 should be sufficient to store the cache slot index"
);

#[derive(Clone, Copy, Debug)]
struct CacheEntry<R: UnwindRule> {
    address: u64,
    key: u64,
    unwind_rule: R,
}

/// Statistics about the effectiveness of the rule cache, for the lookups made through
/// one [`Cache`](crate::Cache). Addresses outside of all modules don't use the cache, so
/// they are not counted.
#[derive(Default, Debug, Clone, Copy)]
pub struct CacheStats {
    /// The number of successful cache hits.
    pub hit_count: u64,
    /// The number of cache misses that were due to an empty slot.
    pub miss_empty_slot_count: u64,
    /// The number of cache misses that were due to a filled slot whose rule was
    /// stored for the same address in a different module. That module can be from
    /// another unwinder which shares the cache, or it was at this address before
    /// and has been removed. This also counts rules that were stored for a first
    /// frame and looked up for a return address, or the other way around.
    pub miss_wrong_modules_count: u64,
    /// The number of cache misses that were due to cache slot collisions of
    /// different addresses.
    pub miss_wrong_address_count: u64,
    /// The number of cache misses that were due to another thread writing the slot
    /// at the same time.
    pub miss_contended_count: u64,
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
        self.miss_empty_slot_count
            + self.miss_wrong_modules_count
            + self.miss_wrong_address_count
            + self.miss_contended_count
    }
}

#[cfg(test)]
mod tests {
    use crate::aarch64::unwind_rule::UnwindRuleAarch64;
    use crate::x86_64::unwind_rule::UnwindRuleX86_64;

    use super::*;

    // Ensure that the slot sizes don't change by accident.
    #[test]
    fn test_slot_size() {
        assert_eq!(core::mem::size_of::<Slot<UnwindRuleX86_64>>(), 32);
        assert_eq!(core::mem::size_of::<Slot<UnwindRuleAarch64>>(), 40);
    }

    #[test]
    fn test_lookup_insert() {
        let cache = RuleCache::<UnwindRuleX86_64>::new();
        let mut stats = CacheStats::new();
        let CacheResult::Miss(handle) = cache.lookup(0x1234, 7, &mut stats) else {
            panic!("hit in an empty cache");
        };
        assert_eq!(stats.miss_empty_slot_count, 1);
        cache.insert(handle, UnwindRuleX86_64::UseFramePointer);
        assert!(matches!(
            cache.lookup(0x1234, 7, &mut stats),
            CacheResult::Hit(UnwindRuleX86_64::UseFramePointer)
        ));
        assert!(matches!(cache.lookup(0x1234, 8, &mut stats), CacheResult::Miss(_)));
        assert_eq!(stats.miss_wrong_modules_count, 1);
        let colliding = 0x1234 + CACHE_ENTRY_COUNT as u64;
        assert!(matches!(cache.lookup(colliding, 7, &mut stats), CacheResult::Miss(_)));
        assert_eq!(stats.miss_wrong_address_count, 1);
    }

    /// A slot which a writer holds reads as a miss, and a second insert into it is
    /// dropped. This is what a signal handler sees when it interrupts an insert.
    #[test]
    fn test_slot_being_written() {
        let cache = RuleCache::<UnwindRuleX86_64>::new();
        let mut stats = CacheStats::new();
        let CacheResult::Miss(handle) = cache.lookup(0x10, 1, &mut stats) else {
            unreachable!()
        };
        cache.insert(handle, UnwindRuleX86_64::JustReturn);
        let slot = &cache.slots[0x10];
        let v = slot.version.load(Ordering::Relaxed);
        slot.version.store(v + 1, Ordering::Relaxed);
        assert!(matches!(cache.lookup(0x10, 1, &mut stats), CacheResult::Miss(_)));
        assert_eq!(stats.miss_contended_count, 1);
        let CacheResult::Miss(handle) = cache.lookup(0x10, 1, &mut stats) else {
            unreachable!()
        };
        cache.insert(handle, UnwindRuleX86_64::UseFramePointer);
        assert_eq!(slot.version.load(Ordering::Relaxed), v + 1);
        slot.version.store(v, Ordering::Relaxed);
        assert!(matches!(
            cache.lookup(0x10, 1, &mut stats),
            CacheResult::Hit(UnwindRuleX86_64::JustReturn)
        ));
    }

    /// Readers and writers on many threads never see a torn entry: every hit returns the
    /// rule that was stored for that address and key.
    #[cfg(feature = "std")]
    #[test]
    fn test_concurrent_no_torn_reads() {
        extern crate std;
        use std::sync::Arc;
        use std::thread;

        // The rule is a function of the address and the key, so a torn entry would show
        // up as a hit with the wrong rule.
        fn rule_for(address: u64, key: u64) -> UnwindRuleX86_64 {
            UnwindRuleX86_64::OffsetSpAndRestoreBp {
                sp_offset_by_8: (address ^ key) as u16,
                bp_storage_offset_from_sp_by_8: (key as i16).wrapping_mul(3),
            }
        }

        let cache = Arc::new(RuleCache::<UnwindRuleX86_64>::new());
        let threads: Vec<_> = (0..8u64)
            .map(|t| {
                let cache = cache.clone();
                thread::spawn(move || {
                    let mut stats = CacheStats::new();
                    // All threads hammer the same few slots with different keys.
                    for i in 0..200_000u64 {
                        let address = (i % 4) * CACHE_ENTRY_COUNT as u64 + (i % 3);
                        let key = (t + i) % 5 + 1;
                        match cache.lookup(address, key, &mut stats) {
                            CacheResult::Hit(rule) => assert_eq!(rule, rule_for(address, key)),
                            CacheResult::Miss(h) => cache.insert(h, rule_for(address, key)),
                        }
                    }
                    stats
                })
            })
            .collect();
        let mut hits = 0;
        for t in threads {
            hits += t.join().unwrap().hit_count;
        }
        assert!(hits > 0);
    }
}

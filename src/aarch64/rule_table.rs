use core::cell::UnsafeCell;
use core::fmt::Debug;
use core::sync::atomic::{AtomicU8, Ordering};

use super::unwindregs::{UnwindRegsAarch64, ValExpressionValue, MAX_VAL_EXPRESSIONS};

/// A `DW_CFA_val_expression` rule of the form `[DW_OP_const4u <tag>; DW_OP_drop;]
/// DW_OP_breg<N> <offset>` (or `DW_OP_bregx <N> <offset>`): the value of `register`
/// is the value of register N plus `offset`, labelled with an optional 32-bit tag.
///
/// The tag doesn't change the value; DWARF consumers which don't know it ignore it.
/// Producers use it to say what the value means, for example Android's ART runtime
/// marks the dex pc of interpreter frames with the tag "DEX1".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValExpressionRuleAarch64 {
    /// The DWARF register number which the rule is for.
    pub register: u16,
    /// The constant which the expression pushes and drops before computing the value.
    pub tag: Option<u32>,
    /// The DWARF register number of the register which the value is based on.
    pub source: u16,
    /// The offset to add to the source register.
    pub offset: i64,
}

impl ValExpressionRuleAarch64 {
    /// Evaluate the rule with the register values of the frame which the rule belongs
    /// to. Returns `None` if the source register's value is unknown.
    #[inline]
    pub(crate) fn evaluate(&self, regs: &UnwindRegsAarch64) -> Option<ValExpressionValue> {
        let value = regs.get_reg(self.source)?.checked_add_signed(self.offset)?;
        Some(ValExpressionValue {
            register: self.register,
            tag: self.tag,
            value,
        })
    }
}

/// The val_expression rules of a CFI row, in the order in which the row lists them,
/// with the empty slots last.
pub type ValExpressionRulesAarch64 = [Option<ValExpressionRuleAarch64>; MAX_VAL_EXPRESSIONS];

/// The number of distinct val_expression rule lists a [`RuleTableAarch64`] can hold.
/// Cached rules refer to them with 4 bits, and 0 means "none". A Firefox process on
/// Android needs three: ART's dex pc in two different registers, and the shadow call
/// stack pointer.
const LIST_CAPACITY: usize = 15;

/// A table of the distinct val_expression rule lists which cached rules refer to by
/// index. The lists contain no addresses, so lists from all modules share the table.
///
/// The table has a fixed capacity, so interning never allocates. When it is full,
/// rows with new lists can't be cached, and their CFI rows are evaluated directly.
///
/// Threads intern lists at the same time, and interning never waits. Entries are only
/// added, never changed or removed. Each entry is claimed by one writer, written, and
/// then published as ready. A thread which finds an entry being written skips it, so
/// two threads which intern the same list at the same time can add it twice: this
/// costs capacity, never correctness.
pub struct RuleTableAarch64 {
    lists: [UnsafeCell<ValExpressionRulesAarch64>; LIST_CAPACITY],
    states: [AtomicU8; LIST_CAPACITY],
}

/// The entry has no list. Entries after it are empty too.
const EMPTY: u8 = 0;
/// A writer claimed the entry and is writing its list.
const WRITING: u8 = 1;
/// The entry holds a list, which never changes again.
const READY: u8 = 2;

// SAFETY: a list is written only by the writer which moved its state from EMPTY to
// WRITING, and read only after its state is READY, which the writer stores with Release
// once the list is written and readers load with Acquire.
unsafe impl Sync for RuleTableAarch64 {}
unsafe impl Send for RuleTableAarch64 {}

impl RuleTableAarch64 {
    /// Returns the index of `list`, adding it if necessary: 0 for an empty list,
    /// otherwise 1 to 15. Returns `None` if the table is full.
    pub(crate) fn intern(&self, list: &ValExpressionRulesAarch64) -> Option<u8> {
        if list.iter().all(Option::is_none) {
            return Some(0);
        }
        for i in 0..LIST_CAPACITY {
            let mut state = self.states[i].load(Ordering::Acquire);
            if state == EMPTY {
                match self.states[i].compare_exchange(
                    EMPTY,
                    WRITING,
                    Ordering::Acquire,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        // SAFETY: this thread claimed the entry, and no reader reads it
                        // before it is READY.
                        unsafe { *self.lists[i].get() = *list };
                        self.states[i].store(READY, Ordering::Release);
                        return Some(i as u8 + 1);
                    }
                    Err(current) => state = current,
                }
            }
            // SAFETY: a READY list never changes again, and the Acquire load which saw
            // READY orders its writes before this read.
            if state == READY && unsafe { &*self.lists[i].get() } == list {
                return Some(i as u8 + 1);
            }
            // WRITING: another thread is writing this entry, maybe with this same list.
            // Waiting for it could deadlock if it was interrupted or suspended, so skip it.
        }
        None
    }

    /// The list for an index which [`intern`](Self::intern) returned, other than 0.
    ///
    /// The caller must have the index from `intern` on this thread, or from a cached
    /// rule which it read with Acquire ordering after another thread's `intern`.
    #[inline]
    pub(crate) fn get(&self, index: u8) -> &ValExpressionRulesAarch64 {
        let i = usize::from(index) - 1;
        debug_assert_eq!(self.states[i].load(Ordering::Relaxed), READY);
        // SAFETY: the index came from `intern`, so the entry is READY and never changes
        // again; see the caller requirement for the ordering.
        unsafe { &*self.lists[i].get() }
    }

    /// The number of lists in the table.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.states
            .iter()
            .filter(|s| s.load(Ordering::Acquire) == READY)
            .count()
    }
}

impl Default for RuleTableAarch64 {
    fn default() -> Self {
        Self {
            lists: core::array::from_fn(|_| UnsafeCell::new([None; MAX_VAL_EXPRESSIONS])),
            states: core::array::from_fn(|_| AtomicU8::new(EMPTY)),
        }
    }
}

impl Debug for RuleTableAarch64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut list = f.debug_list();
        for i in 0..LIST_CAPACITY {
            if self.states[i].load(Ordering::Acquire) == READY {
                // SAFETY: READY lists never change again.
                list.entry(unsafe { &*self.lists[i].get() });
            }
        }
        list.finish()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn list(source: u16) -> ValExpressionRulesAarch64 {
        [
            Some(ValExpressionRuleAarch64 {
                register: 0,
                tag: Some(0x31584544),
                source,
                offset: 0,
            }),
            None,
        ]
    }

    #[test]
    fn test_intern() {
        let table = RuleTableAarch64::default();
        assert_eq!(table.intern(&[None; MAX_VAL_EXPRESSIONS]), Some(0));
        assert_eq!(table.len(), 0);
        assert_eq!(table.intern(&list(22)), Some(1));
        assert_eq!(table.intern(&list(19)), Some(2));
        assert_eq!(table.intern(&list(22)), Some(1));
        assert_eq!(table.get(2), &list(19));
        assert_eq!(table.len(), 2);
        for source in 0..13 {
            assert_eq!(table.intern(&list(100 + source)), Some(3 + source as u8));
        }
        assert_eq!(table.intern(&list(200)), None);
        // Lists which are already in the table can still be found.
        assert_eq!(table.intern(&list(19)), Some(2));
        assert_eq!(table.len(), LIST_CAPACITY);
    }
}
